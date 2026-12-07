from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import re
import time
import weakref
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlencode

import httpx

from .client import Client, Page
from .cookies import Cookie
from .errors import OktaSignInError, where
from .html import decode_entities, read_saml_form
from .sign_in import (
    CredentialsResolver,
    Progress,
    credentials_provider_of,
    device_token_of,
    hand_off,
    http_error,
    keeping_device_token,
    quiet,
    seed_okta_session,
)
from .totp import base32_decode

GlobalProtectInterface = Literal["gateway", "portal"]

# Cache the winning interface per transport/http_client + server so repeated
# sign-ins skip the failed gateway probe on portal-only servers without leaking
# across isolated clients or tests.
_DEFAULT_INTERFACE_CACHE: dict[str, GlobalProtectInterface] = {}
_TRANSPORT_INTERFACE_CACHE: weakref.WeakKeyDictionary[
    httpx.AsyncBaseTransport, dict[str, GlobalProtectInterface]
] = weakref.WeakKeyDictionary()
_CLIENT_INTERFACE_CACHE: weakref.WeakKeyDictionary[
    httpx.AsyncClient, dict[str, GlobalProtectInterface]
] = weakref.WeakKeyDictionary()
DEFAULT_HEDGE_DELAY_SECONDS = 1.5
_GATEWAY_PREFER_GRACE_SECONDS = 0.05


@dataclass
class GlobalProtectResult:
    # The interface whose prelogin started the sign-in. With `cookie_name` it makes
    # OpenConnect's --usergroup, e.g. gateway:prelogin-cookie.
    interface: GlobalProtectInterface
    # The user name the ACS reported; OpenConnect's --user.
    user: str
    # "prelogin-cookie" or "portal-userauthcookie".
    cookie_name: str
    # One-time: OpenConnect reads it as the password (--passwd-on-stdin).
    cookie: str
    device_token: str | None
    # Okta's session cookies, without DT. Hidden from repr and equality checks.
    okta_session: list[Cookie] = field(
        default_factory=list, repr=False, compare=False, kw_only=True
    )
    # The Okta IdP host used for sign-in, even when `okta_session` is empty.
    idp_host: str | None = field(default=None, repr=False, compare=False, kw_only=True)
    # The IdP host that received a seeded Okta session cookie.
    source_idp_host: str | None = field(default=None, repr=False, compare=False, kw_only=True)
    # True when the primary interface genuinely failed/lacked SAML and the fallback
    # succeeded, so callers should persist `interface` as preferred.
    persist_interface: bool = field(default=False, repr=False, compare=False, kw_only=True)


PRELOGIN_PATHS: dict[GlobalProtectInterface, str] = {
    "gateway": "/ssl-vpn/prelogin.esp",
    "portal": "/global-protect/prelogin.esp",
}

# What the GlobalProtect client sends; some portals answer other clients differently.
PRELOGIN_FIELDS = {
    "tmp": "tmp",
    "kerberos-support": "yes",
    "ipv6-support": "yes",
    "clientVer": "4100",
    "clientos": "Mac",
}

COOKIE_NAMES = ("prelogin-cookie", "portal-userauthcookie")
RESULT_FIELDS = ("saml-auth-status", "saml-username", *COOKIE_NAMES)


@dataclass
class _SamlStart:
    interface: GlobalProtectInterface
    method: str
    # A URL for the REDIRECT binding, an auto-submitting HTML form for POST.
    request: str


async def sign_in_globalprotect(
    *,
    server: str,
    username: str = "",
    password: str = "",
    interface: GlobalProtectInterface | None = None,
    preferred_interface: GlobalProtectInterface | None = None,
    hedge_delay: float = DEFAULT_HEDGE_DELAY_SECONDS,
    totp_secret: str | None = None,
    totp_code: Callable[[], Awaitable[str]] | None = None,
    credentials_resolver: CredentialsResolver | None = None,
    device_token: str | None = None,
    device_tokens: Mapping[str, str] | None = None,
    okta_session: list[Cookie] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    http_client: httpx.AsyncClient | None = None,
    now: Callable[[], float] = time.time,
    progress: Progress = quiet,
) -> GlobalProtectResult:
    """Signs in to a GlobalProtect portal or gateway that uses Okta SAML, with plain
    HTTP, and returns the cookie OpenConnect connects with:

      openconnect --protocol=gp --user=<user> --usergroup=<interface>:<cookie_name> \\
        --passwd-on-stdin <server>   # and <cookie> on stdin

    server: the portal or gateway host, e.g. vpn.gp.monash.edu
    interface: whose prelogin to ask. Default: the gateway's, then the portal's if
        the gateway doesn't offer SAML (hedged concurrently after `hedge_delay`s).

    Raises OktaSignInError like sign_in does; `handoff_failed` here means the ACS
    answered without a cookie.
    """
    base = _server_url(server)
    if totp_secret is not None:
        base32_decode(totp_secret)

    credentials = credentials_provider_of(
        username=username,
        password=password,
        totp_secret=totp_secret,
        totp_code=totp_code,
        credentials_resolver=credentials_resolver,
    )
    okta_hosts = frozenset(cookie.domain for cookie in (okta_session or []))
    host_key = base.netloc.decode("ascii")
    cached = preferred_interface or _cached_interface(transport, http_client, host_key)
    async with (
        Client(
            transport,
            now,
            device_token,
            device_tokens=device_tokens,
            okta_hosts=okta_hosts or None,
            http_client=http_client,
        ) as client,
        keeping_device_token(client, device_token, device_tokens),
    ):
        seed_okta_session(client, okta_session, okta_hosts)
        interfaces: list[GlobalProtectInterface] = (
            [interface]
            if interface
            else (["portal", "gateway"] if cached == "portal" else ["gateway", "portal"])
        )
        start, primary_failed = await _prelogin(
            client, base, interfaces, now, progress, hedge_delay
        )
        if not interface and primary_failed:
            _remember_interface(transport, http_client, host_key, start.interface)
        acs = await hand_off(
            client,
            await _open_okta(client, start),
            credentials,
            now,
            progress,
            okta_hosts=okta_hosts,
        )
        user, cookie_name, cookie = _read_result(acs)
        idp_cookies = client.jar.list(client.idp_host) if client.idp_host else []
        return GlobalProtectResult(
            interface=start.interface,
            user=user,
            cookie_name=cookie_name,
            cookie=cookie,
            device_token=device_token_of(client, device_token, device_tokens),
            okta_session=[c for c in idp_cookies if c.name != "DT"],
            idp_host=client.idp_host,
            source_idp_host=client.seeded_idp_host,
            persist_interface=bool(not interface and primary_failed),
        )


def _cached_interface(
    transport: httpx.AsyncBaseTransport | None,
    http_client: httpx.AsyncClient | None,
    host: str,
) -> GlobalProtectInterface | None:
    if transport is not None:
        return _TRANSPORT_INTERFACE_CACHE.get(transport, {}).get(host)
    if http_client is not None:
        return _CLIENT_INTERFACE_CACHE.get(http_client, {}).get(host)
    return _DEFAULT_INTERFACE_CACHE.get(host)


def _remember_interface(
    transport: httpx.AsyncBaseTransport | None,
    http_client: httpx.AsyncClient | None,
    host: str,
    iface: GlobalProtectInterface,
) -> None:
    if transport is not None:
        by_host = _TRANSPORT_INTERFACE_CACHE.get(transport)
        if by_host is None:
            by_host = {}
            _TRANSPORT_INTERFACE_CACHE[transport] = by_host
        by_host[host] = iface
        return
    if http_client is not None:
        by_host = _CLIENT_INTERFACE_CACHE.get(http_client)
        if by_host is None:
            by_host = {}
            _CLIENT_INTERFACE_CACHE[http_client] = by_host
        by_host[host] = iface
        return
    _DEFAULT_INTERFACE_CACHE[host] = iface


@dataclass
class _ProbeOutcome:
    start: _SamlStart | None = None
    error: BaseException | None = None
    cookies: list[Cookie] = field(default_factory=list)


async def _probe_interface(
    parent_client: Client,
    base: httpx.URL,
    name: GlobalProtectInterface,
    now: Callable[[], float],
    progress: Progress,
) -> _ProbeOutcome:
    url = base.join(PRELOGIN_PATHS[name])
    progress(f"Asking the {name} at {base.host} for SAML sign-in")
    # Share the parent httpx.AsyncClient for connection pooling, with an isolated
    # CookieJar so a losing concurrent probe never pollutes the winner's cookies.
    probe_client = Client(None, now, http_client=parent_client._http)
    try:
        page = await probe_client.follow(
            url,
            method="POST",
            headers={
                "user-agent": "PAN GlobalProtect",
                "content-type": "application/x-www-form-urlencoded",
            },
            body=urlencode(PRELOGIN_FIELDS),
        )
        if page.status == 429 or page.status >= 500:
            return _ProbeOutcome(error=http_error(page.status, page.url))

        method = _xml_text(page.body, "saml-auth-method")
        request = _xml_text(page.body, "saml-request")
        if _xml_text(page.body, "status") == "Success" and method and request:
            return _ProbeOutcome(
                start=_SamlStart(
                    interface=name, method=method, request=_decode_base64(request, url)
                ),
                cookies=probe_client.jar.all(),
            )
        return _ProbeOutcome()
    except OktaSignInError as error:
        return _ProbeOutcome(error=error)


async def _cancel_task(task: asyncio.Task[_ProbeOutcome] | None) -> None:
    if task is None or task.done():
        return
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


async def _prelogin(
    client: Client,
    base: httpx.URL,
    interfaces: list[GlobalProtectInterface],
    now: Callable[[], float],
    progress: Progress,
    hedge_delay: float,
) -> tuple[_SamlStart, bool]:
    """Probes prelogin interfaces. When two interfaces are eligible, runs a hedged
    concurrent race (RFC 8305 style): starts the primary immediately, starts the
    secondary in parallel if the primary hasn't answered within `hedge_delay`s (or
    immediately if the primary fails/lacks SAML), prefers `gateway` if both
    return SAML, cancels the losing task once a winner resolves, and merges only
    the winner's cookies into `client.jar`. Returns (start, primary_failed)."""
    if len(interfaces) == 1:
        name = interfaces[0]
        outcome = await _probe_interface(client, base, name, now, progress)
        if outcome.start:
            for cookie in outcome.cookies:
                client.jar.set(cookie)
            return outcome.start, False
        if outcome.error:
            raise outcome.error
        raise OktaSignInError(
            "unexpected_step",
            f"{where(base.join(PRELOGIN_PATHS[name]))} did not offer SAML sign-in",
        )

    first, second = interfaces[0], interfaces[1]
    t1: asyncio.Task[_ProbeOutcome] = asyncio.create_task(
        _probe_interface(client, base, first, now, progress)
    )
    t2: asyncio.Task[_ProbeOutcome] | None = None
    try:
        if hedge_delay > 0:
            done, _ = await asyncio.wait({t1}, timeout=hedge_delay)
            if t1 in done:
                first_res = t1.result()
                if first_res.start:
                    for cookie in first_res.cookies:
                        client.jar.set(cookie)
                    return first_res.start, False
                # Primary finished fast without SAML -> probe secondary immediately.
                t2 = asyncio.create_task(_probe_interface(client, base, second, now, progress))
                second_res = await t2
                if second_res.start:
                    for cookie in second_res.cookies:
                        client.jar.set(cookie)
                    return second_res.start, True
                if first_res.error:
                    raise first_res.error
                if second_res.error:
                    raise second_res.error
                asked = [base.join(PRELOGIN_PATHS[first]), base.join(PRELOGIN_PATHS[second])]
                raise OktaSignInError(
                    "unexpected_step",
                    f"{' and '.join(where(url) for url in asked)} did not offer SAML sign-in",
                )

        # Hedge delay elapsed (or hedge_delay <= 0): race secondary concurrently!
        t2 = asyncio.create_task(_probe_interface(client, base, second, now, progress))
        pending: set[asyncio.Task[_ProbeOutcome]] = {t1, t2}
        outcomes: dict[GlobalProtectInterface, _ProbeOutcome] = {}
        while pending:
            done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                iface = first if task is t1 else second
                outcomes[iface] = task.result()

            first_out = outcomes.get(first)
            second_out = outcomes.get(second)
            if first_out and first_out.start and second_out and second_out.start:
                # Both returned SAML: prefer gateway.
                chosen = first_out if first == "gateway" else second_out
                assert chosen.start is not None
                for cookie in chosen.cookies:
                    client.jar.set(cookie)
                return chosen.start, False
            if first_out and first_out.start:
                await _cancel_task(t2)
                for cookie in first_out.cookies:
                    client.jar.set(cookie)
                return first_out.start, False
            if second_out and second_out.start:
                if first_out is not None:
                    # Primary already finished without SAML -> genuinely failed.
                    for cookie in second_out.cookies:
                        client.jar.set(cookie)
                    return second_out.start, True
                # Primary is still pending. If primary is gateway, give it a brief
                # grace window so dual-SAML servers still prefer gateway while
                # blackholed gateways cancel promptly.
                if first == "gateway":
                    grace_done, _ = await asyncio.wait({t1}, timeout=_GATEWAY_PREFER_GRACE_SECONDS)
                    if t1 in grace_done:
                        first_out = t1.result()
                        if first_out.start:
                            for cookie in first_out.cookies:
                                client.jar.set(cookie)
                            return first_out.start, False
                        # Primary finished during grace without SAML -> genuinely failed.
                        for cookie in second_out.cookies:
                            client.jar.set(cookie)
                        return second_out.start, True
                await _cancel_task(t1)
                for cookie in second_out.cookies:
                    client.jar.set(cookie)
                return second_out.start, False

        first_res = outcomes[first]
        second_res = outcomes[second]
        if first_res.error:
            raise first_res.error
        if second_res.error:
            raise second_res.error
        asked = [base.join(PRELOGIN_PATHS[first]), base.join(PRELOGIN_PATHS[second])]
        raise OktaSignInError(
            "unexpected_step",
            f"{' and '.join(where(url) for url in asked)} did not offer SAML sign-in",
        )
    finally:
        await _cancel_task(t1)
        await _cancel_task(t2)


async def _open_okta(client: Client, start: _SamlStart) -> Page:
    """Delivers the SAML request to Okta and returns Okta's first page."""
    if start.method == "REDIRECT":
        return await client.follow(_absolute_url(start.request))
    if start.method != "POST":
        raise OktaSignInError("unexpected_step", "GlobalProtect asked for an unknown SAML binding")

    form = read_saml_form(start.request, "SAMLRequest")
    if not form:
        raise OktaSignInError(
            "unexpected_step", "GlobalProtect's SAML request has no SAMLRequest form"
        )
    url = _absolute_url(form.action)
    # The SAMLRequest travels in the body, so Client.send can't spot Okta itself.
    client.use_idp(url.host)
    return await client.follow(
        url,
        method="POST",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=urlencode(form.fields),
    )


def _read_result(acs: Page) -> tuple[str, str, str]:
    """The ACS reports in response headers, or in an HTML comment of <tag>value</tag>
    pairs on older versions. An unused cookie field holds the literal "empty".
    Returns (user, cookie_name, cookie)."""
    comments = "".join(re.findall(r"<!--([\s\S]*?)-->", acs.body))
    values: dict[str, str] = {}
    for name in RESULT_FIELDS:
        value = acs.headers.get(name)
        if value is None:
            value = _xml_text(comments, name)
        if value and value != "empty":
            values[name] = value

    status = values.get("saml-auth-status")
    cookie_name = next((name for name in COOKIE_NAMES if values.get(name)), None)
    user = values.get("saml-username")
    if status in (None, "1") and cookie_name and user:
        return user, cookie_name, values[cookie_name]
    shown = status if status is not None and re.fullmatch(r"-?[0-9]+", status) else "missing"
    raise OktaSignInError(
        "handoff_failed",
        f"{where(acs.url)} returned no GlobalProtect cookie after the SAML post "
        f"(HTTP {acs.status}, saml-auth-status {shown})",
    )


def _xml_text(xml: str, tag: str) -> str | None:
    match = re.search(f"<{re.escape(tag)}>([^<]*)</{re.escape(tag)}>", xml, re.IGNORECASE)
    return decode_entities(match.group(1).strip()) if match else None


def _decode_base64(text: str, source: httpx.URL) -> str:
    try:
        return base64.b64decode("".join(text.split()), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        raise OktaSignInError(
            "unexpected_step", f"{where(source)} sent a SAML request that is not base64 text"
        ) from None


def _absolute_url(text: str) -> httpx.URL:
    try:
        url = httpx.URL(text)
    except httpx.InvalidURL:
        url = None
    if url is None or not url.is_absolute_url:
        raise OktaSignInError(
            "unexpected_step", "GlobalProtect's SAML request points at no absolute URL"
        )
    return url


def _server_url(server: str) -> httpx.URL:
    try:
        base = httpx.URL(f"https://{server}/")
    except httpx.InvalidURL:
        base = None
    if base is None or base.netloc.decode("ascii") != server.lower():
        raise ValueError("server must be a host name such as vpn.example.edu")
    return base
