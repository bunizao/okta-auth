from __future__ import annotations

import json
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

import httpx

from .client import Client, Page, ViaHop
from .cookies import Cookie
from .errors import OktaSignInError, where
from .html import is_login_page, read_saml_form, read_state_token
from .idx import Credentials, IdxState, IdxStep, Sends, error_keys, next_step
from .totp import base32_decode

CredentialsResolver = Callable[[], Awaitable[Credentials]]
CredentialsProvider = Credentials | CredentialsResolver


@dataclass
class SignInResult:
    # Cookies the target site set, and only those.
    cookies: list[Cookie]
    # Okta's DT cookie. Store it and pass it back next time.
    device_token: str | None
    # Where the SAML post landed, redirects followed. It can carry one-time
    # tokens (OnTrack's authToken): read it, never log it.
    landing_url: str
    # Okta's session cookies, without DT. Pass them back as `okta_session` to sign
    # in to another app without answering MFA again.
    okta_session: list[Cookie]
    # The Okta IdP host used for sign-in, even if `okta_session` is empty.
    idp_host: str | None = field(default=None, repr=False, compare=False, kw_only=True)
    # The IdP host that actually received a seeded Okta session cookie, used to
    # preserve account attribution across `app -> A -> B -> app` bounces.
    source_idp_host: str | None = field(default=None, repr=False, compare=False, kw_only=True)


# Reports what sign-in is doing, for people watching a terminal. Messages name hosts
# and steps, never credentials, tokens or URLs with query strings.
Progress = Callable[[str], None]


def quiet(message: str) -> None:
    pass


MAX_IDX_STEPS = 8
IDX_CONTENT_TYPE = "application/ion+json; okta-version=1.0.0"
_OKTA_DOMAIN_RE = re.compile(r"(^|\.)okta(preview|-emea)?\.com$", re.IGNORECASE)


def seed_okta_session(
    client: Client,
    okta_session: list[Cookie] | None,
    okta_hosts: frozenset[str],
    target_host: str | None = None,
) -> None:
    if not okta_session:
        return
    for cookie in okta_session:
        client.record_seeded_okta_cookie(cookie)
    # Pre-set Okta's host tentatively so DT goes on the first request and OIDC
    # bounces know the IdP host; confirmed later if an actual IdP is reached.
    if target_host and target_host in okta_hosts:
        client.use_idp(target_host, confirmed=False)
    elif len(okta_hosts) == 1:
        client.use_idp(okta_session[0].domain, confirmed=False)


def credentials_provider_of(
    *,
    username: str = "",
    password: str = "",
    totp_secret: str | None = None,
    totp_code: Callable[[], Awaitable[str]] | None = None,
    credentials_resolver: CredentialsResolver | None = None,
) -> CredentialsProvider:
    if credentials_resolver is not None:

        async def resolve() -> Credentials:
            creds = await credentials_resolver()
            if creds.totp_secret is not None:
                base32_decode(creds.totp_secret)
            return creds

        return resolve
    return Credentials(username, password, totp_secret, totp_code)


async def sign_in(
    *,
    url: str,
    username: str = "",
    password: str = "",
    totp_secret: str | None = None,
    totp_code: Callable[[], Awaitable[str]] | None = None,
    credentials_resolver: CredentialsResolver | None = None,
    device_token: str | None = None,
    device_tokens: Mapping[str, str] | None = None,
    okta_session: list[Cookie] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    http_client: httpx.AsyncClient | None = None,
    initial_client: Client | None = None,
    initial_page: Page | None = None,
    now: Callable[[], float] = time.time,
    progress: Progress = quiet,
) -> SignInResult:
    """Signs in to a SAML service provider through Okta Identity Engine with plain
    HTTP: no browser. Raises OktaSignInError; see its codes for what's retryable.

    url: a page on the target site that sends signed-out visitors to Okta,
        e.g. https://learning.monash.edu/login/index.php. Or an Okta app link,
        e.g. https://example.okta.com/app/example/exk1/sso/saml, for an app whose
        sign-in starts at Okta (IdP-initiated SAML).
    totp_secret: base32 secret of a Google Authenticator (or Okta Verify TOTP) enrollment.
    totp_code: returns the current TOTP code, called only when Okta asks for one. Use
        it instead of totp_secret when a password manager holds the secret and hands
        out codes (1Password: `op read "op://…?attribute=otp"`). Wins over totp_secret.
    credentials_resolver: lazily resolves Credentials only if Okta asks for IDX
        authentication (skipped when `okta_session` signs in directly).
    device_token: the `device_token` from an earlier sign-in. Okta keys "new device"
        checks and sign-on emails to it.
    device_tokens: optional per-IdP-host device tokens.
    okta_session: `okta_session` from an earlier result. While that session lasts,
        Okta skips the password and one-time code. Each cookie only goes to its own host.
    transport: an httpx transport, for tests.
    http_client: an optional shared httpx.AsyncClient to reuse connections across calls.
    initial_client / initial_page: optional pre-fetched redirect page from a session
        verify check, so sign-in continues from Okta without repeating GET target.
    now: seconds since the epoch. Drives TOTP codes and cookie expiry.
    progress: called with a short message before each step.
    """
    target = _https_url(url)
    # Fail on a malformed secret before anything reaches Okta.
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

    if initial_client is not None:
        async with keeping_device_token(initial_client, device_token, device_tokens):
            return await _sign_in_with(
                initial_client,
                target,
                credentials,
                device_token,
                device_tokens,
                okta_hosts,
                now,
                progress,
                initial_page=initial_page,
            )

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
        seed_okta_session(client, okta_session, okta_hosts, target.host)
        return await _sign_in_with(
            client,
            target,
            credentials,
            device_token,
            device_tokens,
            okta_hosts,
            now,
            progress,
            initial_page=initial_page,
        )


async def _sign_in_with(
    client: Client,
    target: httpx.URL,
    credentials: CredentialsProvider,
    device_token: str | None,
    device_tokens: Mapping[str, str] | None,
    okta_hosts: frozenset[str],
    now: Callable[[], float],
    progress: Progress,
    *,
    initial_page: Page | None = None,
) -> SignInResult:
    if initial_page is None:
        progress(f"Opening {target.host}")
        fetched = await client.follow(target)
    else:
        fetched = initial_page
    first = await _submit_saml_request(client, fetched)
    # Okta already had a session and sent us straight back to the app (OIDC apps
    # do this; SAML apps answer with the SAML form instead). Pick the LAST Okta
    # IdP host in the redirect chain — including a previously unseen custom Okta
    # domain reached after a known Okta host — while rejecting plain CDN bounces.
    via_idp = select_bounce_idp(first, target.host, client, okta_hosts)
    bounced = _origin(first.url) == _origin(target) and via_idp is not None
    bounced_signed_in = bounced and _is_signed_in(first)
    if bounced_signed_in:
        if via_idp:
            client.use_idp(via_idp, confirmed=True)
        acs = first
    else:
        acs = await hand_off(client, first, credentials, now, progress, okta_hosts=okta_hosts)

    def signed_in(host: str, cookies: list[Cookie] | None = None) -> SignInResult:
        # Read surviving live non-DT IdP cookies at completion (after final target
        # verification) so cookies that expired during verification are never saved.
        idp_cookies = client.jar.list(client.idp_host) if client.idp_host else []
        return SignInResult(
            cookies=client.jar.list(host) if cookies is None else cookies,
            device_token=device_token_of(client, device_token, device_tokens),
            landing_url=str(acs.url),
            okta_session=[cookie for cookie in idp_cookies if cookie.name != "DT"],
            idp_host=client.idp_host,
            source_idp_host=client.seeded_idp_host,
        )

    # An Okta app link: the app has no page of its own to ask again, so where
    # the SAML post landed is the only evidence.
    if client.idp_host == target.host:
        if not _landed_in_app(acs, target.host):
            raise OktaSignInError(
                "handoff_failed",
                f"{where(target)} led to {where(acs.url)} ({acs.status}) "
                "instead of the app after the SAML post",
            )
        return signed_in(acs.url.host)

    progress(f"Checking that {target.host} is signed in")
    # Always verify the original target URL after ACS/OIDC handoff so callbacks
    # returning 200 with callback-scoped or unusable cookies cannot false-positive.
    check = await client.follow(target)
    if check.url.host != target.host or not _is_signed_in(check):
        raise OktaSignInError(
            "handoff_failed",
            f"{where(target)} is still not signed in after the SAML post "
            f"({where(acs.url)} answered {acs.status}; {where(target)} now leads to "
            f"{where(check.url)}, {check.status})",
        )
    check_via_idp = select_bounce_idp(check, target.host, client, okta_hosts)
    if check_via_idp:
        client.use_idp(check_via_idp, confirmed=True)

    return signed_in(target.host)


def _is_known_okta_host(host: str, client: Client, okta_hosts: frozenset[str]) -> bool:
    return (
        (client.has_confirmed_idp and host == client.idp_host)
        or client.has_confirmed_idp_host(host)
        or host in okta_hosts
        or bool(_OKTA_DOMAIN_RE.search(host))
    )


def select_bounce_idp(
    page: Page,
    target_host: str,
    client: Client,
    okta_hosts: frozenset[str],
) -> str | None:
    hops = page.via_hops if page.via_hops else [ViaHop(host=host) for host in page.via]
    first_known_okta_idx = next(
        (
            idx
            for idx, hop in enumerate(hops)
            if hop.host != target_host
            and (_is_known_okta_host(hop.host, client, okta_hosts) or hop.has_okta_header)
        ),
        -1,
    )
    if first_known_okta_idx < 0:
        return None
    for idx in range(len(hops) - 1, first_known_okta_idx - 1, -1):
        hop = hops[idx]
        if hop.host == target_host:
            continue
        if (
            _is_known_okta_host(hop.host, client, okta_hosts)
            or hop.has_okta_header
            or (
                idx > first_known_okta_idx
                and (hop.set_okta_cookie or (hop.is_auth_endpoint and hop.set_any_cookie))
            )
        ):
            return hop.host
    return None


def _landed_in_app(landing: Page, okta_host: str) -> bool:
    """Whether an IdP-initiated sign-in reached the app, judged only by the page the
    SAML post ended on (redirects already followed). `okta_host` is the Okta host
    the sign-in started at."""
    # Back at Okta means the app refused the response and sent us round again.
    if landing.url.host == okta_host:
        return False
    # Same bar as the SP-initiated check: a 2xx page that is not a login form.
    return _is_signed_in(landing)


def _is_signed_in(page: Page) -> bool:
    return 200 <= page.status < 300 and not is_login_page(page.body)


async def _submit_saml_request(client: Client, page: Page) -> Page:
    """Some service providers hand their SAML request to Okta in an auto-submitting
    form (the HTTP-POST binding) instead of a redirect. Submits it as a browser would."""
    form = read_saml_form(page.body, "SAMLRequest")
    if not form:
        return page
    url = page.url.join(form.action)
    # The SAMLRequest travels in the body, so Client.send can't spot Okta itself.
    client.use_idp(url.host, confirmed=True)
    return await client.follow(
        url,
        method="POST",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=urlencode(form.fields),
    )


async def hand_off(
    client: Client,
    page: Page,
    credentials: CredentialsProvider,
    now: Callable[[], float],
    progress: Progress = quiet,
    *,
    okta_hosts: frozenset[str] | None = None,
) -> Page:
    """Takes Okta's first page through sign-in (unless Okta already has a session and
    answers with the SAML form) and posts the SAMLResponse to the service
    provider's ACS. Returns the ACS's answer, redirects followed."""
    if page.status >= 400:
        error = http_error(page.status, page.url)
        # Definitive pre-IDX auth rejection (HTTP 401/403 only — never 404 on a
        # retired app link) when a persisted non-DT Okta session cookie was
        # ACTUALLY transmitted on this request (matching host AND RFC 6265 path):
        # record the exact rejecting host on `error.idp_host` so callers evict
        # only the slot that was actually rejected.
        if (
            page.status in (401, 403)
            and page.sent_seeded_okta_cookie
            and okta_hosts
            and page.url.host in okta_hosts
        ):
            client.use_idp(page.url.host, confirmed=True)
            error.idp_host = page.url.host
            error.okta_session_rejected = True
        raise error

    form = read_saml_form(page.body)
    if form:
        # Okta already had a session and answered with the SAML form straight away.
        client.use_idp(page.url.host, confirmed=True)
        progress(f"{page.url.host} already has a session")
    else:
        state_token = read_state_token(page.body, page.url)
        client.use_idp(page.url.host, confirmed=True)
        resolved = await credentials() if callable(credentials) else credentials
        progress(f"Signing in at {page.url.host}")
        page = await _authenticate(client, _origin(page.url), state_token, resolved, now, progress)
        form = read_saml_form(page.body)

    # OIDC and other redirect-based apps: Okta's success link already led back to
    # the app, which is where the hand-off ends.
    if not form and client.idp_host and page.url.host != client.idp_host:
        return page
    if not form:
        raise OktaSignInError(
            "unexpected_step", f"Okta finished without a SAML form at {where(page.url)}"
        )
    acs = page.url.join(form.action)
    progress(f"Posting the SAML response to {acs.host}")
    return await client.follow(
        acs,
        method="POST",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=urlencode(form.fields),
    )


def device_token_of(
    client: Client,
    previous: str | None,
    device_tokens: Mapping[str, str] | None = None,
) -> str | None:
    """Okta's DT cookie after this sign-in, or the caller's token for the exact IdP host."""
    return _device_token_for_host(client, client.idp_host, previous, device_tokens)


def _device_token_for_host(
    client: Client,
    idp_host: str | None,
    previous: str | None,
    device_tokens: Mapping[str, str] | None = None,
) -> str | None:
    current = client.jar.get(idp_host, "DT") if idp_host else None
    if current:
        return current.value
    if idp_host and device_tokens is not None:
        host_token = device_tokens.get(idp_host.lower())
        if host_token is not None:
            return host_token
    if idp_host and client.owns_scalar_device_token(idp_host):
        return previous
    return None


@asynccontextmanager
async def keeping_device_token(
    client: Client,
    previous: str | None,
    device_tokens: Mapping[str, str] | None = None,
) -> AsyncIterator[None]:
    """If the sign-in inside fails, puts the device token Okta issued on the error."""
    try:
        yield
    except OktaSignInError as error:
        idp_host = error.idp_host or client.idp_host
        error.idp_host = idp_host
        error.device_token = _device_token_for_host(client, idp_host, previous, device_tokens)
        raise


async def _authenticate(
    client: Client,
    origin: httpx.URL,
    state_token: str,
    credentials: Credentials,
    now: Callable[[], float],
    progress: Progress,
) -> Page:
    """Walks the IDX remediations until Okta reports success, then follows Okta's
    success link to the page carrying the SAML form."""
    state = await _post(
        client, origin.join("/idp/idx/introspect"), {"stateToken": state_token}, None
    )
    steps = 0
    while True:
        success = state.get("success")
        if isinstance(success, dict) and success.get("href"):
            return await client.follow(_okta_url(str(success["href"]), origin))
        if steps == MAX_IDX_STEPS:
            raise OktaSignInError(
                "unexpected_step", f"Okta still wants more after {MAX_IDX_STEPS} steps"
            )
        step = await next_step(state, credentials, now())
        progress(_describe(step))
        state = await _post(client, _okta_url(step.href, origin), step.body, step.sends)
        steps += 1


async def _post(client: Client, url: httpx.URL, body: dict[str, Any], sends: Sends) -> IdxState:
    response = await client.send(
        url,
        method="POST",
        headers={"accept": IDX_CONTENT_TYPE, "content-type": IDX_CONTENT_TYPE},
        body=json.dumps(body),
    )
    try:
        data = response.json()
    except ValueError:
        data = None
    state: IdxState | None = data if isinstance(data, dict) else None

    keys = error_keys(state) if state is not None else []
    if response.is_success and state is not None and not keys:
        return state
    if state is None:
        if not response.is_success:
            raise http_error(response.status_code, url)
        raise OktaSignInError("unexpected_step", f"{where(url)} returned an invalid IDX response")
    if response.status_code == 429 or response.status_code >= 500:
        raise http_error(response.status_code, url)

    reason = f" ({', '.join(keys)})" if keys else ""
    if sends in ("identifier", "password"):
        rejected = "username or password" if sends == "password" else "username"
        raise OktaSignInError(
            "credentials_rejected",
            f"Okta rejected the {rejected}{reason}. "
            "Not retried: repeated attempts can lock the account.",
        )
    if sends == "passcode":
        raise OktaSignInError("passcode_rejected", f"Okta rejected the one-time code{reason}")
    if not response.is_success:
        raise http_error(response.status_code, url, reason)
    raise OktaSignInError("unexpected_step", f"Okta reported an error at {where(url)}{reason}")


def _describe(step: IdxStep) -> str:
    if step.form == "identify":
        return "Sending the username" + (" and password" if step.sends == "password" else "")
    if step.sends == "password":
        return "Sending the password"
    if step.sends == "passcode":
        return "Sending a TOTP code"
    if step.form == "select-authenticator-authenticate":
        return "Choosing the TOTP authenticator"
    if step.form == "authenticator-verification-data":
        return "Asking Okta Verify for a TOTP code"
    return "Skipping an optional step"


def _okta_url(href: str, origin: httpx.URL) -> httpx.URL:
    """Credentials only ever go to the Okta host that served the sign-in page."""
    try:
        url = origin.join(href)
    except httpx.InvalidURL:
        url = None
    if url is None or _origin(url) != origin:
        host = url.host if url is not None else "an invalid URL"
        raise OktaSignInError("unexpected_step", f"Okta pointed a form at another host ({host})")
    return url


def http_error(status: int, url: httpx.URL, detail: str = "") -> OktaSignInError:
    return OktaSignInError(f"http_{status}", f"{where(url)} answered HTTP {status}{detail}")


def _origin(url: httpx.URL) -> httpx.URL:
    return httpx.URL(scheme=url.scheme, host=url.host, port=url.port, path="/")


def _https_url(url: str) -> httpx.URL:
    try:
        parsed = httpx.URL(url)
    except httpx.InvalidURL:
        raise ValueError("url is not a valid URL") from None
    if parsed.scheme != "https" or not parsed.host:
        raise ValueError("url must be https")
    return parsed
