from __future__ import annotations

import logging
import re
import weakref
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from http.cookiejar import DefaultCookiePolicy

import httpx

from .cookies import Cookie, CookieJar
from .errors import OktaSignInError, where


@dataclass(frozen=True)
class ViaHop:
    host: str
    has_okta_header: bool = False
    set_okta_cookie: bool = False
    set_any_cookie: bool = False
    is_auth_endpoint: bool = False


@dataclass
class Page:
    url: httpx.URL
    status: int
    headers: httpx.Headers
    body: str
    # Hosts the redirects passed through before this page, in order.
    via: list[str] = field(default_factory=list)
    # Per-hop signals captured during follow(), aligned with `via`.
    via_hops: list[ViaHop] = field(default_factory=list)
    # Cookies set by the starting host during follow() (used to isolate live SP
    # SAML-transaction cookies from stale disk cookies on failed-probe handoff).
    target_set_cookies: list[Cookie] = field(default_factory=list)
    # True if the request that produced this page actually sent at least one
    # seeded non-DT Okta session cookie matching both host and RFC 6265 path.
    sent_seeded_okta_cookie: bool = False


MAX_REDIRECTS = 10
TIMEOUT_SECONDS = 15.0
USER_AGENT = "okta-auth-cli (+https://github.com/bunizao/okta-auth)"
_REDIRECT_STATUSES = frozenset((301, 302, 303, 307, 308))
_OKTA_HOST_RE = re.compile(r"(^|\.)okta(preview|-emea)?\.com$", re.IGNORECASE)
_AUTH_ENDPOINT_RE = re.compile(r"/(oauth2|sso)/", re.IGNORECASE)
_OKTA_COOKIE_NAMES = frozenset(("sid", "idx", "DT"))
_ISOLATED_HTTP_CLIENTS: weakref.WeakSet[httpx.AsyncClient] = weakref.WeakSet()

# httpx logs every request's full URL at INFO, query string included: Okta's
# stateToken and the SAMLRequest. Any app that turns on INFO logging (the MCP server
# does) would print them, so keep httpx's logger at WARNING.
logging.getLogger("httpx").setLevel(logging.WARNING)


def make_http_client(transport: httpx.AsyncBaseTransport | None = None) -> httpx.AsyncClient:
    """Create an httpx.AsyncClient with manual redirects and httpx's jar disabled."""
    client = httpx.AsyncClient(
        transport=transport,
        follow_redirects=False,
        timeout=TIMEOUT_SECONDS,
    )
    # httpx's AsyncClient copies any passed httpx.Cookies into a fresh default
    # CookieJar, so install the reject-all policy directly on client.cookies.jar
    # so httpx refuses every cookie and only our CookieJar is ever in play.
    client.cookies.jar.set_policy(DefaultCookiePolicy(allowed_domains=[]))
    _ISOLATED_HTTP_CLIENTS.add(client)
    return client


class Client:
    """One sign-in's worth of HTTP: a host-scoped cookie jar, manual redirects, a
    timeout per request, and HTTPS only."""

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None,
        now: Callable[[], float],
        device_token: str | None = None,
        *,
        device_tokens: Mapping[str, str] | None = None,
        okta_hosts: frozenset[str] | set[str] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.jar = CookieJar(now)
        self._now = now
        # The Okta host, once known. It is the only host that gets the device token.
        self.idp_host: str | None = None
        self._idp_confirmed = False
        self._confirmed_idp_hosts: set[str] = set()
        self._scalar_device_token_host: str | None = None
        self._dt_seeded_hosts: set[str] = set()
        self._seeded_okta_cookies: list[Cookie] = []
        self._last_sent_seeded_okta_cookie = False
        self._last_hop: ViaHop | None = None
        # Last IdP host to which a seeded non-DT Okta session cookie was actually sent.
        self.seeded_idp_host: str | None = None
        # Pre-probe `(okta_session, okta_users, okta_revisions)` snapshot carried
        # from verify_or_probe_session into perform_login so CAS eviction always
        # checks the exact pre-probe revision instead of re-reading after the probe.
        self.seeded_okta_state: tuple[list[Cookie], dict[str, str], dict[str, str]] | None = None
        self._last_stored_cookies: list[Cookie] = []
        self._device_token = device_token
        self._device_tokens = device_tokens
        self._okta_hosts = okta_hosts
        self._owns_http = http_client is None
        if http_client is not None:
            if http_client not in _ISOLATED_HTTP_CLIENTS:
                raise ValueError(
                    "http_client must be created with make_http_client(); "
                    "pass transport= to customize requests"
                )
            self._http = http_client
        else:
            self._http = make_http_client(transport)

    @property
    def has_confirmed_idp(self) -> bool:
        return self._idp_confirmed

    def has_confirmed_idp_host(self, host: str) -> bool:
        return host.lower() in self._confirmed_idp_hosts

    def owns_scalar_device_token(self, host: str) -> bool:
        return self._scalar_device_token_host == host.lower()

    def record_seeded_okta_cookie(self, cookie: Cookie) -> None:
        self.jar.set(cookie)
        if cookie.name != "DT":
            self._seeded_okta_cookies.append(cookie)

    def _will_send_seeded_okta_cookie(self, url: httpx.URL) -> bool:
        if not self._seeded_okta_cookies:
            return False
        host = url.host
        path = url.raw_path.partition(b"?")[0].decode("ascii") or "/"
        for sc in self._seeded_okta_cookies:
            if sc.domain != host:
                continue
            p = sc.path
            if path == p or (path.startswith(p) and (p.endswith("/") or path[len(p)] == "/")):
                live = self.jar.get(host, sc.name, p)
                if live is not None and live.value == sc.value:
                    return True
        return False

    async def __aenter__(self) -> Client:
        return self

    async def __aexit__(self, *_: object) -> None:
        if self._owns_http:
            await self._http.aclose()

    def use_idp(self, host: str, *, confirmed: bool = True) -> None:
        normalized = host.lower()
        if not confirmed and self.idp_host:
            return
        self.idp_host = host
        if confirmed:
            self._idp_confirmed = True
            self._confirmed_idp_hosts.add(normalized)
            # Always consume/bind the scalar fallback on the VERY FIRST confirmed IdP
            # host — even when that host already has its own scoped `device_tokens[A]` —
            # so an `A -> B` redirect where `B` has no scoped token NEVER leaks the
            # legacy app-host device token onto `B`.
            if self._scalar_device_token_host is None:
                self._scalar_device_token_host = normalized
        if normalized in self._dt_seeded_hosts:
            return
        # Prefer exact host-keyed token from `device_tokens`. Fall back to scalar
        # `device_token` ONLY on the first confirmed IdP host (`_scalar_device_token_host`).
        token: str | None = (
            self._device_tokens.get(normalized) if self._device_tokens is not None else None
        )
        if (
            token is None
            and self._device_token
            and confirmed
            and self._scalar_device_token_host == normalized
        ):
            token = self._device_token
        if token is not None or confirmed:
            self._dt_seeded_hosts.add(normalized)
        if token and not any(c.name == "DT" for c in self.jar.list(host)):
            self.jar.set(
                Cookie(
                    name="DT",
                    value=token,
                    domain=host,
                    path="/",
                    secure=True,
                    http_only=True,
                )
            )

    async def send(
        self,
        url: httpx.URL,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        body: str | None = None,
        skip_redirect_body: bool = False,
    ) -> httpx.Response:
        if url.scheme != "https":
            raise OktaSignInError(
                "unexpected_step", f"refusing a plain-HTTP request to {where(url)}"
            )
        # The service provider hands its AuthnRequest to the identity provider, so
        # the host that receives SAMLRequest (or matches a saved Okta session /
        # Okta domain) is Okta. Knowing that before the first request lets Okta
        # see DT from the start and tracks cross-IdP hops cleanly without ever
        # treating a pre-upgrade app hostname in `device_tokens` as an IdP.
        if (
            "SAMLRequest" in url.params
            or (self._okta_hosts and url.host in self._okta_hosts)
            or url.host.lower() in self._confirmed_idp_hosts
            or bool(_OKTA_HOST_RE.search(url.host))
        ):
            self.use_idp(url.host, confirmed=True)

        request_headers = httpx.Headers(headers)
        if "user-agent" not in request_headers:
            request_headers["user-agent"] = USER_AGENT
        self._last_sent_seeded_okta_cookie = self._will_send_seeded_okta_cookie(url)
        if self._last_sent_seeded_okta_cookie:
            self.seeded_idp_host = url.host
        cookie = self.jar.header(url)
        if cookie:
            request_headers["cookie"] = cookie

        # Built by hand rather than with client.build_request, which would merge
        # httpx's cookie jar into the request.
        request = httpx.Request(
            method,
            url,
            headers=request_headers,
            content=body.encode() if body is not None else None,
        )
        try:
            if skip_redirect_body:
                response = await self._http.send(request, follow_redirects=False, stream=True)
                try:
                    is_redirect = response.status_code in _REDIRECT_STATUSES and bool(
                        response.headers.get("location")
                    )
                    if not is_redirect:
                        await response.aread()
                finally:
                    await response.aclose()
            else:
                response = await self._http.send(request, follow_redirects=False)
        except httpx.TimeoutException:
            # `from None`: httpx's own message may carry the full URL, query included.
            raise OktaSignInError("network", f"request to {where(url)} timed out") from None
        except httpx.HTTPError:
            raise OktaSignInError("network", f"request to {where(url)} failed") from None
        self._last_stored_cookies = self.jar.store(url, response.headers)
        has_okta_header = bool(response.headers.get("x-okta-request-id"))
        if has_okta_header:
            self.use_idp(url.host, confirmed=True)
        now = self._now()
        live_non_empty = [
            c
            for c in self._last_stored_cookies
            if c.value and (c.expires is None or c.expires > now)
        ]
        self._last_hop = ViaHop(
            host=url.host,
            has_okta_header=has_okta_header,
            set_okta_cookie=any(c.name in _OKTA_COOKIE_NAMES for c in live_non_empty),
            set_any_cookie=bool(live_non_empty),
            is_auth_endpoint=("SAMLRequest" in url.params)
            or bool(_AUTH_ENDPOINT_RE.search(url.path)),
        )
        return response

    async def follow(
        self,
        url: httpx.URL,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        body: str | None = None,
    ) -> Page:
        """Preserves POSTs on same-origin 307/308 redirects, but never replays a SAML
        response to a different origin. Ordinary form redirects switch to GET."""
        start_host = url.host
        target_set_cookies: list[Cookie] = []
        via: list[str] = []
        via_hops: list[ViaHop] = []
        for _ in range(MAX_REDIRECTS + 1):
            response = await self.send(
                url, method=method, headers=headers, body=body, skip_redirect_body=True
            )
            hop_info = self._last_hop or ViaHop(
                host=url.host,
                has_okta_header=bool(response.headers.get("x-okta-request-id")),
                is_auth_endpoint=("SAMLRequest" in url.params)
                or bool(_AUTH_ENDPOINT_RE.search(url.path)),
            )
            if url.host == start_host and self._last_stored_cookies:
                target_set_cookies.extend(self._last_stored_cookies)
            location = response.headers.get("location")
            if response.status_code in _REDIRECT_STATUSES and location:
                try:
                    next_url = url.join(location)
                except httpx.InvalidURL:
                    raise OktaSignInError(
                        "unexpected_step", f"{where(url)} redirected to an invalid URL"
                    ) from None
                preserve = response.status_code in (307, 308)
                same_origin = (url.scheme, url.host, url.port) == (
                    next_url.scheme,
                    next_url.host,
                    next_url.port,
                )
                if preserve and not same_origin and method.upper() not in ("GET", "HEAD"):
                    raise OktaSignInError(
                        "unexpected_step",
                        f"refusing to replay a form to another origin ({where(next_url)})",
                    )
                via.append(url.host)
                via_hops.append(hop_info)
                url = next_url
                if not preserve:
                    method, headers, body = "GET", None, None
                continue
            return Page(
                url=url,
                status=response.status_code,
                headers=response.headers,
                body=response.text,
                via=via,
                via_hops=via_hops,
                target_set_cookies=target_set_cookies,
                sent_seeded_okta_cookie=self._last_sent_seeded_okta_cookie,
            )
        raise OktaSignInError(
            "unexpected_step", f"more than {MAX_REDIRECTS} redirects, last at {where(url)}"
        )
