"""okta_auth — MCP server for Okta SSO authentication with persistent session management.

Provides tools for AI agents to sign in through Okta over plain HTTP, persist the
target site's cookies, and verify session validity. Sessions are stored per-domain
in ~/.okta-auth/sessions/.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import sys
import time
import weakref
from collections import OrderedDict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any, Optional
from urllib.parse import urlparse

from okta_auth.auth import session_store

if TYPE_CHECKING:
    import httpx
    from mcp.server.mcpserver import MCPServer

    from okta_auth.settings import AppSettings

_LAZY_IMPORTS: dict[str, tuple[str, str]] = {
    "perform_login": ("okta_auth.auth.login", "perform_login"),
    "verify_session": ("okta_auth.auth.login", "verify_session"),
    "StoredCredentials": ("okta_auth.credential_store", "StoredCredentials"),
    "load_stored_credentials": ("okta_auth.credential_store", "load_credentials"),
    "resolve_credentials": ("okta_auth.runtime_credentials", "resolve_credentials"),
    "load_settings": ("okta_auth.settings", "load_settings"),
    "uses_keyring": ("okta_auth.settings", "uses_keyring"),
}

# Pooled per running event loop for the lifetime of an active MCPServer lifespan
# so connections stay warm and are cleanly closed on server shutdown. Calls outside
# a running lifespan use a scoped per-call client instead.
_LIFESPAN_HTTP_CLIENTS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] = (
    weakref.WeakKeyDictionary()
)
_MCP_INSTANCE: MCPServer | None = None

# Bounded verified-session TTL cache keyed strictly by exact
# (url, session_path, st_ino, st_mtime_ns, st_size). Stores
# (verified_at_monotonic, earliest_matched_cookie_expiry, payload) so repeated
# okta_check_session calls on the exact same URL avoid redundant HTTP round-trips
# while automatically invalidating on file replacement/edit, URL change, or cookie expiry.
_SessionFileKey = tuple[str, str, int, int, int]
_VERIFIED_SESSION_TTL_SECONDS = 30.0
_VERIFIED_SESSION_CACHE_MAX = 256
_VERIFIED_SESSION_CACHE: OrderedDict[
    _SessionFileKey, tuple[float, float | None, dict[str, Any]]
] = OrderedDict()


def _session_file_key(url: str) -> _SessionFileKey | None:
    session_path = session_store.get_session_path(url)
    if not session_path:
        return None
    try:
        st = os.stat(session_path)
    except OSError:
        return None
    return (url, session_path, st.st_ino, st.st_mtime_ns, st.st_size)


def _earliest_live_cookie_expiry(url: str, session_path: str) -> tuple[bool, float | None]:
    """Return `(has_live_match, earliest_positive_expiry)` for cookies matching `url`."""
    try:
        with open(session_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return False, None
    if not isinstance(data, dict):
        return False, None

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    req_path = parsed.path or "/"
    now = time.time()
    has_live = False
    earliest: float | None = None
    for item in data.get("cookies") or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("domain", "")).lstrip(".").lower() != host:
            continue
        cookie_path = str(item.get("path") or "/")
        path_matches = req_path == cookie_path or (
            req_path.startswith(cookie_path)
            and (cookie_path.endswith("/") or req_path[len(cookie_path)] == "/")
        )
        if not path_matches:
            continue
        raw_exp = item.get("expires")
        exp = float(raw_exp) if isinstance(raw_exp, (int, float)) and raw_exp > 0 else None
        if exp is not None and exp <= now:
            continue
        has_live = True
        if exp is not None and (earliest is None or exp < earliest):
            earliest = exp
    return has_live, earliest


def _get_verified_cache(url: str) -> dict[str, Any] | None:
    key = _session_file_key(url)
    if key is None:
        return None
    entry = _VERIFIED_SESSION_CACHE.get(key)
    if entry is None:
        return None
    verified_at, earliest_expiry, payload = entry
    if (time.monotonic() - verified_at) >= _VERIFIED_SESSION_TTL_SECONDS:
        _VERIFIED_SESSION_CACHE.pop(key, None)
        return None
    if earliest_expiry is not None and time.time() >= earliest_expiry:
        _VERIFIED_SESSION_CACHE.pop(key, None)
        return None
    _VERIFIED_SESSION_CACHE.move_to_end(key)
    return dict(payload)


def _put_verified_cache(
    url: str,
    payload: dict[str, Any],
    *,
    expected_key: _SessionFileKey | None = None,
) -> None:
    key = _session_file_key(url)
    if key is None:
        return
    if expected_key is not None and key != expected_key:
        return
    has_live, earliest_expiry = _earliest_live_cookie_expiry(url, key[1])
    if not has_live:
        return
    # Re-verify identity after reading so concurrent replacement never publishes stale data.
    if _session_file_key(url) != key:
        return
    _VERIFIED_SESSION_CACHE[key] = (time.monotonic(), earliest_expiry, dict(payload))
    _VERIFIED_SESSION_CACHE.move_to_end(key)
    while len(_VERIFIED_SESSION_CACHE) > _VERIFIED_SESSION_CACHE_MAX:
        _VERIFIED_SESSION_CACHE.popitem(last=False)


def _invalidate_verified_cache(url: str | None = None) -> None:
    if url is None:
        _VERIFIED_SESSION_CACHE.clear()
        return
    domain_key = session_store._domain_key(url)
    target_path = str(session_store._session_path(domain_key))
    for key in [k for k in _VERIFIED_SESSION_CACHE if k[0] == url or k[1] == target_path]:
        _VERIFIED_SESSION_CACHE.pop(key, None)


def __getattr__(name: str) -> Any:
    if name == "mcp":
        server = _get_mcp()
        globals()["mcp"] = server
        return server
    target = _LAZY_IMPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def _attr(name: str) -> Any:
    return getattr(sys.modules[__name__], name)


@asynccontextmanager
async def _server_lifespan(_server: Any) -> AsyncIterator[None]:
    """Own the pooled httpx.AsyncClient for the MCP server's lifespan and close it on exit."""
    from okta_auth.core.client import make_http_client

    loop = asyncio.get_running_loop()
    client = make_http_client()
    previous = _LIFESPAN_HTTP_CLIENTS.get(loop)
    _LIFESPAN_HTTP_CLIENTS[loop] = client
    try:
        yield
    finally:
        if _LIFESPAN_HTTP_CLIENTS.get(loop) is client:
            if previous is not None and not previous.is_closed:
                _LIFESPAN_HTTP_CLIENTS[loop] = previous
            else:
                _LIFESPAN_HTTP_CLIENTS.pop(loop, None)
        await client.aclose()


@asynccontextmanager
async def _http_client_scope() -> AsyncIterator[httpx.AsyncClient]:
    """Yield the active MCP lifespan client when running inside a server, or a
    scoped client closed immediately after the call."""
    loop = asyncio.get_running_loop()
    shared = _LIFESPAN_HTTP_CLIENTS.get(loop)
    if shared is not None and not shared.is_closed:
        yield shared
        return
    from okta_auth.core.client import make_http_client

    async with make_http_client() as client:
        yield client


class _MissingCredentialsError(Exception):
    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__("missing credentials")
        self.payload = payload


def _missing_credentials_payload(url: str, app_settings: AppSettings) -> dict[str, Any]:
    provider_hint = "run `okta config`."
    if app_settings.credential_provider == "op" and app_settings.op_env_file:
        provider_hint = (
            "run `op run --env-file="
            f"{app_settings.op_env_file} -- uvx --from okta-auth-cli okta-auth`."
        )
    return {
        "success": False,
        "domain_key": None,
        "message": (
            "username and password are required. Pass them as arguments, set "
            f"OKTA_USERNAME / OKTA_PASSWORD, or {provider_hint}"
        ),
        "url": url,
    }


def _resolve_server_credentials(
    username: Optional[str],
    password: Optional[str],
    totp_secret: Optional[str],
    app_settings: AppSettings,
) -> Any:
    has_all_direct = bool(
        (username or os.environ.get("OKTA_USERNAME"))
        and (password or os.environ.get("OKTA_PASSWORD"))
        and (totp_secret or os.environ.get("OKTA_TOTP_SECRET"))
    )
    stored_cls = _attr("StoredCredentials")
    stored_credentials = (
        stored_cls()
        if has_all_direct or not _attr("uses_keyring")(app_settings)
        else _attr("load_stored_credentials")()
    )
    return _attr("resolve_credentials")(
        explicit_username=username,
        explicit_password=password,
        explicit_totp_secret=totp_secret,
        app_settings=app_settings,
        stored_credentials=stored_credentials,
    )


# ── Tools ─────────────────────────────────────────────────────────────────────


async def okta_login(
    url: str,
    username: Optional[str] = None,
    password: Optional[str] = None,
    totp_secret: Optional[str] = None,
) -> str:
    """Authenticate to a website via Okta SSO and persist the session.

    Signs in over plain HTTP (no browser): follows the URL to Okta, answers Okta
    Identity Engine with the password and a TOTP code if configured, posts the SAML
    response back, and saves the site's cookies. Sessions are stored per-domain in
    ~/.okta-auth/sessions/. Only TOTP second factors work; push, SMS and email don't.

    Never retry automatically when error_code is "credentials_rejected": Okta locks
    the account after a few failed attempts. Ask the user to fix the credentials.

    Credentials are resolved in order: explicit parameter → environment variable
    → OS keyring when the local provider is set to `keyring`. When the provider
    is set to `op`, launch the server through `op run` so the environment is
    populated at process start.

    Args:
        url: Target URL to authenticate against (e.g., 'https://portal.company.com').
        username: Okta username or email. Falls back to OKTA_USERNAME or stored keyring data.
        password: Okta password. Falls back to OKTA_PASSWORD or stored keyring data.
        totp_secret: Base32 TOTP secret for automated MFA. Falls back to OKTA_TOTP_SECRET or stored keyring data.

    Returns:
        JSON: {"success": bool, "domain_key": str|null, "message": str, "url": str}
        On failure also "error_code": credentials_rejected, passcode_rejected,
        mfa_unsupported, unexpected_step, handoff_failed, network, http_<n>, or null.
    """
    perform_login_fn = _attr("perform_login")
    from okta_auth.auth import login as login_mod

    is_real_login = perform_login_fn is login_mod.perform_login
    _invalidate_verified_cache(url)
    app_settings = _attr("load_settings")()
    req_user, explicit = login_mod.okta_session_read_options(
        username=username,
        password=password,
    )
    is_default_account = not explicit
    # If a live persisted Okta IdP session matching the active account exists on
    # disk, defer keyring/1Password credential resolution until Okta actually
    # requires IDX authentication.
    if (
        is_real_login
        and not username
        and not password
        and session_store.read_okta_session(url, username=req_user, explicit_credentials=explicit)
    ):
        from okta_auth.core.idx import Credentials

        async def lazy_credentials() -> Credentials:
            creds = _resolve_server_credentials(username, password, totp_secret, app_settings)
            if not creds.username or not creds.password:
                raise _MissingCredentialsError(_missing_credentials_payload(url, app_settings))
            return Credentials(creds.username, creds.password, creds.totp_secret, creds.totp_code())

        try:
            async with _http_client_scope() as http_client:
                result = await perform_login_fn(
                    url=url,
                    credentials_resolver=lazy_credentials,
                    http_client=http_client,
                    is_default_account=is_default_account,
                )
        except _MissingCredentialsError as missing:
            return json.dumps(missing.payload, indent=2)
        if result.get("success"):
            _put_verified_cache(
                url,
                {
                    "valid": True,
                    "domain_key": result.get("domain_key"),
                    "message": "Session is active",
                    "url": url,
                },
            )
        return json.dumps(result, indent=2)

    credentials = _resolve_server_credentials(username, password, totp_secret, app_settings)
    resolved_username, resolved_password = credentials.username, credentials.password

    if not resolved_username or not resolved_password:
        return json.dumps(_missing_credentials_payload(url, app_settings), indent=2)

    kwargs: dict[str, Any] = {
        "url": url,
        "username": resolved_username,
        "password": resolved_password,
        "totp_secret": credentials.totp_secret,
        "totp_code": credentials.totp_code(),
    }
    if is_real_login:
        async with _http_client_scope() as http_client:
            kwargs["http_client"] = http_client
            kwargs["is_default_account"] = is_default_account
            result = await perform_login_fn(**kwargs)
    else:
        result = await perform_login_fn(**kwargs)
    if is_real_login and result.get("success"):
        _put_verified_cache(
            url,
            {
                "valid": True,
                "domain_key": result.get("domain_key"),
                "message": "Session is active",
                "url": url,
            },
        )
    return json.dumps(result, indent=2)


async def okta_check_session(url: str, force_refresh: bool = False) -> str:
    """Verify if a stored session for a URL is still valid.

    Requests the URL with live stored cookies and checks for a successful
    response on the same host without a login form. Results for active sessions
    are cached briefly in memory (validated against the exact URL, session file
    mtime, and matched cookie expiry) unless `force_refresh` is True.

    Args:
        url: URL to verify session against. Must match the URL used during login.
        force_refresh: Skip the in-memory verified-session TTL cache and verify live.

    Returns:
        JSON: {"valid": bool, "domain_key": str|null, "message": str, "url": str}
    """
    verify_fn = _attr("verify_session")
    from okta_auth.auth import login as login_mod

    is_real_verify = verify_fn is login_mod.verify_session
    if is_real_verify and not force_refresh:
        cached = _get_verified_cache(url)
        if cached is not None:
            return json.dumps(cached, indent=2)

    if is_real_verify:
        before_key = _session_file_key(url)
        async with _http_client_scope() as http_client:
            result = await verify_fn(url=url, http_client=http_client)
        if result.get("valid") and before_key is not None:
            _put_verified_cache(url, result, expected_key=before_key)
        else:
            _invalidate_verified_cache(url)
    else:
        result = await verify_fn(url=url)
    return json.dumps(result, indent=2)


async def okta_list_sessions() -> str:
    """List all stored authentication sessions.

    Returns metadata for every saved session including the domain, when it was
    saved, and cookie/origin counts. Does NOT verify if sessions are still valid —
    use okta_check_session for that.

    Returns:
        JSON: {"count": int, "sessions": [{url, domain_key, saved_at_iso, cookie_count, origin_count}]}
    """
    sessions = session_store.list_sessions()
    return json.dumps({"count": len(sessions), "sessions": sessions}, indent=2)


async def okta_delete_session(url: str) -> str:
    """Delete a stored session for a given URL.

    Removes the session file and metadata from ~/.okta-auth/sessions/.
    The agent will need to re-authenticate to access the service again.

    Args:
        url: URL whose stored session should be deleted.

    Returns:
        JSON: {"deleted": bool, "message": str, "url": str}
    """
    _invalidate_verified_cache(url)
    try:
        deleted = session_store.delete_session(url)
    except OSError as exc:
        return json.dumps(
            {
                "deleted": False,
                "message": f"Failed to delete session: {exc}",
                "url": url,
            },
            indent=2,
        )
    msg = "Session deleted" if deleted else "No session found for this URL"
    return json.dumps({"deleted": deleted, "message": msg, "url": url}, indent=2)


async def okta_get_cookies(
    url: str,
    domain_filter: Optional[str] = None,
) -> str:
    """Retrieve cookies from a stored session.

    Returns the raw cookie data from a stored session. Useful for making
    authenticated HTTP requests.

    Args:
        url: URL whose stored session cookies to retrieve.
        domain_filter: Optional domain substring to filter cookies (e.g., 'okta.com').

    Returns:
        JSON: {"count": int, "cookies": [{name, value, domain, path, ...}], "url": str}
        Error: {"error": str, "url": str}
    """
    session_path = session_store.get_session_path(url)
    if not session_path:
        return json.dumps(
            {
                "error": "No stored session found for this URL",
                "url": url,
            },
            indent=2,
        )

    try:
        with open(session_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as exc:
        return json.dumps(
            {
                "error": f"Failed to read session file: {exc}",
                "url": url,
            },
            indent=2,
        )

    cookies = data.get("cookies", [])
    if domain_filter:
        cookies = [c for c in cookies if domain_filter.lower() in c.get("domain", "").lower()]

    return json.dumps(
        {
            "count": len(cookies),
            "cookies": cookies,
            "url": url,
        },
        indent=2,
    )


def _get_mcp() -> MCPServer:
    global _MCP_INSTANCE
    if _MCP_INSTANCE is not None:
        return _MCP_INSTANCE
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations

    server = MCPServer("okta_auth", lifespan=_server_lifespan)
    server.tool(
        name="okta_login",
        annotations=ToolAnnotations(
            title="Okta SSO Login",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
    )(okta_login)
    server.tool(
        name="okta_check_session",
        annotations=ToolAnnotations(
            title="Check Okta Session Validity",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
    )(okta_check_session)
    server.tool(
        name="okta_list_sessions",
        annotations=ToolAnnotations(
            title="List Stored Sessions",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
    )(okta_list_sessions)
    server.tool(
        name="okta_delete_session",
        annotations=ToolAnnotations(
            title="Delete Stored Session",
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=True,
            open_world_hint=False,
        ),
    )(okta_delete_session)
    server.tool(
        name="okta_get_cookies",
        annotations=ToolAnnotations(
            title="Get Session Cookies",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
    )(okta_get_cookies)
    _MCP_INSTANCE = server
    return server


def main() -> None:
    _get_mcp().run()


if __name__ == "__main__":
    main()
