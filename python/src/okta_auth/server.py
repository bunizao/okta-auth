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
from typing import TYPE_CHECKING, Any, Literal, Optional
from urllib.parse import urlsplit, urlunsplit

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
    session_path = session_store.get_session_path(session_store.normalize_lookup_url(url))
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

    lookup_url = session_store.normalize_lookup_url(url)
    parsed = urlsplit(lookup_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    req_path = session_store.encoded_request_path(lookup_url)
    now = time.time()
    has_live = False
    earliest: float | None = None
    for item in data.get("cookies") or []:
        if not isinstance(item, dict):
            continue
        if item.get("secure") is True and scheme != "https":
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
        exp = (
            float(raw_exp)
            if not isinstance(raw_exp, bool) and isinstance(raw_exp, (int, float)) and raw_exp > 0
            else None
        )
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
    domain_key = session_store._domain_key(session_store.normalize_lookup_url(url))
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


def _missing_credentials_payload(
    url: str,
    app_settings: AppSettings,
    provider_error: str | None = None,
) -> dict[str, Any]:
    provider_hint = "run `okta config`."
    if app_settings.credential_provider == "op" and app_settings.op_env_file:
        provider_hint = (
            "run `op run --env-file="
            f"{app_settings.op_env_file} -- uvx --from okta-auth-cli okta-auth`."
        )
    message = (
        "username and password are required. Pass them as arguments, set "
        f"OKTA_USERNAME / OKTA_PASSWORD, or {provider_hint}"
    )
    if provider_error:
        message = f"{provider_error}. {message}"
    return {
        "success": False,
        "domain_key": None,
        "message": message,
        "url": _strip_query_string(url),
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


def _sanitize_payload(payload: dict[str, Any], *, raw_url: str | None = None) -> dict[str, Any]:
    updated: dict[str, Any] | None = None
    payload_url = payload.get("url")
    source_url = (
        raw_url if raw_url is not None else (payload_url if isinstance(payload_url, str) else None)
    )
    raw_domain_key = payload.get("domain_key")
    source_domain_key = raw_domain_key if isinstance(raw_domain_key, str) else None
    if isinstance(payload_url, str):
        safe_url = _strip_query_string(payload_url)
        if safe_url != payload_url:
            updated = {**payload, "url": safe_url}
    if source_domain_key is not None and "@" in source_domain_key:
        safe_domain_key = source_domain_key.rsplit("@", 1)[1]
        updated = {**(updated or payload), "domain_key": safe_domain_key}
    for text_key in ("message", "error"):
        raw_text = payload.get(text_key)
        if isinstance(raw_text, str):
            safe_text = session_store.redact_userinfo_in_text(
                raw_text, source_url, source_domain_key
            )
            if safe_text != raw_text:
                updated = {**(updated or payload), text_key: safe_text}
    return updated if updated is not None else payload


def _dumps(data: Any) -> str:
    if isinstance(data, dict):
        data = _sanitize_payload(data)
    return json.dumps(data, separators=(",", ":"))


def _strip_query_string(url: str) -> str:
    if not url:
        return url
    parsed = urlsplit(session_store.normalize_lookup_url(url))
    netloc = parsed.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))


def _trim_session_meta(session: dict[str, Any]) -> dict[str, Any]:
    item: dict[str, Any] = {}
    for key, value in session.items():
        if key == "saved_at":
            continue
        if key == "session_file_exists" and value is True:
            continue
        if key == "url" and isinstance(value, str):
            value = _strip_query_string(value)
        elif key == "domain_key" and isinstance(value, str) and "@" in value:
            value = value.rsplit("@", 1)[1]
        item[key] = value
    return item


def _compact_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Strip redundant Pydantic `title` keys and compact nullable `anyOf` while
    preserving JSON Schema nullability for optional parameters."""
    out: dict[str, Any] = {}
    for key, value in schema.items():
        if key == "title":
            continue
        if key == "properties" and isinstance(value, dict):
            out[key] = {
                prop_name: _compact_schema(prop_schema)
                if isinstance(prop_schema, dict)
                else prop_schema
                for prop_name, prop_schema in value.items()
            }
        elif isinstance(value, dict):
            out[key] = _compact_schema(value)
        elif isinstance(value, list):
            out[key] = [_compact_schema(item) if isinstance(item, dict) else item for item in value]
        else:
            out[key] = value

    any_of = out.get("anyOf")
    if isinstance(any_of, list) and len(any_of) == 2:
        non_null = [item for item in any_of if item != {"type": "null"}]
        if (
            len(non_null) == 1
            and isinstance(non_null[0], dict)
            and set(non_null[0].keys()) == {"type"}
            and isinstance(non_null[0]["type"], str)
        ):
            out.pop("anyOf")
            out["type"] = [non_null[0]["type"], "null"]
    return out


def _cookie_header_for_url(url: str, cookies: list[dict[str, Any]]) -> tuple[int, str]:
    lookup_url = session_store.normalize_lookup_url(url)
    parsed = urlsplit(lookup_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    req_path = session_store.encoded_request_path(lookup_url)
    if not host:
        return 0, ""
    # Exact-host matching only (consistent with okta_auth's host-scoped cookie policy),
    # deduplicated by (name, path) and ordered longest path first.
    by_key: dict[tuple[str, str], tuple[str, str, str]] = {}
    for c in cookies:
        name = c.get("name")
        value = c.get("value")
        if not isinstance(name, str) or not name or not isinstance(value, str):
            continue
        if c.get("secure") is True and scheme != "https":
            continue
        domain = str(c.get("domain") or "").lstrip(".").lower()
        if not domain or domain != host:
            continue
        path = str(c.get("path") or "/")
        if req_path == path or (
            req_path.startswith(path) and (path.endswith("/") or req_path[len(path)] == "/")
        ):
            by_key[(name, path)] = (name, value, path)
    matched = sorted(by_key.values(), key=lambda entry: len(entry[2]), reverse=True)
    return len(matched), "; ".join(f"{name}={value}" for name, value, _ in matched)


# ── Tools ─────────────────────────────────────────────────────────────────────


async def okta_login(
    url: str,
    username: Optional[str] = None,
    password: Optional[str] = None,
    totp_secret: Optional[str] = None,
) -> str:
    """Authenticate to url via Okta SSO (plain HTTP) and save cookies. Credentials: args -> OKTA_* env -> keyring (or op run). TOTP MFA only (others fail mfa_unsupported). Never retry on error_code='credentials_rejected' (locks account); ask user to fix credentials."""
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
                raise _MissingCredentialsError(
                    _missing_credentials_payload(
                        url,
                        app_settings,
                        getattr(creds, "provider_error", None),
                    )
                )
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
            return _dumps(missing.payload)
        if result.get("success"):
            _put_verified_cache(
                url,
                {
                    "valid": True,
                    "domain_key": result.get("domain_key"),
                    "message": "Session is active",
                    "url": _strip_query_string(url),
                },
            )
        return _dumps(result)

    credentials = _resolve_server_credentials(username, password, totp_secret, app_settings)
    resolved_username, resolved_password = credentials.username, credentials.password

    if not resolved_username or not resolved_password:
        return _dumps(
            _missing_credentials_payload(
                url,
                app_settings,
                getattr(credentials, "provider_error", None),
            )
        )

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
                "url": _strip_query_string(url),
            },
        )
    return _dumps(result)


async def okta_check_session(url: str, force_refresh: bool = False) -> str:
    """Check if stored cookies for url are active (2xx same-host, non-login). Briefly cached per exact URL/mtime/expiry; pass force_refresh=true to verify live."""
    verify_fn = _attr("verify_session")
    from okta_auth.auth import login as login_mod

    lookup_url = session_store.normalize_lookup_url(url)
    is_real_verify = verify_fn is login_mod.verify_session
    if is_real_verify and not force_refresh:
        cached = _get_verified_cache(lookup_url)
        if cached is not None:
            return _dumps(cached)

    if is_real_verify:
        before_key = _session_file_key(lookup_url)
        async with _http_client_scope() as http_client:
            result = await verify_fn(url=lookup_url, http_client=http_client)
        if result.get("valid") and before_key is not None:
            _put_verified_cache(
                lookup_url,
                _sanitize_payload(result, raw_url=url),
                expected_key=before_key,
            )
        else:
            _invalidate_verified_cache(lookup_url)
    else:
        result = await verify_fn(url=lookup_url)
    return _dumps(_sanitize_payload(result, raw_url=url))


async def okta_list_sessions() -> str:
    """List saved sessions without verifying validity (use okta_check_session to verify)."""
    sessions = [_trim_session_meta(s) for s in session_store.list_sessions()]
    return _dumps({"count": len(sessions), "sessions": sessions})


async def okta_delete_session(url: str) -> str:
    """Delete the saved session and Okta IdP session for url."""
    safe_url = _strip_query_string(url)
    _invalidate_verified_cache(url)
    try:
        deleted = session_store.delete_session(url)
    except OSError as exc:
        err_msg = session_store.redact_userinfo_in_text(f"Failed to delete session: {exc}", url)
        return _dumps(
            {
                "deleted": False,
                "message": err_msg,
                "url": safe_url,
            }
        )
    msg = "Session deleted" if deleted else "No session found for this URL"
    return _dumps({"deleted": deleted, "message": msg, "url": safe_url})


async def okta_get_cookies(
    url: str,
    domain_filter: Optional[str] = None,
    format: Literal["json", "header", "names"] = "json",
) -> str:
    """Get live cookies for url. format: 'json' (default), 'header' (Cookie header), or 'names' (names only, no secret values)."""
    safe_url = _strip_query_string(url)
    lookup_url = session_store.normalize_lookup_url(url)
    session_path = session_store.get_session_path(lookup_url)
    if not session_path:
        return _dumps({"error": "No stored session found for this URL", "url": safe_url})

    try:
        with open(session_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as exc:
        err_msg = session_store.redact_userinfo_in_text(f"Failed to read session file: {exc}", url)
        return _dumps({"error": err_msg, "url": safe_url})

    now = time.time()
    raw_cookies = data.get("cookies") if isinstance(data, dict) else None
    cookies: list[dict[str, Any]] = []
    for c in raw_cookies or []:
        if not isinstance(c, dict):
            continue
        exp = c.get("expires")
        if not isinstance(exp, bool) and isinstance(exp, (int, float)) and exp > 0 and exp <= now:
            continue
        if domain_filter and domain_filter.lower() not in str(c.get("domain", "")).lower():
            continue
        cookies.append(c)

    if format == "header":
        count, header = _cookie_header_for_url(lookup_url, cookies)
        return _dumps({"count": count, "header": header, "url": safe_url})
    if format == "names":
        names = list(
            dict.fromkeys(
                str(c.get("name")) for c in cookies if isinstance(c.get("name"), str) and c["name"]
            )
        )
        return _dumps({"count": len(names), "names": names, "url": safe_url})
    if format != "json":
        return _dumps({"error": f"Unsupported format: {format}", "url": safe_url})

    return _dumps({"count": len(cookies), "cookies": cookies, "url": safe_url})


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
    for tool in server._tool_manager.list_tools():
        tool.parameters = _compact_schema(tool.parameters)
    _MCP_INSTANCE = server
    return server


def main() -> None:
    _get_mcp().run()


if __name__ == "__main__":
    main()
