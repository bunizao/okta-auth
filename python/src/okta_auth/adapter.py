"""Local adapter API for reusing okta-auth sessions from other CLIs."""

from __future__ import annotations

import importlib
import json
import os
import sys
import time
from functools import lru_cache
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse, urlsplit

from okta_auth.auth import session_store
from okta_auth.auth.session_store import get_session_path

if TYPE_CHECKING:
    import httpx

    from okta_auth.settings import AppSettings

_LAZY_IMPORTS: dict[str, tuple[str, str]] = {
    "perform_login": ("okta_auth.auth.login", "perform_login"),
    "verify_session": ("okta_auth.auth.login", "verify_session"),
    "resolve_credentials": ("okta_auth.runtime_credentials", "resolve_credentials"),
}

# In-memory cookie cache validated by (st_mtime_ns, st_size): stores both the
# raw cookie list and a pre-indexed (host, target_domain_only) -> {name: value}
# map so repeated get_cookie_value() calls are O(1) with a single stat().
_COOKIE_FILE_CACHE: dict[
    str, tuple[int, int, list[dict[str, Any]], dict[tuple[str, bool], dict[str, str]]]
] = {}


def __getattr__(name: str) -> Any:
    target = _LAZY_IMPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def _attr(name: str) -> Any:
    return getattr(sys.modules[__name__], name)


class OktaAdapterError(RuntimeError):
    """Raised when okta-auth cannot provide a usable session.

    `code` is the OktaSignInError code when sign-in failed, else None. Never retry
    automatically on "credentials_rejected": Okta locks the account.
    """

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


def _resolve_session_path_and_stat(url: str) -> tuple[str | None, os.stat_result | None]:
    """Single-syscall session lookup when get_session_path is not monkeypatched."""
    if get_session_path is session_store.get_session_path:
        path = str(session_store._session_path(session_store._domain_key(url)))
        try:
            return path, os.stat(path)
        except OSError:
            if (
                not session_store.SESSIONS_DIR.exists()
                and session_store.LEGACY_SESSIONS_DIR.exists()
            ):
                session_store._migrate_legacy_sessions_dir()
                try:
                    return path, os.stat(path)
                except OSError:
                    return None, None
            return None, None
    path_opt = get_session_path(url)
    if not path_opt:
        return None, None
    try:
        return path_opt, os.stat(path_opt)
    except OSError as exc:
        _COOKIE_FILE_CACHE.pop(path_opt, None)
        raise OktaAdapterError(f"Failed to read stored okta-auth session: {exc}") from exc


def _load_cache_entry(
    session_path: str, st: os.stat_result
) -> tuple[int, int, list[dict[str, Any]], dict[tuple[str, bool], dict[str, str]]]:
    cached = _COOKIE_FILE_CACHE.get(session_path)
    if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
        return cached

    try:
        with open(session_path, "r", encoding="utf-8") as file:
            data = json.load(file)
    except (OSError, json.JSONDecodeError) as exc:
        _COOKIE_FILE_CACHE.pop(session_path, None)
        raise OktaAdapterError(f"Failed to read stored okta-auth session: {exc}") from exc

    raw = data.get("cookies") if isinstance(data, dict) else None
    cookies = (
        [cookie for cookie in raw if isinstance(cookie, dict)] if isinstance(raw, list) else []
    )
    entry: tuple[int, int, list[dict[str, Any]], dict[tuple[str, bool], dict[str, str]]] = (
        st.st_mtime_ns,
        st.st_size,
        cookies,
        {},
    )
    _COOKIE_FILE_CACHE[session_path] = entry
    return entry


def get_cookies(url: str, *, target_domain_only: bool = True) -> list[dict[str, Any]]:
    """Return cookies stored for a URL from okta-auth's session store."""
    session_path, st = _resolve_session_path_and_stat(url)
    if not session_path or st is None:
        return []

    cookies = _load_cache_entry(session_path, st)[2]
    if not target_domain_only:
        return [dict(cookie) for cookie in cookies]

    host = _target_host(url)
    return [dict(cookie) for cookie in cookies if _domain_matches_host(cookie.get("domain"), host)]


def get_cookie_value(url: str, cookie_name: str, *, target_domain_only: bool = True) -> str | None:
    """Return a single cookie value from the stored okta-auth session."""
    session_path, st = _resolve_session_path_and_stat(url)
    if not session_path or st is None:
        return None

    _, _, cookies, indexes = _load_cache_entry(session_path, st)
    host = _target_host(url)
    index_key = (host, target_domain_only)
    index = indexes.get(index_key)
    if index is None:
        index = {}
        exact: set[str] = set()
        for cookie in cookies:
            name = cookie.get("name")
            if not isinstance(name, str) or name in exact:
                continue
            cookie_domain = cookie.get("domain")
            if target_domain_only and not _domain_matches_host(cookie_domain, host):
                continue
            value = cookie.get("value")
            if not isinstance(value, str) or not value:
                continue
            if _is_exact_host_match(cookie_domain, host):
                index[name] = value
                exact.add(name)
            elif name not in index:
                index[name] = value
        indexes[index_key] = index

    return index.get(cookie_name)


def ensure_login(
    url: str,
    *,
    ttl_seconds: float | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Ensure a valid okta-auth session exists for the URL, signing in if needed.

    When `ttl_seconds` is given and the stored session is newer than `ttl_seconds`
    with live cookies, returns immediately without making any HTTP request.
    Otherwise runs verification and any needed login in a single asyncio event loop
    and shared httpx.AsyncClient, reusing an Okta redirect response if verify
    bounces to Okta.
    """
    session_path = get_session_path(url)
    if ttl_seconds is not None and ttl_seconds > 0 and session_path:
        saved_at = session_store.get_session_saved_at(url)
        if saved_at is not None and (time.time() - saved_at) < ttl_seconds:
            if _has_matching_live_cookie(url, session_store.load_cookies(url)):
                return {
                    "success": True,
                    "domain_key": session_store._domain_key(url),
                    "message": "Session already active",
                    "url": url,
                    "performed_login": False,
                }

    import asyncio

    return asyncio.run(_ensure_login_async(url, session_path=session_path, transport=transport))


async def _ensure_login_async(
    url: str,
    *,
    session_path: str | None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    from okta_auth.auth import login as login_mod

    verify_fn = _attr("verify_session")
    login_fn = _attr("perform_login")
    use_fast_shared = verify_fn is login_mod.verify_session and login_fn is login_mod.perform_login

    if not use_fast_shared:
        if session_path:
            status = await verify_fn(url=url)
            if status.get("valid"):
                return {
                    "success": True,
                    "domain_key": status.get("domain_key"),
                    "message": "Session already active",
                    "url": url,
                    "performed_login": False,
                }
        credentials = _attr("resolve_credentials")()
        if not credentials.username or not credentials.password:
            raise OktaAdapterError(
                _missing_credentials_message(
                    credentials.settings, getattr(credentials, "provider_error", None)
                )
            )
        result = await login_fn(
            url=url,
            username=credentials.username,
            password=credentials.password,
            totp_secret=credentials.totp_secret,
            totp_code=credentials.totp_code(),
        )
        if not result.get("success"):
            raise OktaAdapterError(
                str(result.get("message") or "okta-auth login failed"), result.get("error_code")
            )
        _invalidate_cache_for_url(url)
        payload = dict(result)
        payload["performed_login"] = True
        return payload

    from okta_auth.core.client import make_http_client
    from okta_auth.core.idx import Credentials

    async with make_http_client(transport) as http_client:
        probe_client = None
        probe_page = None
        if session_path:
            status, probe_client, probe_page = await login_mod.verify_or_probe_session(
                url, http_client=http_client
            )
            if status.get("valid"):
                if status.get("refreshed"):
                    _invalidate_cache_for_url(url)
                return {
                    "success": True,
                    "domain_key": status.get("domain_key"),
                    "message": "Session already active",
                    "url": url,
                    "performed_login": False,
                }

        req_user, explicit = login_mod.okta_session_read_options()
        is_default_account = not explicit
        has_okta_session = (
            bool(probe_client.seeded_okta_state[0])
            if probe_client is not None and probe_client.seeded_okta_state is not None
            else bool(
                session_store.read_okta_session(
                    url, username=req_user, explicit_credentials=explicit
                )
            )
        )
        if has_okta_session:

            async def lazy_credentials() -> Credentials:
                resolved = _attr("resolve_credentials")()
                if not resolved.username or not resolved.password:
                    raise OktaAdapterError(
                        _missing_credentials_message(
                            resolved.settings, getattr(resolved, "provider_error", None)
                        )
                    )
                return Credentials(
                    resolved.username,
                    resolved.password,
                    resolved.totp_secret,
                    resolved.totp_code(),
                )

            result = await login_mod.perform_login(
                url=url,
                credentials_resolver=lazy_credentials,
                http_client=http_client,
                initial_client=probe_client,
                initial_page=probe_page,
                is_default_account=is_default_account,
            )
        else:
            credentials = _attr("resolve_credentials")()
            if not credentials.username or not credentials.password:
                raise OktaAdapterError(
                    _missing_credentials_message(
                        credentials.settings, getattr(credentials, "provider_error", None)
                    )
                )
            result = await login_mod.perform_login(
                url=url,
                username=credentials.username,
                password=credentials.password,
                totp_secret=credentials.totp_secret,
                totp_code=credentials.totp_code(),
                http_client=http_client,
                initial_client=probe_client,
                initial_page=probe_page,
                is_default_account=is_default_account,
            )

    if not result.get("success"):
        raise OktaAdapterError(
            str(result.get("message") or "okta-auth login failed"), result.get("error_code")
        )

    _invalidate_cache_for_url(url)
    payload = dict(result)
    payload["performed_login"] = True
    return payload


def _invalidate_cache_for_url(url: str) -> None:
    path = get_session_path(url)
    if path:
        _COOKIE_FILE_CACHE.pop(path, None)


def _missing_credentials_message(
    app_settings: AppSettings,
    provider_error: str | None = None,
) -> str:
    provider_hint = "run `okta config`."
    if app_settings.credential_provider == "op" and app_settings.op_env_file:
        provider_hint = (
            "run `op run --env-file="
            f"{app_settings.op_env_file} -- <your command>` so OKTA_* variables are available."
        )

    message = (
        "okta-auth could not resolve credentials. Set OKTA_USERNAME / OKTA_PASSWORD, "
        f"or {provider_hint}"
    )
    if provider_error:
        return f"{provider_error}. {message}"
    return message


@lru_cache(maxsize=64)
def _target_host(url: str) -> str:
    parsed = urlparse(url)
    return (parsed.hostname or parsed.netloc or url).lower()


def _domain_matches_host(cookie_domain: object, host: str) -> bool:
    if not isinstance(cookie_domain, str):
        return False

    normalized = cookie_domain.lstrip(".").lower()
    return normalized == host or host.endswith(f".{normalized}")


def _is_exact_host_match(cookie_domain: object, host: str) -> bool:
    if not isinstance(cookie_domain, str):
        return False
    return cookie_domain.lstrip(".").lower() == host


def _has_matching_live_cookie(url: str, cookies: list[Any]) -> bool:
    """Verify at least one live cookie matches `url`'s exact host, scheme (`secure`),
    and RFC 6265 percent-encoded path without importing httpx."""
    if not cookies:
        return False
    norm = session_store.normalize_lookup_url(url)
    parts = urlsplit(norm)
    host = (parts.hostname or "").lower()
    if not host:
        return False
    is_https = (parts.scheme or "https").lower() == "https"
    req_path = session_store.encoded_request_path(norm)
    for cookie in cookies:
        if str(cookie.domain).lstrip(".").lower() != host:
            continue
        if getattr(cookie, "secure", False) and not is_https:
            continue
        cpath = str(getattr(cookie, "path", "/") or "/")
        if req_path == cpath or (
            req_path.startswith(cpath) and (cpath.endswith("/") or req_path[len(cpath)] == "/")
        ):
            return True
    return False
