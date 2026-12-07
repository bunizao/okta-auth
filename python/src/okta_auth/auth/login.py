"""Sign in and check sessions over plain HTTP, storing results in the session store.

The protocol lives in okta_auth.core; this module connects it to the local
session and device-token files for the CLI, the MCP server and the adapter.
"""

from __future__ import annotations

import os
import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

import httpx

from okta_auth.auth import session_store
from okta_auth.core.client import Client, Page
from okta_auth.core.cookies import Cookie
from okta_auth.core.errors import OktaSignInError
from okta_auth.core.html import is_login_page, read_saml_form, read_state_token
from okta_auth.core.idx import Credentials
from okta_auth.core.sign_in import (
    CredentialsResolver,
    Progress,
    device_token_of,
    quiet,
    seed_okta_session,
    select_bounce_idp,
    sign_in,
)


def okta_session_read_options(
    *,
    username: str | None = None,
    password: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[str | None, bool]:
    """Return `(requested_username, explicit_credentials)` for okta_session reuse.

    Prevents reusing a persisted Okta IdP session belonging to another account
    when explicit credentials (CLI flags, tool arguments, or OKTA_* env vars)
    are supplied, without calling OS keyring or 1Password.
    """
    environ = os.environ if env is None else env
    if username:
        if username.startswith("op://"):
            return None, True
        return username, True
    if password:
        return None, True
    env_user = environ.get("OKTA_USERNAME")
    if env_user:
        if env_user.startswith("op://"):
            return None, True
        return env_user, True
    if environ.get("OKTA_PASSWORD"):
        return None, True
    return None, False


async def perform_login(
    url: str,
    username: str = "",
    password: str = "",
    totp_secret: str | None = None,
    *,
    totp_code: Callable[[], Awaitable[str]] | None = None,
    credentials_resolver: CredentialsResolver | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    http_client: httpx.AsyncClient | None = None,
    initial_client: Client | None = None,
    initial_page: Page | None = None,
    progress: Progress = quiet,
    is_default_account: bool | None = None,
    use_okta_session: bool = True,
) -> dict[str, Any]:
    """Sign in through Okta and store the target site's cookies.

    Never retries. Returns {success, domain_key, message, url}, plus `error_code`
    (an OktaSignInError code, or None for bad input) on failure. Do not retry
    automatically after `credentials_rejected`: Okta locks the account after a
    few attempts.
    """
    req_user, explicit = okta_session_read_options(
        username=username or None,
        password=password or None,
    )
    save_as_default = (
        (not explicit and credentials_resolver is not None)
        if is_default_account is None
        else is_default_account
    )
    if initial_client is not None and initial_client.seeded_okta_state is not None:
        # Reuse the exact pre-probe `(okta_session, okta_users, okta_revisions)`
        # snapshot so CAS eviction never reads a concurrently refreshed revision.
        okta_session, okta_users, okta_revisions = initial_client.seeded_okta_state
    elif use_okta_session:
        okta_session, okta_users, okta_revisions = session_store.read_okta_session_state(
            url,
            username=req_user,
            explicit_credentials=explicit,
        )
    else:
        okta_session, okta_users, okta_revisions = [], {}, {}
    legacy_device_token = session_store.read_legacy_app_device_token(url)
    device_tokens = session_store.read_all_device_tokens()

    resolved_username: str | None = username or None
    wrapped_resolver: CredentialsResolver | None = None
    if credentials_resolver is not None:

        async def _capture_credentials() -> Credentials:
            nonlocal resolved_username
            loaded = await credentials_resolver()
            resolved_username = loaded.username
            return loaded

        wrapped_resolver = _capture_credentials

    try:
        result = await sign_in(
            url=url,
            username=username,
            password=password,
            totp_secret=totp_secret,
            totp_code=totp_code,
            credentials_resolver=wrapped_resolver,
            device_token=legacy_device_token,
            device_tokens=device_tokens,
            okta_session=okta_session or None,
            transport=transport,
            http_client=http_client,
            initial_client=initial_client,
            initial_page=initial_page,
            progress=progress,
        )
    except OktaSignInError as error:
        if error.device_token:
            # Best-effort: an unwritable store must never mask credentials_rejected (exit 77).
            try:
                session_store.save_device_token(url, error.device_token, error.idp_host)
            except (OSError, TimeoutError):
                pass
        if error.okta_session_rejected and okta_session:
            evict_host = error.idp_host or okta_session[0].domain
            evict_key = evict_host.lower()
            evict_user = req_user or okta_users.get(evict_key)
            try:
                session_store.delete_okta_session_account(
                    evict_host,
                    evict_user,
                    expected_revision=okta_revisions.get(evict_key),
                )
            except (OSError, TimeoutError):
                pass
        return _login_failure(url, f"{error.code}: {error}", error.code)
    except ValueError as error:
        return _login_failure(url, str(error), None)

    idp_host = result.idp_host or (result.okta_session[0].domain if result.okta_session else None)
    idp_key = idp_host.lower() if idp_host else None
    source_idp_key = result.source_idp_host.lower() if result.source_idp_host else None
    session_user = (
        resolved_username
        or req_user
        or (okta_users.get(idp_key) if idp_key else None)
        or (okta_users.get(source_idp_key) if source_idp_key else None)
        or next(iter(okta_users.values()), None)
    )
    if session_user is None and idp_host and save_as_default:
        session_user = session_store.read_default_okta_account(idp_host)
    save_url = (
        session_store.session_url(url, result.cookies, result.landing_url)
        if result.cookies
        else None
    )
    session_store.save_device_token(url, result.device_token, idp_host)
    session_store.save_okta_session(
        result.okta_session,
        app_url=url,
        app_urls=[save_url] if save_url and save_url != url else None,
        username=session_user,
        idp_host=idp_host,
        is_default_account=save_as_default,
    )
    if (
        not result.okta_session
        and idp_host
        and idp_host.lower() in okta_users
        and session_user is not None
    ):
        session_store.delete_okta_session_account(
            idp_host,
            session_user,
            expected_revision=okta_revisions.get(idp_host.lower()),
        )
    # Some apps (OnTrack) hand over a one-time token in the landing URL and set no
    # cookies. Saving that would file an empty session under Okta's host.
    if not result.cookies or not save_url:
        landing = httpx.URL(result.landing_url).host
        return _login_failure(
            url,
            f"handoff_failed: signed in, but {landing} set no cookies, so there is no session "
            "to save (an app that hands over a token in the landing URL needs the "
            "library's landing_url)",
            "handoff_failed",
        )
    domain_key = session_store.save_session(save_url, result.cookies)
    display_domain = domain_key.rsplit("@", 1)[-1]
    return {
        "success": True,
        "domain_key": domain_key,
        "message": f"Session saved for {display_domain}",
        "url": url,
        "cookie_count": len(result.cookies),
    }


async def verify_session(
    url: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Check whether the stored cookies still sign in to the URL's site.

    The stored cookies must reach a successful page on the same host, without a
    login form, the same check sign_in finishes with. Returns {valid, domain_key, message, url}.
    """
    lookup_url = session_store.normalize_lookup_url(url)
    if not session_store.get_session_path(lookup_url):
        return {
            "valid": False,
            "domain_key": None,
            "message": "No stored session found for this URL",
            "url": url,
        }

    domain_key = session_store._domain_key(lookup_url)
    try:
        target = httpx.URL(lookup_url)
        cookies = session_store.load_cookies(lookup_url)
        if not cookies:
            return {
                "valid": False,
                "domain_key": domain_key,
                "message": "Session expired or invalid",
                "url": url,
            }
        async with Client(transport, time.time, http_client=http_client) as client:
            for cookie in cookies:
                client.jar.set(cookie)
            page = await client.follow(target)
    except OktaSignInError as error:
        message = f"Session check failed: {error.code}: {error}"
        return {"valid": False, "domain_key": domain_key, "message": message, "url": url}
    except httpx.InvalidURL:
        message = "Session check failed: not a valid URL"
        return {"valid": False, "domain_key": domain_key, "message": message, "url": url}

    active = (
        page.url.host == target.host and 200 <= page.status < 300 and not is_login_page(page.body)
    )
    return {
        "valid": active,
        "domain_key": domain_key,
        "message": "Session is active" if active else "Session expired or invalid",
        "url": url,
    }


async def verify_or_probe_session(
    url: str,
    *,
    http_client: httpx.AsyncClient,
) -> tuple[dict[str, Any], Client | None, Page | None]:
    """Verify a stored session on a shared httpx.AsyncClient, seeding saved Okta
    session cookies (respecting account isolation) so that:
    - If an OIDC bounce or sliding session refreshes cookies, they are persisted.
    - If the SP bounces us to Okta, stale disk cookies are cleared from the jar
      (preserving fresh SP transaction cookies) before handing Client + Page to
      perform_login without re-fetching target."""
    lookup_url = session_store.normalize_lookup_url(url)
    if not session_store.get_session_path(lookup_url):
        return (
            {
                "valid": False,
                "domain_key": None,
                "message": "No stored session found for this URL",
                "url": url,
            },
            None,
            None,
        )

    domain_key = session_store._domain_key(lookup_url)
    try:
        target = httpx.URL(lookup_url)
        cookies, before_stat = session_store.load_cookies_with_stat(lookup_url)
        if not cookies:
            return (
                {
                    "valid": False,
                    "domain_key": domain_key,
                    "message": "Session expired or invalid",
                    "url": url,
                },
                None,
                None,
            )
        req_user, explicit = okta_session_read_options()
        pre_probe_revisions = session_store.snapshot_all_okta_session_revisions()
        okta_session, okta_users, okta_revisions = session_store.read_okta_session_state(
            lookup_url,
            username=req_user,
            explicit_credentials=explicit,
        )
        legacy_device_token = session_store.read_legacy_app_device_token(url)
        device_tokens = session_store.read_all_device_tokens()
        okta_hosts = frozenset(cookie.domain for cookie in okta_session)
        client = Client(
            None,
            time.time,
            legacy_device_token,
            device_tokens=device_tokens,
            okta_hosts=okta_hosts or None,
            http_client=http_client,
        )
        client.seeded_okta_state = (okta_session, okta_users, okta_revisions)
        for cookie in cookies:
            client.jar.set(cookie)
        before_target = _cookie_snapshot(client.jar.list(target.host))
        seed_okta_session(client, okta_session, okta_hosts, target.host)
        page = await client.follow(target)
    except OktaSignInError as error:
        message = f"Session check failed: {error.code}: {error}"
        return (
            {"valid": False, "domain_key": domain_key, "message": message, "url": url},
            None,
            None,
        )
    except httpx.InvalidURL:
        message = "Session check failed: not a valid URL"
        return (
            {"valid": False, "domain_key": domain_key, "message": message, "url": url},
            None,
            None,
        )

    active = (
        page.url.host == target.host and 200 <= page.status < 300 and not is_login_page(page.body)
    )
    status: dict[str, Any] = {
        "valid": active,
        "domain_key": domain_key,
        "message": "Session is active" if active else "Session expired or invalid",
        "url": url,
    }
    if active:
        after_target = client.jar.list(target.host)
        sp_unchanged = before_stat is not None
        if _cookie_snapshot(after_target) != before_target:
            if before_stat is not None and session_store.save_session_if_unchanged(
                url, after_target, before_stat
            ):
                status["refreshed"] = True
            else:
                sp_unchanged = False
        elif before_stat is not None:
            sp_unchanged = session_store.get_session_stat(url) == before_stat
        via_idp = select_bounce_idp(page, target.host, client, okta_hosts)
        if via_idp and sp_unchanged:
            client.use_idp(via_idp, confirmed=True)
            idp_cookies = client.jar.list(via_idp)
            live_idp = [cookie for cookie in idp_cookies if cookie.name != "DT"]
            via_key = via_idp.lower()
            source_idp_key = client.seeded_idp_host.lower() if client.seeded_idp_host else None
            via_source_user = next(
                (
                    okta_users[host.lower()]
                    for host in reversed(page.via)
                    if host.lower() in okta_users
                ),
                None,
            )
            idp_user = (
                req_user
                or okta_users.get(via_key)
                or (okta_users.get(source_idp_key) if source_idp_key else None)
                or via_source_user
                or next(iter(okta_users.values()), None)
            )
            if idp_user is None and not explicit:
                idp_user = session_store.read_default_okta_account(via_idp)
            norm_idp_user = session_store.normalize_username(idp_user)
            expected_rev = (
                pre_probe_revisions.get((via_key, norm_idp_user))
                if norm_idp_user is not None
                else None
            )
            okta_cas_ok = True
            if live_idp:
                # Pass exact pre-probe revision if `(via_key, norm_idp_user)` existed
                # before the probe, or `None` (EXPECT ABSENT!) if it did not — so a
                # concurrent login on B by another app is NEVER overwritten!
                wrote_okta = session_store.save_okta_session(
                    live_idp,
                    app_url=url,
                    username=idp_user,
                    idp_host=via_idp,
                    is_default_account=not explicit,
                    expected_revision=expected_rev,
                )
                if norm_idp_user is not None and not wrote_okta:
                    okta_cas_ok = False
            elif idp_user is not None and expected_rev is not None:
                # The bounce cleared/expired the last IdP cookie: remove the stale slot!
                session_store.delete_okta_session_account(
                    via_idp,
                    idp_user,
                    expected_revision=expected_rev,
                )
            if okta_cas_ok:
                session_store.save_device_token(
                    url,
                    device_token_of(client, legacy_device_token, device_tokens),
                    via_idp,
                    expected_token=device_tokens.get(via_key),
                )
        return status, None, None
    # Only hand off the probe page when the SP actually landed on an Okta IdP /
    # SAML handoff page. Non-Okta signed-out or error redirects start fresh!
    if _is_reusable_idp_handoff(page, target.host, okta_hosts):
        # Clear stale target cookies seeded from disk, keeping only cookies freshly
        # set by the SP during this redirect (e.g. SAML transaction state cookies).
        client.jar.clear_host(target.host)
        for cookie in page.target_set_cookies:
            client.jar.set(cookie)
        return status, client, page
    return status, None, None


def _is_reusable_idp_handoff(
    page: Page,
    target_host: str,
    okta_hosts: frozenset[str],
) -> bool:
    if page.url.host == target_host:
        return False
    if page.status >= 400:
        return (
            page.status in (401, 403)
            and page.sent_seeded_okta_cookie
            and page.url.host in okta_hosts
        )
    if read_saml_form(page.body, "SAMLRequest") or read_saml_form(page.body):
        return True
    try:
        read_state_token(page.body, page.url)
        return True
    except OktaSignInError:
        return False


def _cookie_snapshot(
    host_cookies: list[Cookie],
) -> dict[tuple[str, str], tuple[str, int | None, bool, bool]]:
    return {
        (cookie.name, cookie.path): (
            cookie.value,
            cookie.expires,
            cookie.secure,
            cookie.http_only,
        )
        for cookie in host_cookies
    }


def _login_failure(url: str, reason: str, code: str | None) -> dict[str, Any]:
    return {
        "success": False,
        "domain_key": None,
        "message": f"Login failed: {reason}",
        "url": url,
        "error_code": code,
    }
