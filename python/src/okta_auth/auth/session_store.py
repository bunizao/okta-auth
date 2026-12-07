"""Per-domain session storage.

Sessions are stored as Playwright-style storage_state JSON files under
~/.okta-auth/sessions/{host}.json with a companion metadata file, readable only by
the user. Releases before 0.3.0 wrote them with Playwright; the format is unchanged.
Okta device tokens live apart in ~/.okta-auth/device-tokens.json, so deleting a
session doesn't make Okta see a new device.
"""

from __future__ import annotations

import atexit
import errno
import hashlib
import json
import os
import random
import re
import secrets
import sys
import threading
import time
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Literal, Optional
from urllib.parse import quote, urlparse, urlsplit

if TYPE_CHECKING:
    from okta_auth.core.cookies import Cookie

DATA_DIR = Path.home() / ".okta-auth"
LEGACY_DATA_DIR = Path.home() / ".okta-auth-mcp"
SESSIONS_DIR = DATA_DIR / "sessions"
LEGACY_SESSIONS_DIR = LEGACY_DATA_DIR / "sessions"

_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^\s/@]+)@")
_SESSION_FILE_USERINFO_RE = re.compile(
    r"([/\\])([^/\\\s'\"]+)@([A-Za-z0-9._-]+\.(?:meta\.)?json\b)"
)
_REQUEST_PATH_SAFE = "/:@!$&'()*+,;=-._~%[]"
_UNSET: object = object()


def normalize_lookup_url(url: str) -> str:
    """Prepend `https://` (or `https:` for protocol-relative `//...`) when `url`
    has no leading RFC 3986 scheme (ignores `://` in query)."""
    if _URL_SCHEME_RE.match(url):
        return url
    if url.startswith("//"):
        return f"https:{url}"
    return f"https://{url}"


def redact_userinfo_in_text(
    text: str,
    raw_url: Optional[str] = None,
    raw_domain_key: Optional[str] = None,
) -> str:
    """Redact URL userinfo (`user:pass@`) and encoded session filename/domain_key
    userinfo prefixes (`user_pass@`) from human-readable messages and OS errors
    without altering unrelated email addresses."""
    result = _URL_USERINFO_RE.sub(r"\1", text)
    result = _SESSION_FILE_USERINFO_RE.sub(r"\1\3", result)
    prefixes: set[str] = set()
    if raw_url:
        netloc = urlsplit(normalize_lookup_url(raw_url)).netloc
        if "@" in netloc:
            raw_ui = netloc.rsplit("@", 1)[0]
            if raw_ui:
                prefixes.add(f"{raw_ui}@")
                prefixes.add(f"{raw_ui.lower()}@")
                prefixes.add(f"{raw_ui.lower().replace(':', '_').replace('/', '_')}@")
    if raw_domain_key and "@" in raw_domain_key:
        dk_ui = raw_domain_key.rsplit("@", 1)[0]
        if dk_ui:
            prefixes.add(f"{dk_ui}@")
    for prefix in sorted(prefixes, key=len, reverse=True):
        if prefix in result:
            result = result.replace(prefix, "")
    return result


def _remove_dot_segments(path: str) -> str:
    """Exact RFC 3986 §5.2.4 Remove Dot Segments, preserving trailing `/` for `/app/.` and `/app/sub/..`."""
    buf = path
    out: list[str] = []
    while buf:
        if buf.startswith("../"):
            buf = buf[3:]
        elif buf.startswith("./"):
            buf = buf[2:]
        elif buf.startswith("/./"):
            buf = "/" + buf[3:]
        elif buf == "/.":
            buf = "/"
        elif buf.startswith("/../"):
            buf = "/" + buf[4:]
            if out:
                out.pop()
        elif buf == "/..":
            buf = "/"
            if out:
                out.pop()
        elif buf in (".", ".."):
            buf = ""
        else:
            next_slash = buf.find("/", 1) if buf.startswith("/") else buf.find("/")
            if next_slash == -1:
                out.append(buf)
                buf = ""
            else:
                out.append(buf[:next_slash])
                buf = buf[next_slash:]
    result = "".join(out)
    if not result.startswith("/"):
        result = "/" + result
    return result


def encoded_request_path(url: str) -> str:
    """Return the RFC 3986 normalized and percent-encoded request path for `url`."""
    raw_path = urlsplit(normalize_lookup_url(url)).path or "/"
    return quote(_remove_dot_segments(raw_path), safe=_REQUEST_PATH_SAFE)


@lru_cache(maxsize=64)
def _domain_key(url: str) -> str:
    """Derive a filesystem-safe key from a URL's domain."""
    host = urlparse(normalize_lookup_url(url)).netloc.lower()
    if not host:
        host = url.lower()
    return host.replace(":", "_").replace("/", "_")


def _session_path(domain_key: str) -> Path:
    return SESSIONS_DIR / f"{domain_key}.json"


def _meta_path(domain_key: str) -> Path:
    return SESSIONS_DIR / f"{domain_key}.meta.json"


def _okta_sessions_dir() -> Path:
    return SESSIONS_DIR.parent / "okta-sessions"


def _okta_session_path(idp_host: str) -> Path:
    safe = idp_host.lower().replace(":", "_").replace("/", "_")
    return _okta_sessions_dir() / f"{safe}.json"


def _idp_hosts_path() -> Path:
    return SESSIONS_DIR.parent / "idp-hosts.json"


def _gp_interfaces_path() -> Path:
    return SESSIONS_DIR.parent / "gp-interfaces.json"


def _migrate_legacy_sessions_dir() -> None:
    if SESSIONS_DIR.exists() or not LEGACY_SESSIONS_DIR.exists():
        return

    import shutil

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    shutil.move(str(LEGACY_SESSIONS_DIR), str(SESSIONS_DIR))


def _has_sessions_dir() -> bool:
    """Read-only check: migrates legacy sessions if present without creating empty dirs."""
    if SESSIONS_DIR.exists():
        return True
    if LEGACY_SESSIONS_DIR.exists():
        _migrate_legacy_sessions_dir()
        return SESSIONS_DIR.exists()
    return False


def ensure_sessions_dir() -> Path:
    _migrate_legacy_sessions_dir()
    SESSIONS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    return SESSIONS_DIR


def _write_session_unlocked(url: str, key: str, cookies: List[Cookie]) -> None:
    data = {"cookies": [_storage_state_cookie(cookie) for cookie in cookies], "origins": []}
    _write_secret(_session_path(key), data)

    meta = {
        "url": url,
        "domain_key": key,
        "saved_at": time.time(),
        "saved_at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cookie_count": len(data["cookies"]),
        "origin_count": 0,
    }
    _write_secret(_meta_path(key), meta)


def save_session(url: str, cookies: List[Cookie]) -> str:
    """Store the cookies a sign-in returned. Returns the domain key used for retrieval."""
    ensure_sessions_dir()
    key = _domain_key(url)
    with _file_lock(_session_path(key)):
        _write_session_unlocked(url, key, cookies)
    return key


def get_session_stat(url: str) -> Optional[tuple[int, int, int]]:
    """Return `(st_ino, st_mtime_ns, st_size)` for the stored session file, or None."""
    path = get_session_path(url)
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_ino, st.st_mtime_ns, st.st_size)


def save_session_if_unchanged(
    url: str,
    cookies: List[Cookie],
    expected_stat: tuple[int, int, int],
) -> bool:
    """Atomically write refreshed SP cookies ONLY if the stored SP session file
    still exists and still matches `expected_stat = (st_ino, st_mtime_ns, st_size)`.
    Prevents a sliding-refresh probe from recreating a logged-out session or
    overwriting a newer concurrent login."""
    if not _has_sessions_dir():
        return False
    key = _domain_key(url)
    session_path = _session_path(key)
    with _file_lock(session_path):
        try:
            st = session_path.stat()
        except FileNotFoundError:
            return False
        if (st.st_ino, st.st_mtime_ns, st.st_size) != expected_stat:
            return False
        _write_session_unlocked(url, key, cookies)
        return True


def normalize_username(username: Optional[str]) -> Optional[str]:
    if not isinstance(username, str):
        return None
    trimmed = username.strip().lower()
    return trimmed or None


def save_okta_session(
    cookies: List[Cookie],
    app_url: Optional[str] = None,
    *,
    username: Optional[str] = None,
    idp_host: Optional[str] = None,
    app_urls: Optional[Sequence[str]] = None,
    is_default_account: bool = False,
    expected_revision: object = _UNSET,
) -> bool:
    """Persist Okta's session cookies (without DT) per (IdP host, normalized username)
    with 0600 perms. Preserves other accounts' slots and only updates `defaultAccount`
    on default-account logins.

    CAS semantics for `expected_revision`:
    - default (`_UNSET`): unconditional write (normal interactive login).
    - `None`: EXPECT ABSENT — write only if `(idp_host, username)` does NOT yet exist.
    - `str`: EXPECT REVISION — write only if `(idp_host, username)` exists with that revision.
    Returns True if cookies were written, False if skipped."""
    now = time.time()
    live = [
        cookie
        for cookie in cookies
        if cookie.name != "DT" and (cookie.expires is None or cookie.expires > now)
    ]
    host = (idp_host or (live[0].domain if live else "")).lower()
    if not host:
        return False
    scoped = [cookie for cookie in live if cookie.domain.lower() == host]
    norm_user = normalize_username(username)
    wrote_cookies = False

    if scoped and norm_user is not None:
        path = _okta_session_path(host)
        with _file_lock(path):
            existing = _read_json_dict_for_write(path)
            accounts: Dict[str, Dict[str, Any]] = {}
            existing_accounts = existing.get("accounts")
            legacy_default: Optional[str] = None
            if isinstance(existing_accounts, dict):
                for acct, entry in existing_accounts.items():
                    key = normalize_username(acct if isinstance(acct, str) else None)
                    if key and isinstance(entry, dict) and isinstance(entry.get("cookies"), list):
                        saved_at = entry.get("savedAt")
                        slot_copy: Dict[str, Any] = {
                            "savedAt": saved_at
                            if isinstance(saved_at, str)
                            else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "cookies": entry["cookies"],
                        }
                        if isinstance(entry.get("revision"), str):
                            slot_copy["revision"] = entry["revision"]
                        accounts[key] = slot_copy
            elif isinstance(existing.get("username"), str) and isinstance(
                existing.get("cookies"), list
            ):
                legacy_key = normalize_username(existing.get("username"))
                if legacy_key:
                    saved_at = existing.get("savedAt")
                    slot_copy = {
                        "savedAt": saved_at
                        if isinstance(saved_at, str)
                        else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "cookies": existing["cookies"],
                    }
                    if isinstance(existing.get("revision"), str):
                        slot_copy["revision"] = existing["revision"]
                    accounts[legacy_key] = slot_copy
                    legacy_default = legacy_key

            skip_write = False
            if expected_revision is _UNSET:
                skip_write = False
            elif expected_revision is None:
                # EXPECT ABSENT: skip if another writer already created this slot!
                if norm_user in accounts:
                    skip_write = True
            else:
                existing_slot = accounts.get(norm_user)
                if not isinstance(existing_slot, dict):
                    skip_write = True
                else:
                    current_rev = (
                        existing_slot.get("revision")
                        if isinstance(existing_slot.get("revision"), str)
                        else existing_slot.get("savedAt")
                    )
                    if current_rev != expected_revision:
                        skip_write = True

            if not skip_write:
                accounts[norm_user] = {
                    "savedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "revision": uuid.uuid4().hex,
                    "cookies": [_storage_state_cookie(cookie) for cookie in scoped],
                }
                existing_default = normalize_username(
                    existing.get("defaultAccount")
                    if isinstance(existing.get("defaultAccount"), str)
                    else None
                )
                default_account = (
                    norm_user if is_default_account else (existing_default or legacy_default)
                )
                payload: Dict[str, Any] = {"host": host}
                if default_account is not None:
                    payload["defaultAccount"] = default_account
                payload["accounts"] = accounts
                _write_secret(path, payload)
                wrote_cookies = True

    urls: list[str] = []
    if app_url:
        urls.append(app_url)
    if app_urls:
        urls.extend(app_urls)
    mappings: list[tuple[str, str]] = []
    for candidate in urls:
        app_host = _host(candidate)
        if app_host and app_host != host:
            mappings.append((app_host, host))
    if mappings:
        _save_idp_hosts(mappings)
    return wrote_cookies


def snapshot_all_okta_session_revisions() -> Dict[tuple[str, str], str]:
    """Snapshot `(idp_host_lower, normalized_account) -> revision` across ALL
    persisted Okta session files before a background probe starts."""
    okta_dir = _okta_sessions_dir()
    if not okta_dir.exists():
        return {}
    revisions: Dict[tuple[str, str], str] = {}
    for path in sorted(okta_dir.glob("*.json")):
        data = _read_json_dict(path)
        if not data:
            continue
        expected_host = path.stem.replace("_", ":")
        host = str(data.get("host") or expected_host).split(":", 1)[0].lower()
        accounts = data.get("accounts")
        if isinstance(accounts, dict):
            for acct, slot in accounts.items():
                key = normalize_username(acct if isinstance(acct, str) else None)
                if not key or not isinstance(slot, dict):
                    continue
                rev = (
                    slot.get("revision")
                    if isinstance(slot.get("revision"), str)
                    else (slot.get("savedAt") if isinstance(slot.get("savedAt"), str) else None)
                )
                if rev is not None:
                    revisions[(host, key)] = rev
        else:
            legacy_user = normalize_username(
                data.get("username") if isinstance(data.get("username"), str) else None
            )
            if legacy_user:
                rev = (
                    data.get("revision")
                    if isinstance(data.get("revision"), str)
                    else (data.get("savedAt") if isinstance(data.get("savedAt"), str) else None)
                )
                if rev is not None:
                    revisions[(host, legacy_user)] = rev
    return revisions


def delete_okta_session_account(
    idp_host: str,
    username: Optional[str] = None,
    *,
    expected_revision: Optional[str] = None,
    expected_saved_at: Optional[str] = None,
) -> None:
    """Evict a single account's cached Okta IdP session slot (e.g. after Okta
    definitively rejects that cached session before IDX). Preserves other accounts.
    When `expected_revision` (or legacy `expected_saved_at`) is provided, performs
    a CAS check inside the lock so a delayed failure never deletes a fresher
    session written by a concurrent login. Raises OSError on non-FileNotFoundError
    unlink failures."""
    if not _okta_sessions_dir().exists():
        return
    expected = expected_revision if expected_revision is not None else expected_saved_at
    host = idp_host.lower()
    path = _okta_session_path(host)
    with _file_lock(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                existing = json.load(f)
        except FileNotFoundError:
            return
        except ValueError:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            return

        if not isinstance(existing, dict):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            return

        existing_default = normalize_username(
            existing.get("defaultAccount")
            if isinstance(existing.get("defaultAccount"), str)
            else None
        )
        target_user = normalize_username(username) or existing_default
        existing_accounts = existing.get("accounts")
        if isinstance(existing_accounts, dict):
            if target_user is None:
                return
            current_slot = existing_accounts.get(target_user)
            if not isinstance(current_slot, dict):
                return
            current_rev = (
                current_slot.get("revision")
                if isinstance(current_slot.get("revision"), str)
                else current_slot.get("savedAt")
            )
            if expected is not None and current_rev != expected:
                return
            remaining: Dict[str, Dict[str, Any]] = {}
            for acct, entry in existing_accounts.items():
                key = normalize_username(acct if isinstance(acct, str) else None)
                if (
                    key
                    and key != target_user
                    and isinstance(entry, dict)
                    and isinstance(entry.get("cookies"), list)
                ):
                    remaining[key] = entry
            if not remaining:
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
                return
            next_default = None if existing_default == target_user else existing_default
            payload: Dict[str, Any] = {
                "host": existing.get("host") if isinstance(existing.get("host"), str) else host
            }
            if next_default is not None:
                payload["defaultAccount"] = next_default
            payload["accounts"] = remaining
            _write_secret(path, payload)
            return

        # Legacy single-account file: remove if user matches or no specific user given.
        legacy_user = normalize_username(
            existing.get("username") if isinstance(existing.get("username"), str) else None
        )
        if target_user is None or legacy_user == target_user:
            legacy_rev = (
                existing.get("revision")
                if isinstance(existing.get("revision"), str)
                else existing.get("savedAt")
            )
            if expected is not None and legacy_rev != expected:
                return
            try:
                path.unlink()
            except FileNotFoundError:
                pass


def read_okta_session_state(
    url: Optional[str] = None,
    *,
    username: Optional[str] = None,
    explicit_credentials: bool = False,
) -> tuple[List[Cookie], Dict[str, str], Dict[str, str]]:
    """Load live Okta session cookies, normalized usernames, and slot `savedAt`
    revisions (keyed by lowercase IdP host for CAS eviction)."""
    okta_dir = _okta_sessions_dir()
    if not okta_dir.exists():
        return [], {}, {}

    def _collect(
        entries: list[tuple[str, Optional[str], Optional[str], List[Cookie]]],
    ) -> tuple[List[Cookie], Dict[str, str], Dict[str, str]]:
        cookies: List[Cookie] = []
        usernames: Dict[str, str] = {}
        saved_at: Dict[str, str] = {}
        for host, stored_user, slot_saved_at, host_cookies in entries:
            if not host_cookies:
                continue
            cookies.extend(host_cookies)
            if stored_user:
                usernames[host] = stored_user
            if slot_saved_at:
                saved_at[host] = slot_saved_at
        return cookies, usernames, saved_at

    if url:
        parsed = urlparse(url)
        direct_host = (parsed.hostname or "").lower()
        if direct_host:
            direct = _read_okta_session_file(
                _okta_session_path(direct_host),
                direct_host,
                username=username,
                explicit_credentials=explicit_credentials,
            )
            if direct[3]:
                return _collect([direct])
        mapped = _read_idp_hosts().get(_host(url))
        if mapped:
            return _collect(
                [
                    _read_okta_session_file(
                        _okta_session_path(mapped),
                        mapped,
                        username=username,
                        explicit_credentials=explicit_credentials,
                    )
                ]
            )
    entries = []
    for path in sorted(okta_dir.glob("*.json")):
        host = path.stem.replace("_", ":")
        entries.append(
            _read_okta_session_file(
                path,
                host,
                username=username,
                explicit_credentials=explicit_credentials,
            )
        )
    return _collect(entries)


def read_okta_session_info(
    url: Optional[str] = None,
    *,
    username: Optional[str] = None,
    explicit_credentials: bool = False,
) -> tuple[List[Cookie], Dict[str, str]]:
    """Load live Okta session cookies and their stored normalized usernames.

    When `username` is provided, only sessions belonging to that exact normalized
    username are returned. When `explicit_credentials` is True without a known
    username, no persisted Okta session is reused.
    """
    cookies, usernames, _ = read_okta_session_state(
        url, username=username, explicit_credentials=explicit_credentials
    )
    return cookies, usernames


def read_okta_session(
    url: Optional[str] = None,
    *,
    username: Optional[str] = None,
    explicit_credentials: bool = False,
) -> List[Cookie]:
    """Load live Okta session cookies. Prefers the IdP mapped to `url`; otherwise
    loads all live matching Okta sessions (every cookie remains strictly host-scoped)."""
    cookies, _ = read_okta_session_info(
        url, username=username, explicit_credentials=explicit_credentials
    )
    return cookies


def read_default_okta_account(idp_host: str) -> Optional[str]:
    """Return the normalized default account saved for `idp_host`, if any."""
    data = _read_json_dict(_okta_session_path(idp_host.lower()))
    if not data:
        return None
    raw_default = data.get("defaultAccount")
    if isinstance(raw_default, str):
        norm = normalize_username(raw_default)
        if norm:
            return norm
    raw_user = data.get("username")
    return normalize_username(raw_user if isinstance(raw_user, str) else None)


def clear_okta_sessions() -> None:
    """Delete all persisted Okta IdP session files.

    Treats FileNotFoundError as idempotent success and raises any other OSError
    after attempting all files so callers know if reusable cookies remain on disk.
    """
    okta_dir = _okta_sessions_dir()
    if not okta_dir.exists():
        return
    errors: list[OSError] = []
    for path in sorted(okta_dir.glob("*.json")):
        try:
            with _file_lock(path):
                path.unlink()
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append(exc)
    if errors:
        raise errors[0]


def _filter_live_okta_cookies(raw_cookies: object, host: str) -> List[Cookie]:
    from okta_auth.core.cookies import Cookie

    if not isinstance(raw_cookies, list):
        return []
    now = time.time()
    cookies: List[Cookie] = []
    for item in raw_cookies:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", ""))
        if not name or name == "DT":
            continue
        if str(item.get("domain", "")).lstrip(".").lower() != host:
            continue
        expires = item.get("expires")
        expires = expires if isinstance(expires, (int, float)) and expires > 0 else None
        if expires is not None and expires <= now:
            continue
        cookies.append(
            Cookie(
                name=name,
                value=str(item.get("value", "")),
                domain=host,
                path=str(item.get("path") or "/"),
                expires=int(expires) if expires is not None else None,
                secure=bool(item.get("secure")),
                http_only=bool(item.get("httpOnly")),
            )
        )
    return cookies


def _read_okta_session_file(
    path: Path,
    expected_host: str,
    *,
    username: Optional[str] = None,
    explicit_credentials: bool = False,
) -> tuple[str, Optional[str], Optional[str], List[Cookie]]:
    fallback_host = expected_host.split(":", 1)[0].lower()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return fallback_host, None, None, []
    if not isinstance(data, dict):
        return fallback_host, None, None, []

    host = str(data.get("host") or expected_host).split(":", 1)[0].lower()
    req_user = normalize_username(username)

    accounts = data.get("accounts")
    if isinstance(accounts, dict):
        selected_user: Optional[str]
        if req_user is not None:
            selected_user = req_user
        elif explicit_credentials:
            return host, None, None, []
        else:
            raw_default = data.get("defaultAccount")
            selected_user = normalize_username(
                raw_default if isinstance(raw_default, str) else None
            )
        if selected_user is None:
            return host, None, None, []
        slot = accounts.get(selected_user)
        if not isinstance(slot, dict):
            return host, None, None, []
        slot_revision = (
            slot.get("revision")
            if isinstance(slot.get("revision"), str)
            else (slot.get("savedAt") if isinstance(slot.get("savedAt"), str) else None)
        )
        return (
            host,
            selected_user,
            slot_revision,
            _filter_live_okta_cookies(slot.get("cookies"), host),
        )

    # Legacy single-account file fallback: require stored username, match exact
    # normalized username when specified, and refuse explicit credentials without username.
    raw_user = data.get("username")
    stored_user = normalize_username(raw_user if isinstance(raw_user, str) else None)
    if req_user is not None:
        if stored_user != req_user:
            return host, None, None, []
    elif explicit_credentials:
        return host, None, None, []
    elif stored_user is None:
        return host, None, None, []
    legacy_revision = (
        data.get("revision")
        if isinstance(data.get("revision"), str)
        else (data.get("savedAt") if isinstance(data.get("savedAt"), str) else None)
    )
    return host, stored_user, legacy_revision, _filter_live_okta_cookies(data.get("cookies"), host)


def session_url(url: str, cookies: List[Cookie], landing_url: str) -> str:
    """The URL a signed-in session is saved under. An Okta app link signs in to the
    site the SAML post landed on, so the cookies belong to that site, not to Okta.
    The landing URL supplies the site's port, which cookie domains don't carry."""
    site = cookies[0].domain if cookies else None
    if not site or site == urlparse(url).hostname:
        return url
    landing = urlparse(landing_url)
    return f"https://{landing.netloc}/" if landing.hostname == site else f"https://{site}/"


def load_cookies_with_stat(url: str) -> tuple[List[Cookie], Optional[tuple[int, int, int]]]:
    """Load live target-host cookies together with the exact file identity
    `(st_ino, st_mtime_ns, st_size)` read via `os.fstat(f.fileno())`."""
    path = get_session_path(url)
    if not path:
        return [], None
    from okta_auth.core.cookies import Cookie

    try:
        with open(path, "r", encoding="utf-8") as f:
            st = os.fstat(f.fileno())
            data = json.load(f)
    except (OSError, ValueError):
        return [], None

    host = (urlparse(url).hostname or "").lower()
    now = time.time()
    cookies = []
    for item in data.get("cookies") or []:
        if not isinstance(item, dict) or str(item.get("domain", "")).lstrip(".").lower() != host:
            continue
        expires = item.get("expires")
        expires = expires if isinstance(expires, (int, float)) and expires > 0 else None
        if expires is not None and expires <= now:
            continue
        cookies.append(
            Cookie(
                name=str(item.get("name", "")),
                value=str(item.get("value", "")),
                domain=host,
                path=str(item.get("path") or "/"),
                expires=int(expires) if expires is not None else None,
                secure=bool(item.get("secure")),
                http_only=bool(item.get("httpOnly")),
            )
        )
    return cookies, (st.st_ino, st.st_mtime_ns, st.st_size)


def load_cookies(url: str) -> List[Cookie]:
    """The stored cookies the URL's own host set and that are still live.

    Older Playwright files hold every host's cookies, Okta's included; only the
    target's are returned. A non-positive `expires` marks a session cookie.
    """
    cookies, _ = load_cookies_with_stat(url)
    return cookies


def read_device_token(url: str, idp_host: Optional[str] = None) -> Optional[str]:
    """Okta's device token, keyed by IdP host with fallback to legacy app-host key."""
    tokens = _read_device_tokens()
    if not tokens:
        return None
    host = _host(url)
    key = idp_host.lower() if idp_host else _read_idp_hosts().get(host)
    token = tokens.get(key) if key else None
    if not isinstance(token, str):
        token = tokens.get(host)
    return token if isinstance(token, str) else None


def read_legacy_app_device_token(url: str) -> Optional[str]:
    """Return a pre-upgrade device token stored under the target app/VPN host
    ONLY when the app has no `app -> idpHost` mapping yet. Post-upgrade apps
    (already mapped to an IdP) return None so IdP migrations never leak DT cross-host."""
    parsed = urlparse(url)
    host_key = parsed.netloc.lower()
    hostname_key = (parsed.hostname or "").lower()
    idp_hosts = _read_idp_hosts()
    if (host_key and host_key in idp_hosts) or (hostname_key and hostname_key in idp_hosts):
        return None
    tokens = read_all_device_tokens()
    return tokens.get(host_key) or (tokens.get(hostname_key) if hostname_key else None)


def read_all_device_tokens() -> Dict[str, str]:
    """All stored device tokens keyed by lowercase host."""
    return {
        k.lower(): v
        for k, v in _read_device_tokens().items()
        if isinstance(k, str) and isinstance(v, str)
    }


def save_device_token(
    url: str,
    token: Optional[str],
    idp_host: Optional[str] = None,
    *,
    expected_token: object = _UNSET,
) -> bool:
    """Persist Okta's device token keyed by IdP host.

    CAS semantics for `expected_token`:
    - default (`_UNSET`): unconditional write (normal interactive login).
    - `None`: EXPECT ABSENT — write only if `key` currently has no stored token.
    - `str`: EXPECT VALUE — write only if `key` currently holds `expected_token`.
    Returns True if written/matching, False if skipped due to CAS mismatch."""
    if not token:
        return False
    key = idp_host.lower() if idp_host else _host(url)
    path = _device_tokens_path()
    with _file_lock(path):
        tokens = _read_json_dict_for_write(path)
        if expected_token is not _UNSET:
            existing_val = next(
                (v for k, v in tokens.items() if isinstance(k, str) and k.lower() == key),
                None,
            )
            if expected_token is None:
                if existing_val is not None:
                    return False
            elif existing_val != expected_token:
                return False
        if tokens.get(key) == token:
            return True
        tokens[key] = token
        _write_secret(path, tokens)
        return True


def read_gp_interface(server: str) -> Optional[Literal["gateway", "portal"]]:
    data = _read_json_dict(_gp_interfaces_path())
    value = data.get(server.lower())
    if value == "gateway":
        return "gateway"
    if value == "portal":
        return "portal"
    return None


def save_gp_interface(server: str, interface: str) -> None:
    if interface not in ("gateway", "portal"):
        return
    key = server.lower()
    path = _gp_interfaces_path()
    with _file_lock(path):
        data = _read_json_dict_for_write(path)
        if data.get(key) == interface:
            return
        data[key] = interface
        _write_secret(path, data)


def get_session_path(url: str) -> Optional[str]:
    """Return the storage_state file path for a domain, or None if not found."""
    key = _domain_key(url)
    path = _session_path(key)
    if path.exists():
        return str(path)
    if not SESSIONS_DIR.exists() and LEGACY_SESSIONS_DIR.exists():
        _migrate_legacy_sessions_dir()
        if path.exists():
            return str(path)
    return None


def get_session_saved_at(url: str) -> Optional[float]:
    """Return epoch seconds when the session for `url` was last saved, or None."""
    if not _has_sessions_dir():
        return None
    key = _domain_key(url)
    meta = _meta_path(key)
    try:
        with open(meta, "r", encoding="utf-8") as f:
            data = json.load(f)
        saved_at = data.get("saved_at")
        if isinstance(saved_at, (int, float)):
            return float(saved_at)
    except (OSError, ValueError):
        pass
    session_file = _session_path(key)
    try:
        return session_file.stat().st_mtime
    except OSError:
        return None


def is_session_effective(url: str) -> bool:
    """Return True if a stored session for the given URL has cookies or origins."""
    path = get_session_path(url)
    if not path:
        return False
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        cookies = data.get("cookies") or []
        origins = data.get("origins") or []
        return bool(cookies or origins)
    except Exception:
        return False


def list_sessions() -> List[Dict[str, Any]]:
    """List all stored sessions with metadata."""
    if not _has_sessions_dir():
        return []
    sessions = []
    for meta_file in sorted(SESSIONS_DIR.glob("*.meta.json")):
        try:
            with open(meta_file, "r", encoding="utf-8") as f:
                meta = json.load(f)
            session_file = _session_path(meta["domain_key"])
            if "cookie_count" not in meta or "origin_count" not in meta:
                with open(session_file, "r", encoding="utf-8") as f:
                    session_data = json.load(f)
                meta["cookie_count"] = len(session_data.get("cookies", []))
                meta["origin_count"] = len(session_data.get("origins", []))
            meta["session_file_exists"] = session_file.exists()
            sessions.append(meta)
        except Exception:
            continue
    return sessions


def delete_session(url: str) -> bool:
    """Delete a stored session and its associated Okta IdP session.
    Returns True if a stored app session was deleted. Raises OSError on
    non-FileNotFoundError unlink failures."""
    deleted = False
    errors: list[OSError] = []
    if _has_sessions_dir():
        key = _domain_key(url)
        session_path = _session_path(key)
        meta_path = _meta_path(key)
        if session_path.exists() or meta_path.exists():
            try:
                with _file_lock(session_path):
                    for path in (session_path, meta_path):
                        try:
                            path.unlink()
                            deleted = True
                        except FileNotFoundError:
                            continue
                        except OSError as exc:
                            errors.append(exc)
            except OSError as exc:
                errors.append(exc)

    parsed = urlparse(url)
    idp_targets: set[str] = set()
    if parsed.hostname:
        idp_targets.add(parsed.hostname.lower())
    mapped = _read_idp_hosts().get(_host(url))
    if mapped:
        idp_targets.add(mapped.lower())
    if _okta_sessions_dir().exists():
        for idp_host in sorted(idp_targets):
            okta_path = _okta_session_path(idp_host)
            try:
                with _file_lock(okta_path):
                    okta_path.unlink()
            except FileNotFoundError:
                continue
            except OSError as exc:
                errors.append(exc)
    if errors:
        raise errors[0]
    return deleted


def _host(url: str) -> str:
    return urlparse(url).netloc.lower()


def _device_tokens_path() -> Path:
    # ~/.okta-auth/device-tokens.json, the file the TypeScript CLI uses too. Derived
    # from SESSIONS_DIR so that redirecting the sessions also redirects this.
    return SESSIONS_DIR.parent / "device-tokens.json"


def _read_json_dict(path: Path) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _read_json_dict_for_write(path: Path) -> Dict[str, Any]:
    """Strict JSON reader for read-modify-write / CAS paths: returns `{}` ONLY
    when the file does not exist (`FileNotFoundError`) or holds unparseable
    JSON/UTF-8. Re-raises permission/I/O `OSError` (EACCES, EIO, EMFILE, ...) so
    a failed read NEVER wipes existing accounts or satisfies `expected_revision=None`."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _read_device_tokens() -> Dict[str, Any]:
    return _read_json_dict(_device_tokens_path())


def _read_idp_hosts() -> Dict[str, str]:
    raw = _read_json_dict(_idp_hosts_path())
    return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}


def _save_idp_hosts(entries: Sequence[tuple[str, str]]) -> None:
    path = _idp_hosts_path()
    with _file_lock(path):
        raw = _read_json_dict_for_write(path)
        hosts = {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}
        changed = False
        for app_host, idp_host in entries:
            if hosts.get(app_host) != idp_host:
                hosts[app_host] = idp_host
                changed = True
        if not changed:
            return
        _write_secret(path, hosts)


def _storage_state_cookie(cookie: Cookie) -> Dict[str, Any]:
    return {
        "name": cookie.name,
        "value": cookie.value,
        "domain": cookie.domain,
        "path": cookie.path,
        # Playwright's marker for a session cookie.
        "expires": cookie.expires if cookie.expires is not None else -1,
        "httpOnly": cookie.http_only,
        "secure": cookie.secure,
    }


_LOCK_TIMEOUT_SECONDS = 10.0
_CORRUPT_LOCK_GRACE_SECONDS = 60.0
_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.Lock] = {}


def _thread_lock_for(lock_path: Path) -> threading.Lock:
    key = str(lock_path.resolve())
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


_WIN_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_WIN_PROCESS_QUERY_INFORMATION = 0x0400
_WIN_STILL_ACTIVE = 259
_WIN_ERROR_ACCESS_DENIED = 5
_WIN_ERROR_INVALID_PARAMETER = 87
_LINK_FALLBACK_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "EPERM", None),
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
        getattr(errno, "EXDEV", None),
        getattr(errno, "ENOSYS", None),
    )
    if code is not None
)
_NON_NEG_INT_RE = re.compile(r"^(0|[1-9][0-9]*)$")


def _is_pid_alive_windows(pid: int) -> bool:
    import ctypes

    win_dll = getattr(ctypes, "WinDLL", None)
    get_last_error = getattr(ctypes, "get_last_error", None)
    if win_dll is None or get_last_error is None:
        return True

    kernel32 = win_dll("kernel32", use_last_error=True)
    if hasattr(kernel32.OpenProcess, "argtypes"):
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.OpenProcess.restype = ctypes.c_void_p
    if hasattr(kernel32.GetExitCodeProcess, "argtypes"):
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
    if hasattr(kernel32.CloseHandle, "argtypes"):
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int

    handle = kernel32.OpenProcess(_WIN_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        err = int(get_last_error())
        if err == _WIN_ERROR_INVALID_PARAMETER:
            return False
        if err == _WIN_ERROR_ACCESS_DENIED:
            return True
        handle = kernel32.OpenProcess(_WIN_PROCESS_QUERY_INFORMATION, False, pid)
        if not handle:
            err = int(get_last_error())
            if err == _WIN_ERROR_INVALID_PARAMETER:
                return False
            # ERROR_ACCESS_DENIED or any unexpected error -> conservatively alive.
            return True
    try:
        exit_code = ctypes.c_uint32(0)
        ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
        if not ok:
            return True
        return int(exit_code.value) == _WIN_STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def _is_pid_alive(pid: int) -> bool:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if sys.platform == "win32":
        # NEVER call os.kill(pid, 0) on Windows — it invokes TerminateProcess!
        return _is_pid_alive_windows(pid)
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        # EPERM means the process exists (owned by another user).
        return True
    except ProcessLookupError:
        # ESRCH confirms the owner process is dead.
        return False
    except OSError as exc:
        return exc.errno == errno.EPERM


def _read_lock_payload(
    lock_path: Path,
) -> tuple[Literal["ok", "corrupt", "unreadable"], Optional[tuple[int, str, float]]]:
    try:
        raw_bytes = lock_path.read_bytes()
    except OSError:
        return ("unreadable", None)
    try:
        raw = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return ("corrupt", None)
    if not isinstance(raw, dict):
        return ("corrupt", None)
    pid = raw.get("pid")
    token = raw.get("token")
    created_at = raw.get("createdAt")
    if (
        not isinstance(pid, bool)
        and isinstance(pid, int)
        and pid > 0
        and isinstance(token, str)
        and len(token) > 0
    ):
        created = float(created_at) if isinstance(created_at, (int, float)) else 0.0
        return ("ok", (pid, token, created))
    return ("corrupt", None)


def _write_exclusive_lock(lock_path: Path, pid: int, token: str) -> None:
    payload = json.dumps({"pid": pid, "token": token, "createdAt": int(time.time() * 1000)})
    tmp = lock_path.parent / f"{lock_path.name}.{pid}.{secrets.token_hex(6)}.locktmp"
    # Atomically publish a complete JSON lockfile via write-temp + os.link + unlink so
    # concurrent readers never observe an empty/half-written lockfile. Fall back to
    # O_CREAT|O_EXCL only on filesystems that disallow hardlinks.
    try:
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.link(tmp, lock_path)
        return
    except OSError as exc:
        if exc.errno not in _LINK_FALLBACK_ERRNOS:
            raise
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass

    fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
    except Exception:
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _owns_lock(lock_path: Path, pid: int, token: str) -> bool:
    status, current = _read_lock_payload(lock_path)
    return status == "ok" and current is not None and current[0] == pid and current[1] == token


_ABANDONED_LOCK_GUARD = threading.Lock()
_ABANDONED_LOCK_TOKENS: set[str] = set()
_ABANDONED_INODES_BY_PATH: dict[str, set[int]] = {}
_ABANDONED_PENDING: dict[str, tuple[Path, Optional[int]]] = {}
_ABANDONED_ATEXIT_REGISTERED = False


def _resolved_lock_key(lock_path: Path) -> str:
    return os.path.abspath(os.fspath(lock_path))


def _is_abandoned_lock_token(token: str) -> bool:
    with _ABANDONED_LOCK_GUARD:
        return token in _ABANDONED_LOCK_TOKENS


def _is_abandoned_lock_inode(lock_path: Path, ino: int) -> bool:
    key = _resolved_lock_key(lock_path)
    with _ABANDONED_LOCK_GUARD:
        inos = _ABANDONED_INODES_BY_PATH.get(key)
        return inos is not None and ino in inos


def _clear_abandoned_lock(lock_path: Path, token: str, expected_ino: Optional[int] = None) -> None:
    key = _resolved_lock_key(lock_path)
    with _ABANDONED_LOCK_GUARD:
        _ABANDONED_LOCK_TOKENS.discard(token)
        _ABANDONED_PENDING.pop(token, None)
        if expected_ino is not None:
            inos = _ABANDONED_INODES_BY_PATH.get(key)
            if inos is not None:
                inos.discard(expected_ino)
                if not inos:
                    _ABANDONED_INODES_BY_PATH.pop(key, None)


def _clear_abandoned_lock_by_inode(lock_path: Path, ino: int) -> None:
    key = _resolved_lock_key(lock_path)
    with _ABANDONED_LOCK_GUARD:
        inos = _ABANDONED_INODES_BY_PATH.get(key)
        if inos is not None:
            inos.discard(ino)
            if not inos:
                _ABANDONED_INODES_BY_PATH.pop(key, None)
        matching_tokens = [
            tok
            for tok, (path, entry_ino) in _ABANDONED_PENDING.items()
            if _resolved_lock_key(path) == key and entry_ino == ino
        ]
        for tok in matching_tokens:
            _ABANDONED_LOCK_TOKENS.discard(tok)
            _ABANDONED_PENDING.pop(tok, None)


def _sweep_abandoned_locks_on_exit() -> None:
    with _ABANDONED_LOCK_GUARD:
        pending = list(_ABANDONED_PENDING.items())
    my_pid = os.getpid()
    for token, (lock_path, expected_ino) in pending:
        status, current = _read_lock_payload(lock_path)
        if status == "ok" and current is not None:
            if current[0] != my_pid or current[1] != token:
                _clear_abandoned_lock(lock_path, token, expected_ino)
            elif _unlink_own_lock_with_retry(lock_path, expected_ino):
                _clear_abandoned_lock(lock_path, token, expected_ino)
        else:
            try:
                lock_path.stat()
            except FileNotFoundError:
                _clear_abandoned_lock(lock_path, token, expected_ino)
            except OSError:
                pass


def _record_abandoned_lock(
    lock_path: Path,
    token: str,
    expected_ino: Optional[int] = None,
) -> None:
    global _ABANDONED_ATEXIT_REGISTERED
    key = _resolved_lock_key(lock_path)
    register_atexit = False
    with _ABANDONED_LOCK_GUARD:
        _ABANDONED_LOCK_TOKENS.add(token)
        _ABANDONED_PENDING[token] = (lock_path, expected_ino)
        if expected_ino is not None:
            _ABANDONED_INODES_BY_PATH.setdefault(key, set()).add(expected_ino)
        if not _ABANDONED_ATEXIT_REGISTERED:
            _ABANDONED_ATEXIT_REGISTERED = True
            register_atexit = True
    if register_atexit:
        atexit.register(_sweep_abandoned_locks_on_exit)


def _unlink_own_lock_with_retry(lock_path: Path, expected_ino: Optional[int] = None) -> bool:
    backoff_seconds = (0.005, 0.010, 0.020, 0.040, 0.080)
    for attempt in range(len(backoff_seconds) + 1):
        try:
            lock_path.unlink(missing_ok=True)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            if attempt == len(backoff_seconds):
                return False
            time.sleep(backoff_seconds[attempt])
            # Re-verify inode before retrying so we never unlink a replacement lock.
            if expected_ino is not None:
                try:
                    st = lock_path.stat()
                    if st.st_ino != expected_ino:
                        return True
                except FileNotFoundError:
                    return True
                except OSError:
                    pass
    return False


def _remove_own_lock(
    lock_path: Path,
    pid: int,
    token: str,
    expected_ino: Optional[int] = None,
) -> bool:
    removed = True
    for attempt in range(3):
        status, current = _read_lock_payload(lock_path)
        if status == "ok":
            if current is not None and current[0] == pid and current[1] == token:
                removed = _unlink_own_lock_with_retry(lock_path, expected_ino)
                if not removed:
                    _record_abandoned_lock(lock_path, token, expected_ino)
            return removed
        if status == "corrupt":
            try:
                st = lock_path.stat()
                if expected_ino is not None and st.st_ino == expected_ino:
                    removed = _unlink_own_lock_with_retry(lock_path, expected_ino)
                    if not removed:
                        _record_abandoned_lock(lock_path, token, expected_ino)
            except OSError:
                pass
            return removed
        # Transient I/O read failure during unlock: retry briefly.
        if attempt < 2:
            time.sleep(0.005)
    # Still unreadable after retries: while our live PID holds this lock, no other
    # writer can legally reclaim it. Unlink unless stat() confirms FileNotFoundError
    # or a different inode so we NEVER strand our own live-PID lock!
    try:
        st = lock_path.stat()
        if expected_ino is None or st.st_ino == expected_ino:
            ino = expected_ino if expected_ino is not None else st.st_ino
            removed = _unlink_own_lock_with_retry(lock_path, ino)
            if not removed:
                _record_abandoned_lock(lock_path, token, ino)
    except FileNotFoundError:
        return True
    except OSError:
        removed = _unlink_own_lock_with_retry(lock_path, expected_ino)
        if not removed:
            _record_abandoned_lock(lock_path, token, expected_ino)
    return removed


def _reclaim_tag_for(
    observed_ino: int,
    observed_payload: Optional[tuple[int, str, float]],
) -> str:
    if observed_payload is None:
        return f"{observed_ino}.corrupt"
    digest = hashlib.sha256(observed_payload[1].encode("utf-8")).hexdigest()[:16]
    return f"{observed_ino}.{digest}"


def _sweep_reclaim_guards(directory: Path, guard_prefix: str, max_seq: int) -> None:
    try:
        names = os.listdir(directory)
    except OSError:
        return
    for name in names:
        if not name.startswith(guard_prefix):
            continue
        suffix = name[len(guard_prefix) :]
        if not _NON_NEG_INT_RE.match(suffix):
            continue
        if int(suffix) <= max_seq:
            try:
                (directory / name).unlink(missing_ok=True)
            except OSError:
                pass


def _try_reclaim_dead_lock(
    lock_path: Path,
    observed_payload: Optional[tuple[int, str, float]],
    observed_ino: int,
) -> bool:
    # Never reclaim a lock whose owner PID is still alive!
    if observed_payload is not None and _is_pid_alive(observed_payload[0]):
        return False

    # Monotonic write-once guard chain: `<lock>.reclaim.<deadIno>.<deadHash>.<seq>`.
    # CRITICAL INVARIANT: never unlink any dead guard `.k` while `.lock` still holds
    # `(deadIno, deadHash)`. Once `.k`'s owner PID is confirmed dead (or corrupt > 60s),
    # waiters race atomically (`os.link`) for `.{k+1}` — guaranteeing at most ONE live
    # process ever reaches `unlink(.lock)` for `(deadIno, deadHash)`.
    directory = lock_path.parent
    tag = _reclaim_tag_for(observed_ino, observed_payload)
    guard_prefix = f"{lock_path.name}.reclaim.{tag}."
    try:
        names = os.listdir(directory)
    except OSError:
        return False
    max_seq = -1
    for name in names:
        if not name.startswith(guard_prefix):
            continue
        suffix = name[len(guard_prefix) :]
        if not _NON_NEG_INT_RE.match(suffix):
            continue
        seq = int(suffix)
        if seq > max_seq:
            max_seq = seq

    next_seq = 0
    if max_seq >= 0:
        highest_guard = directory / f"{guard_prefix}{max_seq}"
        try:
            highest_st = highest_guard.stat()
        except OSError:
            return False
        highest_status, highest_payload = _read_lock_payload(highest_guard)
        # Never treat an unreadable guard (transient EACCES/EMFILE/ENOENT) as corrupt!
        if highest_status == "unreadable":
            return False
        if highest_status == "ok" and highest_payload is not None:
            highest_abandoned = highest_payload[0] == os.getpid() and _is_abandoned_lock_token(
                highest_payload[1]
            )
            if not highest_abandoned and _is_pid_alive(highest_payload[0]):
                return False
        elif (time.time() - highest_st.st_mtime) <= _CORRUPT_LOCK_GRACE_SECONDS:
            return False
        next_seq = max_seq + 1

    my_guard = directory / f"{guard_prefix}{next_seq}"
    my_pid = os.getpid()
    reclaim_token = uuid.uuid4().hex
    try:
        _write_exclusive_lock(my_guard, my_pid, reclaim_token)
    except OSError:
        return False
    try:
        my_guard_ino: Optional[int] = my_guard.stat().st_ino
    except OSError:
        my_guard_ino = None

    lock_still_matches = False
    lock_confirmed_gone_or_changed = False
    unlinked_lock = False
    try:
        current_st: Optional[os.stat_result] = None
        try:
            current_st = lock_path.stat()
        except FileNotFoundError:
            lock_confirmed_gone_or_changed = True
        except OSError:
            current_st = None
        if current_st is not None:
            if current_st.st_ino != observed_ino:
                lock_confirmed_gone_or_changed = True
            else:
                current_status, current_payload = _read_lock_payload(lock_path)
                if observed_payload is not None:
                    if current_status == "ok" and current_payload is not None:
                        if (
                            current_payload[0] == observed_payload[0]
                            and current_payload[1] == observed_payload[1]
                            and not _is_pid_alive(current_payload[0])
                        ):
                            lock_still_matches = True
                        else:
                            lock_confirmed_gone_or_changed = True
                    elif current_status == "corrupt":
                        lock_confirmed_gone_or_changed = True
                elif current_status == "corrupt":
                    if (time.time() - current_st.st_mtime) > _CORRUPT_LOCK_GRACE_SECONDS:
                        lock_still_matches = True
                elif current_status == "ok":
                    lock_confirmed_gone_or_changed = True
        if lock_still_matches:
            lock_path.unlink(missing_ok=True)
            unlinked_lock = True
        return unlinked_lock
    except OSError:
        return False
    finally:
        # Only sweep guard chain `.0..next_seq` AFTER `.lock` is unlinked or confirmed
        # gone/changed (never sweep earlier dead guards on a transient I/O read error)!
        if unlinked_lock or lock_confirmed_gone_or_changed:
            _sweep_reclaim_guards(directory, guard_prefix, next_seq)
        else:
            _remove_own_lock(my_guard, my_pid, reclaim_token, my_guard_ino)


@contextmanager
def _file_lock(target_path: Path) -> Iterator[None]:
    """Unified cross-process + in-process lock protocol shared with TypeScript (`store.ts`):
    atomic write-tmp + link `.lock` JSON `{ pid, token, createdAt }`, removed in `finally`,
    with PID-liveness monotonic-guard reclaim (never reclaiming live or unreadable locks)."""
    target_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_path = target_path.parent / f"{target_path.name}.lock"
    my_pid = os.getpid()
    my_token = uuid.uuid4().hex
    with _thread_lock_for(lock_path):
        deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
        while True:
            try:
                _write_exclusive_lock(lock_path, my_pid, my_token)
                break
            except FileExistsError:
                reclaimed = False
                try:
                    st: Optional[os.stat_result] = lock_path.stat()
                except OSError:
                    st = None
                read_status, payload = _read_lock_payload(lock_path)
                if read_status == "ok" and payload is not None:
                    if payload[0] == my_pid and _is_abandoned_lock_token(payload[1]):
                        # Our own process previously failed to unlink this released lock
                        # (e.g. persistent transient EIO during unlock): reclaim it directly!
                        ino = st.st_ino if st is not None else None
                        reclaimed = _unlink_own_lock_with_retry(lock_path, ino)
                        if reclaimed:
                            _clear_abandoned_lock(lock_path, payload[1], ino)
                    elif not _is_pid_alive(payload[0]) and st is not None:
                        reclaimed = _try_reclaim_dead_lock(lock_path, payload, st.st_ino)
                elif st is not None and _is_abandoned_lock_inode(lock_path, st.st_ino):
                    reclaimed = _unlink_own_lock_with_retry(lock_path, st.st_ino)
                    if reclaimed:
                        _clear_abandoned_lock_by_inode(lock_path, st.st_ino)
                elif (
                    read_status == "corrupt"
                    and st is not None
                    and (time.time() - st.st_mtime) > _CORRUPT_LOCK_GRACE_SECONDS
                ):
                    reclaimed = _try_reclaim_dead_lock(lock_path, None, st.st_ino)
                # Note: read_status == "unreadable" -> transient I/O error; NEVER reclaim!
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"timed out waiting for lock {lock_path}") from None
                if reclaimed:
                    continue
                time.sleep(0.005 + random.random() * 0.015)
        try:
            my_ino: Optional[int] = lock_path.stat().st_ino
        except OSError:
            my_ino = None
        try:
            yield
        finally:
            _remove_own_lock(lock_path, my_pid, my_token, my_ino)


def _write_secret(path: Path, data: Any) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.parent / f"{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        # os.open's mode only applies to new files.
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
