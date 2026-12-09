"""Interactive CLI for Okta login and session management."""

from __future__ import annotations

import importlib
import os
import sys
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import argparse
    from collections.abc import Awaitable, Callable, Sequence

    from okta_auth.settings import AppSettings

EXPORT_FLAG = "dangerously-print-password-and-totp-secret"


def _package_version() -> str:
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version("okta-auth-cli")
    except PackageNotFoundError:
        import re
        from pathlib import Path

        pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
        try:
            match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject.read_text("utf-8"), re.M)
            if match:
                return match.group(1)
        except OSError:
            pass
        return "0.0.0+unknown"


_HELP_TEXT = """usage: okta [-h]
            {login,check,list,delete,cookies,globalprotect,config,setup,export} ...

Interactive Okta CLI for login and local session management.

positional arguments:
  {login,check,list,delete,cookies,globalprotect,config,setup,export}
    login               Authenticate to a URL and save the session locally.
    check               Verify whether a stored session is still valid.
    list                List saved sessions.
    delete              Delete a stored session.
    cookies             Show cookies from a stored session.
    globalprotect       Sign in to a GlobalProtect portal or gateway; print
                        OpenConnect's one-time cookie.
    config              Open the interactive credential wizard or inspect
                        stored configuration.
    setup               Choose where your Okta credentials live and try a
                        sign-in, in the browser.
    export              Print the password and TOTP secret as JSON, for a
                        program that signs in itself.

options:
  -h, --help            show this help message and exit
"""

_LAZY_IMPORTS: dict[str, tuple[str, str | None]] = {
    "session_store": ("okta_auth.auth.session_store", None),
    "perform_login": ("okta_auth.auth.login", "perform_login"),
    "verify_session": ("okta_auth.auth.login", "verify_session"),
    "ConfigWizard": ("okta_auth.config_wizard", "ConfigWizard"),
    "OktaSignInError": ("okta_auth.core.errors", "OktaSignInError"),
    "sign_in_globalprotect": ("okta_auth.core.globalprotect", "sign_in_globalprotect"),
    "CredentialStoreError": ("okta_auth.credential_store", "CredentialStoreError"),
    "StoredCredentials": ("okta_auth.credential_store", "StoredCredentials"),
    "clear_credentials": ("okta_auth.credential_store", "clear_credentials"),
    "get_store_status": ("okta_auth.credential_store", "get_store_status"),
    "load_stored_credentials": ("okta_auth.credential_store", "load_credentials"),
    "export_json": ("okta_auth.export", "export_json"),
    "export_refusal": ("okta_auth.export", "export_refusal"),
    "resolve_credentials": ("okta_auth.runtime_credentials", "resolve_credentials"),
    "AppSettings": ("okta_auth.settings", "AppSettings"),
    "clear_op_env_file": ("okta_auth.settings", "clear_op_env_file"),
    "clear_settings": ("okta_auth.settings", "clear_settings"),
    "describe_settings": ("okta_auth.settings", "describe_settings"),
    "load_settings": ("okta_auth.settings", "load_settings"),
    "uses_keyring": ("okta_auth.settings", "uses_keyring"),
    "open_browser": ("okta_auth.setup_server", "open_browser"),
    "start_setup": ("okta_auth.setup_server", "start_setup"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_IMPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    mod = importlib.import_module(module_name)
    value = mod if attr_name is None else getattr(mod, attr_name)
    globals()[name] = value
    return value


def _attr(name: str) -> Any:
    return getattr(sys.modules[__name__], name)


COMMANDS = {
    "login",
    "check",
    "list",
    "delete",
    "cookies",
    "globalprotect",
    "config",
    "setup",
    "export",
}

_ASYNC_COMMANDS = {"login", "check", "globalprotect", "setup"}

# Okta rejected the username or password (EX_NOPERM). A supervising script should
# stop rather than retry: repeated attempts lock the account.
EXIT_CREDENTIALS_REJECTED = 77


def build_parser() -> argparse.ArgumentParser:
    import argparse

    parser = argparse.ArgumentParser(
        prog="okta",
        description="Interactive Okta CLI for login and local session management.",
    )
    subparsers = parser.add_subparsers(dest="command")

    login_parser = subparsers.add_parser(
        "login",
        help="Authenticate to a URL and save the session locally.",
    )
    login_parser.add_argument("url", nargs="?", help="Target URL to authenticate against.")
    login_parser.add_argument("--username", help="Okta username or email.")
    login_parser.add_argument("--password", help="Okta password.")
    login_parser.add_argument("--totp-secret", help="Base32 TOTP secret for MFA.")
    login_parser.add_argument("--json", action="store_true", help="Print raw JSON output.")
    # Browser options from before 0.3.0, accepted so existing scripts keep working.
    login_parser.add_argument("--headed", action="store_true", help=argparse.SUPPRESS)
    login_parser.add_argument("--timeout-ms", type=int, help=argparse.SUPPRESS)
    login_parser.add_argument("--settle-ms", type=int, help=argparse.SUPPRESS)

    check_parser = subparsers.add_parser(
        "check",
        help="Verify whether a stored session is still valid.",
    )
    check_parser.add_argument("url", help="URL to verify.")
    check_parser.add_argument("--json", action="store_true", help="Print raw JSON output.")
    check_parser.add_argument("--timeout-ms", type=int, help=argparse.SUPPRESS)

    list_parser = subparsers.add_parser("list", help="List saved sessions.")
    list_parser.add_argument("--json", action="store_true", help="Print raw JSON output.")

    delete_parser = subparsers.add_parser("delete", help="Delete a stored session.")
    delete_parser.add_argument("url", help="URL whose session should be deleted.")
    delete_parser.add_argument("--json", action="store_true", help="Print raw JSON output.")

    cookies_parser = subparsers.add_parser("cookies", help="Show cookies from a stored session.")
    cookies_parser.add_argument("url", help="URL whose session cookies should be shown.")
    cookies_parser.add_argument("--domain", help="Optional domain substring filter.")
    cookies_parser.add_argument(
        "--header", action="store_true", help="Print matching live cookies as a Cookie header."
    )
    cookies_parser.add_argument("--json", action="store_true", help="Print raw JSON output.")

    gp_parser = subparsers.add_parser(
        "globalprotect",
        help="Sign in to a GlobalProtect portal or gateway; print OpenConnect's one-time cookie.",
    )
    gp_parser.add_argument("server", help="Portal or gateway host, e.g. vpn.example.edu.")
    gp_parser.add_argument(
        "--interface",
        choices=["gateway", "portal"],
        help="Whose prelogin to ask. Default: the gateway's, then the portal's.",
    )
    gp_parser.add_argument("--username", help="Okta username or email.")
    gp_parser.add_argument("--password", help="Okta password.")
    gp_parser.add_argument("--totp-secret", help="Base32 TOTP secret for MFA.")

    config_parser = subparsers.add_parser(
        "config",
        help="Open the interactive credential wizard or inspect stored configuration.",
    )
    config_parser.add_argument(
        "--provider",
        choices=["keyring", "op"],
        help="Force the wizard to configure a specific credential provider.",
    )
    config_parser.add_argument("--show", action="store_true", help="Show stored config status.")
    config_parser.add_argument("--reset", action="store_true", help="Delete stored credentials.")
    config_parser.add_argument("--yes", action="store_true", help="Skip the reset confirmation.")
    config_parser.add_argument("--json", action="store_true", help="Print raw JSON output.")

    subparsers.add_parser(
        "setup",
        help="Choose where your Okta credentials live and try a sign-in, in the browser.",
    )

    export_parser = subparsers.add_parser(
        "export",
        help="Print the password and TOTP secret as JSON, for a program that signs in itself.",
    )
    export_parser.add_argument(
        f"--{EXPORT_FLAG}",
        dest="confirmed",
        action="store_true",
        help="Required: says you mean to hand the raw secrets to another program.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)

    if raw_args and raw_args[0] in {"-V", "--version"}:
        if len(raw_args) > 1:
            print(
                f"okta: error: unrecognized arguments: {' '.join(raw_args[1:])}",
                file=sys.stderr,
            )
            return 2
        print(_package_version())
        return 0

    if raw_args and raw_args[0] in {"-h", "--help"}:
        if len(raw_args) > 1:
            print(
                f"okta: error: unrecognized arguments: {' '.join(raw_args[1:])}",
                file=sys.stderr,
            )
            return 2
        print(_HELP_TEXT, end="")
        return 0

    # Ultra-fast path for simple sync subcommands without importing argparse (~12ms saved).
    if raw_args == ["list"] or raw_args == ["list", "--json"]:
        return _run_list(_fast_args(command="list", json="--json" in raw_args))
    if (
        raw_args
        and raw_args[0] == "cookies"
        and not any(a in {"-h", "--help"} for a in raw_args[1:])
    ):
        parsed_cookies = _parse_fast_cookies(raw_args[1:])
        if parsed_cookies is not None:
            return _run_cookies(parsed_cookies)

    parser = build_parser()

    if not raw_args or raw_args[0] not in COMMANDS:
        raw_args.insert(0, "login")

    args = parser.parse_args(raw_args)
    if args.command not in _ASYNC_COMMANDS:
        return _run_sync(args)

    import asyncio

    return asyncio.run(run_cli(args))


class _SimpleArgs:
    """Lightweight argparse.Namespace stand-in for fast-path sync commands."""

    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


def _fast_args(**kwargs: Any) -> Any:
    return _SimpleArgs(**kwargs)


def _parse_fast_cookies(rest: list[str]) -> Any:
    url: str | None = None
    domain: str | None = None
    use_json = False
    use_header = False
    i = 0
    while i < len(rest):
        arg = rest[i]
        if arg == "--json":
            use_json = True
        elif arg == "--header":
            use_header = True
        elif arg == "--domain" and i + 1 < len(rest):
            domain = rest[i + 1]
            i += 1
        elif arg.startswith("--domain="):
            domain = arg.split("=", 1)[1]
        elif arg.startswith("-"):
            return None
        elif url is None:
            url = arg
        else:
            return None
        i += 1
    if url is None:
        return None
    return _SimpleArgs(command="cookies", url=url, domain=domain, header=use_header, json=use_json)


def _dump_json(payload: Any) -> str:
    import json

    if sys.stdout.isatty():
        return json.dumps(payload, indent=2)
    return json.dumps(payload, separators=(",", ":"))


def _quiet_progress(_message: str) -> None:
    pass


def _run_sync(args: argparse.Namespace) -> int:
    if args.command == "list":
        return _run_list(args)
    if args.command == "delete":
        return _run_delete(args)
    if args.command == "cookies":
        return _run_cookies(args)
    if args.command == "config":
        return _run_config(args)
    if args.command == "export":
        return _run_export(args)
    raise AssertionError(f"Unsupported sync command: {args.command}")


async def run_cli(args: argparse.Namespace) -> int:
    if args.command == "login":
        return await _run_login(args)
    if args.command == "check":
        return await _run_check(args)
    if args.command == "globalprotect":
        return await _run_globalprotect(args)
    if args.command == "setup":
        return await _run_setup()
    return _run_sync(args)


async def _run_login(args: argparse.Namespace) -> int:
    _warn_ignored(args, "headed", "timeout_ms", "settle_ms")
    stored_settings = _attr("load_settings")()
    url = _require_value(args.url or stored_settings.default_url, "Target URL", secret=False)

    perform_login_fn = _attr("perform_login")
    from okta_auth.auth import login as login_mod

    store = _attr("session_store")
    is_real_login = perform_login_fn is login_mod.perform_login
    req_user, explicit = login_mod.okta_session_read_options(
        username=args.username,
        password=args.password,
    )
    # When a live Okta IdP session matching the active account is persisted on disk
    # and no explicit credentials were passed, defer Keychain/1Password resolution
    # until IDX actually requires it.
    defer_creds = (
        is_real_login
        and not args.username
        and not args.password
        and bool(store.read_okta_session(url, username=req_user, explicit_credentials=explicit))
    )
    progress = _quiet_progress if args.json else _show_progress
    try:
        if defer_creds:
            from okta_auth.core.idx import Credentials

            async def lazy_credentials() -> Credentials:
                username, password, totp_secret, totp_code = _resolve_credentials(
                    args, stored_settings, progress=progress
                )
                return Credentials(username, password, totp_secret, totp_code)

            result = await perform_login_fn(
                url=url,
                credentials_resolver=lazy_credentials,
                progress=progress,
                is_default_account=not explicit,
            )
        else:
            username, password, totp_secret, totp_code, from_store = (
                _resolve_credentials_with_source(args, stored_settings, progress=progress)
            )
            login_kwargs: dict[str, Any] = {
                "url": url,
                "username": username,
                "password": password,
                "totp_secret": totp_secret,
                "totp_code": totp_code,
                "progress": progress,
            }
            if is_real_login:
                login_kwargs["is_default_account"] = not explicit and from_store
            result = await perform_login_fn(**login_kwargs)
    except SystemExit as exc:
        if not args.json or not isinstance(exc.code, str):
            raise
        return _print_result(
            {
                "success": False,
                "domain_key": None,
                "message": exc.code,
                "url": _strip_query_string(url),
            },
            use_json=True,
            success_key="success",
            success_text="",
            failure_text=exc.code,
        )
    exit_code = _print_result(
        result,
        use_json=args.json,
        success_key="success",
        success_text=_format_login_message(result),
        failure_text=result["message"],
    )
    if result.get("error_code") == "credentials_rejected":
        return EXIT_CREDENTIALS_REJECTED
    return exit_code


async def _run_globalprotect(args: argparse.Namespace) -> int:
    """Always prints JSON, for a script that hands `cookie` to OpenConnect on stdin.
    Saves the device token, Okta SSO session, and winning interface; the VPN cookie works once."""
    stored_settings = _attr("load_settings")()
    token_key = f"https://{args.server}/"
    gp_fn = _attr("sign_in_globalprotect")
    okta_error_cls = _attr("OktaSignInError")
    from okta_auth.auth import login as login_mod
    from okta_auth.core import globalprotect as gp_mod

    store = _attr("session_store")
    is_real_gp = gp_fn is gp_mod.sign_in_globalprotect
    req_user, explicit = login_mod.okta_session_read_options(
        username=args.username,
        password=args.password,
    )
    okta_session, okta_users, okta_revisions = (
        store.read_okta_session_state(token_key, username=req_user, explicit_credentials=explicit)
        if is_real_gp
        else ([], {}, {})
    )
    defer_creds = is_real_gp and not args.username and not args.password and bool(okta_session)

    gp_kwargs: dict[str, Any] = {
        "server": args.server,
        "interface": args.interface,
        "progress": _show_progress,
    }
    if is_real_gp:
        gp_kwargs["device_token"] = store.read_legacy_app_device_token(token_key)
        gp_kwargs["device_tokens"] = store.read_all_device_tokens()
        if okta_session:
            gp_kwargs["okta_session"] = okta_session
        if not args.interface:
            preferred = store.read_gp_interface(args.server)
            if preferred:
                gp_kwargs["preferred_interface"] = preferred
    else:
        gp_kwargs["device_token"] = store.read_device_token(token_key)

    resolved_username: str | None = None
    is_default_account = not explicit
    if defer_creds:
        from okta_auth.core.idx import Credentials

        async def lazy_credentials() -> Credentials:
            nonlocal resolved_username, is_default_account
            username, password, totp_secret, totp_code, from_store = (
                _resolve_credentials_with_source(args, stored_settings)
            )
            resolved_username = username
            is_default_account = not explicit and from_store
            return Credentials(username, password, totp_secret, totp_code)

        gp_kwargs["credentials_resolver"] = lazy_credentials
    else:
        username, password, totp_secret, totp_code, from_store = _resolve_credentials_with_source(
            args, stored_settings
        )
        resolved_username = username
        is_default_account = not explicit and from_store
        gp_kwargs.update(
            username=username,
            password=password,
            totp_secret=totp_secret,
            totp_code=totp_code,
        )

    try:
        result = await gp_fn(**gp_kwargs)
    except okta_error_cls as error:
        if error.device_token:
            # Best-effort: an unwritable store must never mask credentials_rejected (exit 77).
            try:
                store.save_device_token(token_key, error.device_token, error.idp_host)
            except (OSError, TimeoutError):
                pass
        if getattr(error, "okta_session_rejected", False) and okta_session:
            evict_host = error.idp_host or okta_session[0].domain
            evict_key = evict_host.lower()
            evict_user = req_user or okta_users.get(evict_key)
            try:
                store.delete_okta_session_account(
                    evict_host,
                    evict_user,
                    expected_revision=okta_revisions.get(evict_key),
                )
            except (OSError, TimeoutError):
                pass
        print(f"okta: {error.code}: {error}", file=sys.stderr)
        if error.code == "credentials_rejected":
            return EXIT_CREDENTIALS_REJECTED
        return 1
    except ValueError as error:
        print(f"okta: {error}", file=sys.stderr)
        return 1

    idp_host = getattr(result, "idp_host", None) or (
        result.okta_session[0].domain if getattr(result, "okta_session", None) else None
    )
    source_idp_host = getattr(result, "source_idp_host", None)
    session_user = (
        resolved_username
        or req_user
        or (okta_users.get(idp_host.lower()) if idp_host else None)
        or (okta_users.get(source_idp_host.lower()) if source_idp_host else None)
        or next(iter(okta_users.values()), None)
        or result.user
    )
    gp_okta_session = getattr(result, "okta_session", None) or []
    store.save_device_token(token_key, result.device_token, idp_host)
    store.save_okta_session(
        gp_okta_session,
        app_url=token_key,
        username=session_user,
        idp_host=idp_host,
        is_default_account=is_default_account,
    )
    if (
        not gp_okta_session
        and idp_host
        and idp_host.lower() in okta_users
        and session_user is not None
    ):
        store.delete_okta_session_account(
            idp_host,
            session_user,
            expected_revision=okta_revisions.get(idp_host.lower()),
        )
    if not args.interface and getattr(result, "persist_interface", False):
        store.save_gp_interface(args.server, result.interface)

    # The same keys the TypeScript CLI prints, so wrapper scripts work with either.
    payload = {
        "server": args.server,
        "interface": result.interface,
        "user": result.user,
        "cookieName": result.cookie_name,
        "cookie": result.cookie,
    }
    print(_dump_json(payload))
    return 0


async def _run_check(args: argparse.Namespace) -> int:
    _warn_ignored(args, "timeout_ms")
    lookup_url = _attr("session_store").normalize_lookup_url(args.url)
    result = _sanitize_payload(await _attr("verify_session")(url=lookup_url), raw_url=args.url)
    return _print_result(
        result,
        use_json=args.json,
        success_key="valid",
        success_text=_format_check_message(result),
        failure_text=result["message"],
    )


def _run_list(args: argparse.Namespace) -> int:
    sessions = [_sanitize_payload(s) for s in _attr("session_store").list_sessions()]
    payload = {"count": len(sessions), "sessions": sessions}
    if args.json:
        print(_dump_json(payload))
        return 0

    if not sessions:
        print("No saved sessions.")
        return 0

    print(f"Saved sessions: {len(sessions)}")
    for session in sessions:
        print(
            f"- {session['domain_key']} | {session['url']} | "
            f"saved {session['saved_at_iso']} | "
            f"cookies {session['cookie_count']} | origins {session['origin_count']}"
        )
    return 0


def _run_delete(args: argparse.Namespace) -> int:
    store = _attr("session_store")
    safe_url = _strip_query_string(args.url)
    try:
        deleted = store.delete_session(args.url)
    except OSError as exc:
        err_message = store.redact_userinfo_in_text(f"Failed to delete session: {exc}", args.url)
        return _print_result(
            {
                "deleted": False,
                "message": err_message,
                "url": safe_url,
            },
            use_json=args.json,
            success_key="deleted",
            success_text=err_message,
            failure_text=err_message,
        )
    message = "Session deleted" if deleted else "No session found for this URL"
    return _print_result(
        {
            "deleted": deleted,
            "message": message,
            "url": safe_url,
        },
        use_json=args.json,
        success_key="deleted",
        success_text=message,
        failure_text=message,
    )


def _strip_query_string(url: str) -> str:
    if not url:
        return url
    from urllib.parse import urlsplit, urlunsplit

    normalized = _attr("session_store").normalize_lookup_url(url)
    parsed = urlsplit(normalized)
    netloc = parsed.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))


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
            safe_text = _attr("session_store").redact_userinfo_in_text(
                raw_text, source_url, source_domain_key
            )
            if safe_text != raw_text:
                updated = {**(updated or payload), text_key: safe_text}
    return updated if updated is not None else payload


def _run_cookies(args: argparse.Namespace) -> int:
    import json
    import time
    from urllib.parse import urlsplit

    store = _attr("session_store")
    safe_url = _strip_query_string(args.url)
    lookup_url = store.normalize_lookup_url(args.url)
    session_path = store.get_session_path(lookup_url)
    if not session_path:
        err_payload = {"error": "No stored session found for this URL", "url": safe_url}
        print(_dump_json(err_payload) if args.json else err_payload["error"], file=sys.stderr)
        return 1

    try:
        with open(session_path, "r", encoding="utf-8") as file:
            data = json.load(file)
    except Exception as exc:
        err_msg = store.redact_userinfo_in_text(f"Failed to read session file: {exc}", args.url)
        err_payload = {"error": err_msg, "url": safe_url}
        print(_dump_json(err_payload) if args.json else err_msg, file=sys.stderr)
        return 1

    now = time.time()
    raw_cookies = (data.get("cookies") or []) if isinstance(data, dict) else []
    cookies = []
    for cookie in raw_cookies:
        if not isinstance(cookie, dict):
            continue
        exp = cookie.get("expires")
        if not isinstance(exp, bool) and isinstance(exp, (int, float)) and exp > 0 and exp <= now:
            continue
        if args.domain and args.domain.lower() not in str(cookie.get("domain", "")).lower():
            continue
        cookies.append(cookie)

    if getattr(args, "header", False):
        parsed = urlsplit(lookup_url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        req_path = store.encoded_request_path(lookup_url)
        # Exact-host matching only (consistent with okta_auth's host-scoped cookie policy),
        # deduplicated by (name, path) and ordered longest path first.
        by_key: dict[tuple[str, str], tuple[str, str, str]] = {}
        if host:
            for cookie in cookies:
                name = cookie.get("name")
                value = cookie.get("value")
                if not isinstance(name, str) or not name or not isinstance(value, str):
                    continue
                if cookie.get("secure") is True and scheme != "https":
                    continue
                domain = str(cookie.get("domain") or "").lstrip(".").lower()
                if not domain or domain != host:
                    continue
                path = str(cookie.get("path") or "/")
                if req_path == path or (
                    req_path.startswith(path) and (path.endswith("/") or req_path[len(path)] == "/")
                ):
                    by_key[(name, path)] = (name, value, path)
        matched = sorted(by_key.values(), key=lambda entry: len(entry[2]), reverse=True)
        if not matched:
            msg = "No live cookies match this URL"
            print(
                _dump_json({"error": msg, "url": safe_url}) if args.json else msg,
                file=sys.stderr,
            )
            return 1
        header = "; ".join(f"{name}={value}" for name, value, _ in matched)
        if args.json:
            print(_dump_json({"count": len(matched), "header": header, "url": safe_url}))
        else:
            print(header)
        return 0

    payload = {"count": len(cookies), "cookies": cookies, "url": safe_url}
    if args.json:
        print(_dump_json(payload))
        return 0

    print(f"Cookies: {len(cookies)}")
    for cookie in cookies:
        print(f"- {cookie.get('name')} @ {cookie.get('domain')}{cookie.get('path', '/')}")
    return 0


def _run_config(args: argparse.Namespace) -> int:
    if args.show:
        return _show_config_status(use_json=args.json)
    if args.reset:
        return _reset_config(args)
    if args.json:
        print(_dump_json({"error": "--json is only supported with --show or --reset"}))
        return 1
    return _attr("ConfigWizard")(provider=args.provider).run()


async def _run_setup() -> int:
    import asyncio

    server = _attr("start_setup")()
    print(
        f"okta: setup is open in your browser. If it isn't, visit:\n  {server.url}",
        file=sys.stderr,
    )
    _attr("open_browser")(server.url)
    try:
        await asyncio.to_thread(server.done.wait)
    finally:
        server.close()
    print("okta: setup finished", file=sys.stderr)
    return 0


def _run_export(args: argparse.Namespace) -> int:
    refusal = _attr("export_refusal")(args.confirmed, sys.stdout.isatty())
    if refusal:
        print(f"okta: {refusal}", file=sys.stderr)
        return 1
    stored_settings = _attr("load_settings")()
    stored_cls = _attr("StoredCredentials")
    has_all_env = bool(
        os.environ.get("OKTA_USERNAME")
        and os.environ.get("OKTA_PASSWORD")
        and os.environ.get("OKTA_TOTP_SECRET")
    )
    stored_credentials = (
        stored_cls()
        if has_all_env or not _attr("uses_keyring")(stored_settings)
        else _attr("load_stored_credentials")()
    )
    credentials = _attr("resolve_credentials")(
        app_settings=stored_settings,
        stored_credentials=stored_credentials,
        progress=_show_progress,
        read_totp_secret=True,
    )
    output = _attr("export_json")(credentials)
    if output is None:
        print("okta: no username or password to export. Run `okta setup` first.", file=sys.stderr)
        return 1
    print(output)
    return 0


def _resolve_credentials_with_source(
    args: argparse.Namespace,
    stored_settings: AppSettings,
    *,
    progress: Callable[[str], None] | None = None,
) -> tuple[str, str, str | None, Callable[[], Awaitable[str]] | None, bool]:
    active_progress = _show_progress if progress is None else progress
    has_all_direct = bool(
        (args.username or os.environ.get("OKTA_USERNAME"))
        and (args.password or os.environ.get("OKTA_PASSWORD"))
        and (args.totp_secret or os.environ.get("OKTA_TOTP_SECRET"))
    )
    stored_cls = _attr("StoredCredentials")
    stored_credentials = (
        stored_cls()
        if has_all_direct or not _attr("uses_keyring")(stored_settings)
        else _attr("load_stored_credentials")()
    )
    credentials = _attr("resolve_credentials")(
        explicit_username=args.username,
        explicit_password=args.password,
        explicit_totp_secret=args.totp_secret,
        app_settings=stored_settings,
        stored_credentials=stored_credentials,
        progress=active_progress,
    )
    provider_error = getattr(credentials, "provider_error", None)
    if provider_error and active_progress is _quiet_progress and sys.stdin.isatty():
        print(f"okta: {provider_error}", file=sys.stderr, flush=True)
    from_store = bool(credentials.username)
    username = _require_value(
        credentials.username,
        "Username",
        secret=False,
        provider_error=provider_error,
    )
    password = _require_value(
        credentials.password,
        "Password",
        secret=True,
        provider_error=provider_error,
    )
    totp_code = credentials.totp_code(active_progress)
    # With a TOTP field in 1Password there's nothing to ask for.
    totp_secret = (
        None if totp_code else _prompt_optional_value(credentials.totp_secret, "TOTP secret")
    )
    return username, password, totp_secret, totp_code, from_store


def _resolve_credentials(
    args: argparse.Namespace,
    stored_settings: AppSettings,
    *,
    progress: Callable[[str], None] | None = None,
) -> tuple[str, str, str | None, Callable[[], Awaitable[str]] | None]:
    username, password, totp_secret, totp_code, _ = _resolve_credentials_with_source(
        args, stored_settings, progress=progress
    )
    return username, password, totp_secret, totp_code


def _show_progress(message: str) -> None:
    """Sign-in takes a few round trips to Okta; say which one we're on. stderr, so
    --json output on stdout stays clean."""
    print(f"okta: {message}...", file=sys.stderr, flush=True)


def _warn_ignored(args: argparse.Namespace, *names: str) -> None:
    for name in names:
        if getattr(args, name) not in (None, False):
            flag = "--" + name.replace("_", "-")
            print(
                f"okta: {flag} is ignored since 0.3.0: sign-in no longer uses a browser.",
                file=sys.stderr,
            )


def _require_value(
    value: str | None,
    label: str,
    *,
    secret: bool,
    provider_error: str | None = None,
) -> str:
    if value:
        return value
    if not sys.stdin.isatty():
        if provider_error:
            raise SystemExit(f"{provider_error}. {label} is required in non-interactive mode.")
        raise SystemExit(f"{label} is required in non-interactive mode.")

    while True:
        if secret:
            from getpass import getpass

            entered = getpass(f"{label}: ")
        else:
            print(f"{label}: ", end="", file=sys.stderr, flush=True)
            entered = input().strip()
        if entered:
            return entered
        print(f"{label} is required.", file=sys.stderr)


def _prompt_optional_value(
    value: str | None,
    label: str,
) -> str | None:
    if value:
        return value
    if not sys.stdin.isatty():
        return None

    print(f"{label} (optional): ", end="", file=sys.stderr, flush=True)
    entered = input().strip()
    return entered or None


def _format_login_message(result: dict[str, Any]) -> str:
    # An Okta app link's session is saved under the site it landed on.
    store = _attr("session_store")
    domain_key = result.get("domain_key")
    session_path = store.get_session_path(f"https://{domain_key}/") if domain_key else None
    message = result["message"]
    if session_path:
        return (
            f"{message}\n"
            f"Sensitive session data is stored locally under: {store.SESSIONS_DIR}\n"
            f"Session file: {session_path}"
        )
    return message


def _format_check_message(result: dict[str, Any]) -> str:
    return f"{result['message']} ({result['domain_key']})"


def _show_config_status(*, use_json: bool) -> int:
    credential_status = _attr("get_store_status")()
    settings_status = _attr("describe_settings")()
    payload = {
        "credential_provider": settings_status["credential_provider"],
        "keyring_available": credential_status["available"],
        "keyring_backend": credential_status["backend"],
        "keyring_error": credential_status["error"],
        "username": credential_status.get("username"),
        "password_stored": credential_status.get("password_stored", False),
        "totp_secret_stored": credential_status.get("totp_secret_stored", False),
        "default_url": settings_status["default_url"],
        "config_path": settings_status["config_path"],
        "op_vault": settings_status["op_vault"],
        "op_item": settings_status["op_item"],
        "op_env_file": settings_status["op_env_file"],
        "op_env_file_exists": settings_status["op_env_file_exists"],
    }

    if use_json:
        print(_dump_json({k: v for k, v in payload.items() if v is not None}))
        return 0

    print(f"Credential provider: {payload['credential_provider']}")
    print(f"Keyring available: {'yes' if payload['keyring_available'] else 'no'}")
    print(f"Keyring backend: {payload['keyring_backend']}")
    if payload["keyring_error"]:
        print(f"Keyring error: {payload['keyring_error']}")
    print(f"Username: {payload['username'] or '(not set)'}")
    print(f"Password stored: {'yes' if payload['password_stored'] else 'no'}")
    print(f"TOTP secret stored: {'yes' if payload['totp_secret_stored'] else 'no'}")
    print(f"Default URL: {payload['default_url'] or '(not set)'}")
    if payload["credential_provider"] == "op":
        print(f"1Password vault: {payload['op_vault'] or '(not set)'}")
        print(f"1Password item: {payload['op_item'] or '(not set)'}")
        print(f"op env file: {payload['op_env_file'] or '(not set)'}")
        print(f"op env file exists: {'yes' if payload['op_env_file_exists'] else 'no'}")
    print(f"Settings file: {payload['config_path']}")
    return 0


def _reset_config(args: argparse.Namespace) -> int:
    current_settings = _attr("load_settings")()
    keyring_status = _attr("get_store_status")()
    if not args.yes:
        if not sys.stdin.isatty():
            print("--reset requires --yes in non-interactive mode.", file=sys.stderr)
            return 1

        confirmed = input("Delete stored credentials and local settings? [y/N]: ").strip().lower()
        if confirmed not in {"y", "yes"}:
            message = "Reset cancelled."
            if args.json:
                print(_dump_json({"deleted": False, "message": message}))
            else:
                print(message)
            return 1

    keyring_error = None
    should_clear_keyring = _attr("uses_keyring")(current_settings) or bool(
        keyring_status["available"]
    )
    if should_clear_keyring:
        cred_error_cls = _attr("CredentialStoreError")
        try:
            _attr("clear_credentials")()
        except cred_error_cls as exc:
            keyring_error = str(exc)

    _attr("clear_op_env_file")(current_settings)
    _attr("clear_settings")()
    okta_session_error = None
    try:
        _attr("session_store").clear_okta_sessions()
    except OSError as exc:
        okta_session_error = str(exc)
    deleted = keyring_error is None and okta_session_error is None
    if deleted:
        message = "Stored credentials and local settings deleted."
    elif keyring_error and okta_session_error:
        message = (
            f"Local settings were deleted, but OS keyring cleanup failed ({keyring_error}) "
            f"and Okta session cleanup failed ({okta_session_error})"
        )
    elif keyring_error:
        message = f"Local settings were deleted, but OS keyring cleanup failed: {keyring_error}"
    else:
        message = (
            f"Local settings were deleted, but Okta session cleanup failed: {okta_session_error}"
        )
    payload = {"deleted": deleted, "message": message}
    if args.json:
        print(_dump_json(payload))
    else:
        stream = sys.stdout if deleted else sys.stderr
        print(payload["message"], file=stream)
    return 0 if deleted else 1


def _print_result(
    payload: dict[str, Any],
    *,
    use_json: bool,
    success_key: str,
    success_text: str,
    failure_text: str,
) -> int:
    sanitized = _sanitize_payload(payload)
    success = bool(sanitized.get(success_key))
    if use_json:
        print(_dump_json(sanitized))
    else:
        stream = sys.stdout if success else sys.stderr
        print(success_text if success else failure_text, file=stream)
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
