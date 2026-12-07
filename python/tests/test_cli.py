import io
import json
from pathlib import Path

import pytest

from fake_op import install_fake_op
from okta_auth import GlobalProtectResult, cli
from okta_auth.credential_store import CredentialStoreError, StoredCredentials
from okta_auth.settings import AppSettings


def test_okta_defaults_to_login(monkeypatch, capsys) -> None:
    async def fake_perform_login(**kwargs):
        assert kwargs["url"] == "https://portal.example.com"
        assert kwargs["username"] == "user@example.com"
        assert kwargs["password"] == "secret"
        assert kwargs["totp_secret"] is None
        return {
            "success": True,
            "domain_key": "portal.example.com",
            "message": "Session saved for portal.example.com",
            "url": "https://portal.example.com",
        }

    monkeypatch.setattr(cli, "perform_login", fake_perform_login)
    monkeypatch.setattr(cli.session_store, "get_session_path", lambda url: "/tmp/session.json")
    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", Path("/tmp/sessions"))
    monkeypatch.setattr(cli, "load_settings", lambda: AppSettings())
    monkeypatch.setattr(cli, "load_stored_credentials", lambda: StoredCredentials())

    exit_code = cli.main(
        [
            "https://portal.example.com",
            "--username",
            "user@example.com",
            "--password",
            "secret",
        ]
    )

    assert exit_code == 0
    output = capsys.readouterr().out
    assert "Session saved for portal.example.com" in output
    assert "Sensitive session data is stored locally under: /tmp/sessions" in output
    assert "Session file: /tmp/session.json" in output


def test_okta_login_ignores_browser_options_from_before_0_3(monkeypatch, capsys) -> None:
    async def fake_perform_login(**kwargs):
        assert set(kwargs) == {
            "url",
            "username",
            "password",
            "totp_secret",
            "totp_code",
            "progress",
        }
        return {
            "success": True,
            "domain_key": "portal.example.com",
            "message": "Session saved for portal.example.com",
            "url": "https://portal.example.com",
        }

    monkeypatch.setattr(cli, "perform_login", fake_perform_login)
    monkeypatch.setattr(cli.session_store, "get_session_path", lambda url: None)
    monkeypatch.setattr(cli, "load_settings", lambda: AppSettings())
    monkeypatch.setattr(cli, "load_stored_credentials", lambda: StoredCredentials())

    exit_code = cli.main(
        [
            "https://portal.example.com",
            "--username",
            "user@example.com",
            "--password",
            "secret",
            "--headed",
            "--timeout-ms",
            "1000",
            "--settle-ms",
            "2500",
        ]
    )

    assert exit_code == 0
    errors = capsys.readouterr().err
    for flag in ["--headed", "--timeout-ms", "--settle-ms"]:
        assert f"{flag} is ignored since 0.3.0" in errors


def test_okta_login_exits_77_when_okta_rejects_the_credentials(monkeypatch, capsys) -> None:
    async def fake_perform_login(**kwargs):
        return {
            "success": False,
            "domain_key": None,
            "message": "Login failed: credentials_rejected: Okta rejected the username or password",
            "url": kwargs["url"],
            "error_code": "credentials_rejected",
        }

    monkeypatch.setattr(cli, "perform_login", fake_perform_login)
    monkeypatch.setattr(cli, "load_settings", lambda: AppSettings())
    monkeypatch.setattr(cli, "load_stored_credentials", lambda: StoredCredentials())

    exit_code = cli.main(
        ["https://portal.example.com", "--username", "user@example.com", "--password", "x"]
    )

    assert exit_code == 77
    assert "credentials_rejected" in capsys.readouterr().err


def test_okta_globalprotect_prints_the_openconnect_cookie_as_json(
    monkeypatch, capsys, tmp_path
) -> None:
    async def fake_sign_in_globalprotect(**kwargs):
        assert kwargs["server"] == "vpn.example.edu"
        assert kwargs["interface"] == "portal"
        assert kwargs["device_token"] is None
        return GlobalProtectResult(
            interface="portal",
            user="user@example.com",
            cookie_name="portal-userauthcookie",
            cookie="gp-cookie",
            device_token="dt-1",
        )

    monkeypatch.setattr(cli, "sign_in_globalprotect", fake_sign_in_globalprotect)
    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setattr(cli, "load_settings", lambda: AppSettings())
    monkeypatch.setattr(cli, "load_stored_credentials", lambda: StoredCredentials())

    exit_code = cli.main(
        [
            "globalprotect",
            "vpn.example.edu",
            "--interface",
            "portal",
            "--username",
            "user@example.com",
            "--password",
            "secret",
        ]
    )

    assert exit_code == 0
    assert json.loads(capsys.readouterr().out) == {
        "server": "vpn.example.edu",
        "interface": "portal",
        "user": "user@example.com",
        "cookieName": "portal-userauthcookie",
        "cookie": "gp-cookie",
    }
    assert cli.session_store.read_device_token("https://vpn.example.edu/") == "dt-1"


def test_okta_globalprotect_keeps_interactive_prompts_out_of_json(
    monkeypatch, capsys, tmp_path
) -> None:
    async def fake_sign_in_globalprotect(**kwargs):
        assert kwargs["username"] == "user@example.com"
        assert kwargs["password"] == "secret"
        assert kwargs["totp_secret"] is None
        return GlobalProtectResult(
            "gateway", "user@example.com", "prelogin-cookie", "gp-cookie", None
        )

    stdin = io.StringIO("\nuser@example.com\n\n")
    monkeypatch.setattr(stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys, "stdin", stdin)
    monkeypatch.setattr(cli, "sign_in_globalprotect", fake_sign_in_globalprotect)
    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setattr(cli, "load_settings", lambda: AppSettings())
    monkeypatch.setattr(cli, "load_stored_credentials", lambda: StoredCredentials())
    for name in ["OKTA_USERNAME", "OKTA_PASSWORD", "OKTA_TOTP_SECRET"]:
        monkeypatch.delenv(name, raising=False)

    exit_code = cli.main(["globalprotect", "vpn.example.edu", "--password", "secret"])

    assert exit_code == 0
    output = capsys.readouterr()
    assert json.loads(output.out)["cookie"] == "gp-cookie"
    assert "Username: " in output.err
    assert "Username is required." in output.err
    assert "TOTP secret (optional): " in output.err


def test_okta_defaults_to_stored_config(monkeypatch) -> None:
    async def fake_perform_login(**kwargs):
        assert kwargs["url"] == "https://portal.example.com"
        assert kwargs["username"] == "user@example.com"
        assert kwargs["password"] == "secret"
        assert kwargs["totp_secret"] == "JBSWY3DPEHPK3PXP"
        return {
            "success": True,
            "domain_key": "portal.example.com",
            "message": "Session saved for portal.example.com",
            "url": "https://portal.example.com",
        }

    monkeypatch.setattr(cli, "perform_login", fake_perform_login)
    monkeypatch.setattr(
        cli,
        "load_settings",
        lambda: AppSettings(
            default_url="https://portal.example.com",
            credential_provider="keyring",
        ),
    )
    monkeypatch.setattr(
        cli,
        "load_stored_credentials",
        lambda: StoredCredentials(
            username="user@example.com",
            password="secret",
            totp_secret="JBSWY3DPEHPK3PXP",
        ),
    )
    monkeypatch.setattr(cli.session_store, "get_session_path", lambda url: None)

    exit_code = cli.main([])

    assert exit_code == 0


def test_okta_config_show_json(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        cli,
        "get_store_status",
        lambda: {
            "available": True,
            "backend": "FakeKeyring",
            "error": None,
            "username": "user@example.com",
            "password_stored": True,
            "totp_secret_stored": False,
        },
    )
    monkeypatch.setattr(
        cli,
        "describe_settings",
        lambda: {
            "config_exists": True,
            "config_path": "/tmp/config.json",
            "default_url": "https://portal.example.com",
            "credential_provider": "op",
            "op_vault": "Personal",
            "op_item": "Okta MCP",
            "op_username_field": "username",
            "op_password_field": "password",
            "op_totp_secret_field": "totp_secret",
            "op_env_file": "/tmp/op.env",
            "op_env_file_exists": True,
        },
    )

    exit_code = cli.main(["config", "--show", "--json"])

    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["keyring_available"] is True
    assert payload["keyring_backend"] == "FakeKeyring"
    assert payload["default_url"] == "https://portal.example.com"
    assert payload["credential_provider"] == "op"
    assert payload["op_env_file"] == "/tmp/op.env"


def test_okta_list_handles_legacy_session_metadata(monkeypatch, capsys, tmp_path) -> None:
    sessions_dir = tmp_path / "sessions"
    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", sessions_dir)
    sessions_dir.mkdir(parents=True)

    (sessions_dir / "portal.example.com.json").write_text(
        json.dumps(
            {
                "cookies": [{"name": "sid"}, {"name": "csrf"}],
                "origins": [{"origin": "https://portal.example.com"}],
            }
        ),
        encoding="utf-8",
    )
    (sessions_dir / "portal.example.com.meta.json").write_text(
        json.dumps(
            {
                "url": "https://portal.example.com/student",
                "domain_key": "portal.example.com",
                "saved_at": 1,
                "saved_at_iso": "1970-01-01T00:00:01Z",
            }
        ),
        encoding="utf-8",
    )

    exit_code = cli.main(["list"])

    assert exit_code == 0
    output = capsys.readouterr().out
    assert "Saved sessions: 1" in output
    assert "cookies 2 | origins 1" in output


def test_okta_config_reset_reports_failure_when_keyring_cleanup_fails(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        cli,
        "load_settings",
        lambda: AppSettings(
            credential_provider="keyring",
            op_env_file="/tmp/op.env",
        ),
    )
    monkeypatch.setattr(
        cli,
        "get_store_status",
        lambda: {
            "available": True,
            "backend": "FakeKeyring",
            "error": None,
            "username": "user@example.com",
            "password_stored": True,
            "totp_secret_stored": False,
        },
    )
    monkeypatch.setattr(
        cli,
        "clear_credentials",
        lambda: (_ for _ in ()).throw(CredentialStoreError("keyring locked")),
    )
    clear_calls = []
    monkeypatch.setattr(
        cli, "clear_op_env_file", lambda app_settings: clear_calls.append(app_settings)
    )
    monkeypatch.setattr(cli, "clear_settings", lambda: clear_calls.append("settings"))

    exit_code = cli.main(["config", "--reset", "--yes", "--json"])

    assert exit_code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["deleted"] is False
    assert "keyring locked" in payload["message"]
    assert len(clear_calls) == 2


def test_okta_ignores_keyring_when_provider_is_op(monkeypatch) -> None:
    async def fake_perform_login(**kwargs):
        assert kwargs["url"] == "https://portal.example.com"
        assert kwargs["username"] == "env-user@example.com"
        assert kwargs["password"] == "env-secret"
        assert kwargs["totp_secret"] == "ENVTOTP"
        return {
            "success": True,
            "domain_key": "portal.example.com",
            "message": "Session saved for portal.example.com",
            "url": "https://portal.example.com",
        }

    monkeypatch.setattr(cli, "perform_login", fake_perform_login)
    monkeypatch.setattr(
        cli,
        "load_settings",
        lambda: AppSettings(
            default_url="https://portal.example.com",
            credential_provider="op",
            op_env_file="/tmp/op.env",
        ),
    )
    monkeypatch.setattr(
        cli,
        "load_stored_credentials",
        lambda: StoredCredentials(
            username="keyring-user@example.com",
            password="keyring-secret",
            totp_secret="KEYRINGTOTP",
        ),
    )
    monkeypatch.setattr(cli.session_store, "get_session_path", lambda url: None)
    monkeypatch.setenv("OKTA_USERNAME", "env-user@example.com")
    monkeypatch.setenv("OKTA_PASSWORD", "env-secret")
    monkeypatch.setenv("OKTA_TOTP_SECRET", "ENVTOTP")

    exit_code = cli.main([])

    assert exit_code == 0


def test_okta_resolves_op_references_from_environment(monkeypatch) -> None:
    async def fake_perform_login(**kwargs):
        assert kwargs["url"] == "https://portal.example.com"
        assert kwargs["username"] == "resolved-user@example.com"
        assert kwargs["password"] == "resolved-secret"
        assert kwargs["totp_secret"] is None
        assert await kwargs["totp_code"]() == "654321"
        return {
            "success": True,
            "domain_key": "portal.example.com",
            "message": "Session saved for portal.example.com",
            "url": "https://portal.example.com",
        }

    monkeypatch.setattr(cli, "perform_login", fake_perform_login)
    monkeypatch.setattr(
        cli,
        "load_settings",
        lambda: AppSettings(
            default_url="https://portal.example.com",
            credential_provider="op",
        ),
    )
    monkeypatch.setattr(cli.session_store, "get_session_path", lambda url: None)
    monkeypatch.setenv("OKTA_USERNAME", "op://Private/Okta/username")
    monkeypatch.setenv("OKTA_PASSWORD", "op://Private/Okta/password")
    monkeypatch.setenv("OKTA_TOTP_SECRET", "op://Private/Okta/totp_secret")
    calls = install_fake_op(
        monkeypatch,
        {
            "op://Private/Okta/username": "resolved-user@example.com",
            "op://Private/Okta/password": "resolved-secret",
        },
        codes={"op://Private/Okta/totp_secret?attribute=otp": "654321"},
    )

    exit_code = cli.main([])

    assert exit_code == 0
    # One approval for the username and password, then only codes.
    assert [call[0] for call in calls] == ["inject", "read"]


def test_okta_check_json(monkeypatch, capsys) -> None:
    async def fake_verify_session(**kwargs):
        assert kwargs["url"] == "https://portal.example.com"
        return {
            "valid": True,
            "domain_key": "portal.example.com",
            "message": "Session is active",
            "url": "https://portal.example.com",
        }

    monkeypatch.setattr(cli, "verify_session", fake_verify_session)

    exit_code = cli.main(["check", "https://portal.example.com", "--json"])

    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is True
    assert payload["domain_key"] == "portal.example.com"


def test_okta_says_when_it_waits_on_1password_and_why_a_read_failed(monkeypatch, capsys) -> None:
    async def fake_perform_login(**kwargs):
        raise AssertionError("sign-in must not start without credentials")

    monkeypatch.setattr(cli, "perform_login", fake_perform_login)
    monkeypatch.setattr(
        cli,
        "load_settings",
        lambda: AppSettings(default_url="https://portal.example.com", credential_provider="op"),
    )
    monkeypatch.setattr(cli.session_store, "get_session_path", lambda url: None)
    monkeypatch.setenv("OKTA_USERNAME", "op://Private/Okta/username")
    monkeypatch.setenv("OKTA_PASSWORD", "op://Private/Okta/password")
    monkeypatch.setenv("OKTA_TOTP_SECRET", "op://Private/Okta/totp_secret")
    install_fake_op(monkeypatch, {}, fail=True)

    # Without a terminal to prompt on, a failed read ends the command.
    with pytest.raises(SystemExit, match="Username is required"):
        cli.main([])
    errors = capsys.readouterr().err
    assert "okta: Reading the username and password from 1Password" in errors
    assert (
        "Could not read the username and password from 1Password: "
        "op inject exited with status 1" in errors
    )
    assert "dismissed" not in errors


def test_okta_help_fast_path_matches_argparse(capsys) -> None:
    exit_code = cli.main(["--help"])
    assert exit_code == 0
    # Normalize line-wrapping differences across Python 3.11/3.12/3.13 and terminal widths.
    assert " ".join(capsys.readouterr().out.split()) == " ".join(
        cli.build_parser().format_help().split()
    )


def test_okta_cli_cold_subprocess_list_and_help(tmp_path) -> None:
    import os
    import subprocess
    import sys

    env = {**os.environ, "HOME": str(tmp_path)}
    for args in (["--help"], ["--version"], ["list"]):
        proc = subprocess.run(
            [sys.executable, "-m", "okta_auth.cli", *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"{args} failed: {proc.stderr}"


def test_okta_version_matches_pyproject_and_rejects_trailing_flags(capsys) -> None:
    import re
    from pathlib import Path

    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject.read_text("utf-8"), re.M)
    assert match is not None
    expected_version = match.group(1)

    assert cli.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == expected_version

    for bad_args in (["--help", "--bogus"], ["-h", "--bogus"], ["--version", "--bogus"]):
        assert cli.main(bad_args) == 2
        assert "unrecognized arguments: --bogus" in capsys.readouterr().err


def test_okta_config_reset_clears_okta_sessions(monkeypatch, tmp_path) -> None:
    from okta_auth.core import Cookie

    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", tmp_path / "sessions")
    cli.session_store.save_okta_session(
        [Cookie("sid", "okta-session", "example.okta.com")],
        username="alice@example.edu",
        idp_host="example.okta.com",
        is_default_account=True,
    )
    assert len(cli.session_store.read_okta_session()) == 1

    monkeypatch.setattr(cli, "load_settings", lambda: AppSettings(credential_provider="op"))
    monkeypatch.setattr(
        cli,
        "get_store_status",
        lambda: {"available": False, "backend": None, "error": None},
    )
    monkeypatch.setattr(cli, "clear_op_env_file", lambda _s: None)
    monkeypatch.setattr(cli, "clear_settings", lambda: None)

    assert cli.main(["config", "--reset", "--yes"]) == 0
    assert cli.session_store.read_okta_session() == []


def test_okta_config_reset_reports_okta_session_unlink_failure(
    monkeypatch, tmp_path, capsys
) -> None:
    from pathlib import Path

    from okta_auth.core import Cookie

    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", tmp_path / "sessions")
    cli.session_store.save_okta_session(
        [Cookie("sid", "okta-session", "example.okta.com")],
        username="alice@example.edu",
        idp_host="example.okta.com",
        is_default_account=True,
    )
    okta_file = tmp_path / "okta-sessions" / "example.okta.com.json"
    real_unlink = Path.unlink

    def fail_okta_unlink(self: Path, *args, **kwargs) -> None:
        if self == okta_file:
            raise PermissionError("permission denied")
        real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_okta_unlink)
    monkeypatch.setattr(cli, "load_settings", lambda: AppSettings(credential_provider="op"))
    monkeypatch.setattr(
        cli,
        "get_store_status",
        lambda: {"available": False, "backend": None, "error": None},
    )
    monkeypatch.setattr(cli, "clear_op_env_file", lambda _s: None)
    monkeypatch.setattr(cli, "clear_settings", lambda: None)

    assert cli.main(["config", "--reset", "--yes", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["deleted"] is False
    assert "Okta session cleanup failed" in payload["message"]


def test_okta_delete_reports_okta_session_unlink_failure(monkeypatch, tmp_path, capsys) -> None:
    from pathlib import Path

    from okta_auth.core import Cookie

    target = "https://portal.example.edu/"
    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", tmp_path / "sessions")
    cli.session_store.save_session(target, [Cookie("session", "v1", "portal.example.edu")])
    cli.session_store.save_okta_session(
        [Cookie("sid", "okta-session", "example.okta.com")],
        app_url=target,
        username="alice@example.edu",
        idp_host="example.okta.com",
        is_default_account=True,
    )
    okta_file = tmp_path / "okta-sessions" / "example.okta.com.json"
    real_unlink = Path.unlink

    def fail_okta_unlink(self: Path, *args, **kwargs) -> None:
        if self == okta_file:
            raise PermissionError("permission denied")
        real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_okta_unlink)

    assert cli.main(["delete", target, "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["deleted"] is False
    assert "Failed to delete session" in payload["message"]


def test_okta_cli_emits_compact_json_when_piped_and_omits_none_config_fields(
    monkeypatch, capsys
) -> None:
    monkeypatch.setattr(
        cli,
        "get_store_status",
        lambda: {
            "available": False,
            "backend": None,
            "error": None,
            "username": None,
            "password_stored": False,
            "totp_secret_stored": False,
        },
    )
    monkeypatch.setattr(
        cli,
        "describe_settings",
        lambda: {
            "config_exists": False,
            "config_path": "/tmp/config.json",
            "default_url": None,
            "credential_provider": "keyring",
            "op_vault": None,
            "op_item": None,
            "op_env_file": "/tmp/op.env",
            "op_env_file_exists": False,
        },
    )

    assert cli.main(["config", "--show", "--json"]) == 0
    out = capsys.readouterr().out.strip()
    # Piped stdout -> compact single-line JSON with None fields omitted.
    assert "\n" not in out
    payload = json.loads(out)
    assert all(v is not None for v in payload.values())
    assert "keyring_error" not in payload
    assert "op_vault" not in payload
    assert payload["credential_provider"] == "keyring"


def test_okta_cookies_filters_expired_and_supports_header_flag(
    monkeypatch, capsys, tmp_path
) -> None:
    import time

    from okta_auth.core import Cookie

    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", tmp_path / "sessions")
    url = "https://learning.example.edu/app/page"
    now = int(time.time())
    cli.session_store.save_session(
        url,
        [
            Cookie("session", "root-val", "learning.example.edu", "/", now + 3600),
            Cookie("session", "app-val", "learning.example.edu", "/app", None),
            Cookie("expired", "old-val", "learning.example.edu", "/", now - 30),
        ],
    )

    # Compact JSON output excludes expired cookies.
    assert cli.main(["cookies", url, "--json"]) == 0
    raw = capsys.readouterr().out.strip()
    assert "\n" not in raw
    parsed = json.loads(raw)
    assert parsed["count"] == 2
    assert all(c["name"] != "expired" for c in parsed["cookies"])

    # --header prints a Cookie header directly (longest path first).
    assert cli.main(["cookies", url, "--header"]) == 0
    assert capsys.readouterr().out.strip() == "session=app-val; session=root-val"

    # URL path parameters (/app;v=1) must NOT match Path=/app (RFC 6265).
    assert cli.main(["cookies", "https://learning.example.edu/app;v=1", "--header"]) == 0
    assert capsys.readouterr().out.strip() == "session=root-val"


def test_okta_login_json_suppresses_stderr_progress(monkeypatch, capsys) -> None:
    async def fake_perform_login(**kwargs):
        kwargs["progress"]("Opening portal.example.com")
        kwargs["progress"]("Signing in at example.okta.com")
        return {
            "success": True,
            "domain_key": "portal.example.com",
            "message": "Session saved for portal.example.com",
            "url": kwargs["url"],
        }

    monkeypatch.setattr(cli, "perform_login", fake_perform_login)
    monkeypatch.setattr(cli.session_store, "get_session_path", lambda url: None)
    monkeypatch.setattr(cli, "load_settings", lambda: AppSettings())
    monkeypatch.setattr(cli, "load_stored_credentials", lambda: StoredCredentials())

    exit_code = cli.main(
        [
            "login",
            "https://portal.example.com",
            "--username",
            "user@example.com",
            "--password",
            "secret",
            "--json",
        ]
    )
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "\n" not in captured.out.strip()
    assert captured.err == ""


def test_okta_cookies_handles_null_cookies_bool_expires_and_header_security(
    monkeypatch, capsys, tmp_path
) -> None:
    import time

    sessions_dir = tmp_path / "sessions"
    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", sessions_dir)
    sessions_dir.mkdir(parents=True)

    # 1. {"cookies": null} must not crash with TypeError.
    null_file = sessions_dir / "null.example.edu.json"
    null_file.write_text(json.dumps({"cookies": None}), encoding="utf-8")
    assert cli.main(["cookies", "https://null.example.edu/", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "count": 0,
        "cookies": [],
        "url": "https://null.example.edu/",
    }

    # 2. Exact-host policy (never parent/other host even with --domain), Secure flag,
    # empty domain, schemeless URL, bool expires, and query/fragment stripping.
    now = int(time.time())
    app_file = sessions_dir / "app.example.edu.json"
    app_file.write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "sid",
                        "value": "exact-val",
                        "domain": "app.example.edu",
                        "path": "/",
                        "secure": True,
                        "expires": now + 3600,
                    },
                    {
                        "name": "parent_only",
                        "value": "parent-val",
                        "domain": ".example.edu",
                        "path": "/",
                        "secure": True,
                        "expires": now + 3600,
                    },
                    {
                        "name": "okta_sid",
                        "value": "secret-idp",
                        "domain": "example.okta.com",
                        "path": "/",
                        "secure": True,
                        "expires": now + 3600,
                    },
                    {
                        "name": "prefs",
                        "value": "light",
                        "domain": "app.example.edu",
                        "path": "/",
                        "secure": False,
                        "expires": True,
                    },
                    {
                        "name": "empty_dom",
                        "value": "bad",
                        "domain": "",
                        "path": "/",
                        "secure": False,
                        "expires": now + 3600,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    assert cli.main(["cookies", "https://app.example.edu/", "--header"]) == 0
    assert capsys.readouterr().out.strip() == "sid=exact-val; prefs=light"

    # --domain narrows ONLY within exact host; it NEVER enables other hosts or parent domains.
    assert (
        cli.main(["cookies", "https://app.example.edu/", "--domain", "okta.com", "--header"]) == 1
    )
    assert "secret-idp" not in capsys.readouterr().out

    assert (
        cli.main(["cookies", "https://app.example.edu/", "--domain", "example.edu", "--header"])
        == 0
    )
    assert capsys.readouterr().out.strip() == "sid=exact-val; prefs=light"

    # http:// omits Secure cookies.
    assert cli.main(["cookies", "http://app.example.edu/", "--header"]) == 0
    assert capsys.readouterr().out.strip() == "prefs=light"

    # Schemeless URL normalizes to https://.
    assert cli.main(["cookies", "app.example.edu", "--header"]) == 0
    assert capsys.readouterr().out.strip() == "sid=exact-val; prefs=light"

    # Query/fragment secrets are stripped from ALL cookie JSON outputs and errors.
    secret_url = "https://app.example.edu/cb?code=QUERY_SECRET#token=FRAG_SECRET"
    assert cli.main(["cookies", secret_url, "--json"]) == 0
    out_json = capsys.readouterr().out
    assert "QUERY_SECRET" not in out_json and "FRAG_SECRET" not in out_json
    assert json.loads(out_json)["url"] == "https://app.example.edu/cb"

    assert cli.main(["cookies", secret_url, "--header", "--json"]) == 0
    out_hdr = capsys.readouterr().out
    assert "QUERY_SECRET" not in out_hdr and "FRAG_SECRET" not in out_hdr
    assert json.loads(out_hdr)["url"] == "https://app.example.edu/cb"

    # No-match --header --json stderr error strips query/fragment too.
    assert cli.main(["cookies", secret_url, "--domain", "okta.com", "--header", "--json"]) == 1
    err_nomatch = capsys.readouterr().err
    assert "QUERY_SECRET" not in err_nomatch and "FRAG_SECRET" not in err_nomatch
    assert json.loads(err_nomatch)["url"] == "https://app.example.edu/cb"

    # Missing-session --json stderr error strips query/fragment too.
    missing_secret_url = "https://missing.example.edu/cb?code=QUERY_SECRET#token=FRAG_SECRET"
    assert cli.main(["cookies", missing_secret_url, "--json"]) == 1
    err_missing = capsys.readouterr().err
    assert "QUERY_SECRET" not in err_missing and "FRAG_SECRET" not in err_missing
    assert json.loads(err_missing)["url"] == "https://missing.example.edu/cb"


def test_okta_cookies_normalizes_schemeless_path_and_non_ascii_percent_encoding(
    monkeypatch, tmp_path, capsys
) -> None:
    import time

    sessions_dir = tmp_path / "sessions"
    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", sessions_dir)
    sessions_dir.mkdir(parents=True)
    now = int(time.time())
    (sessions_dir / "app.example.test.json").write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "sub_sid",
                        "value": "sub-val",
                        "domain": "app.example.test",
                        "path": "/sub",
                        "secure": True,
                        "expires": now + 3600,
                    },
                    {
                        "name": "cafe_sid",
                        "value": "cafe-val",
                        "domain": "app.example.test",
                        "path": "/caf%C3%A9",
                        "secure": True,
                        "expires": now + 3600,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    # Schemeless URL with path (`app.example.test/sub`) finds `app.example.test.json`!
    assert cli.main(["cookies", "app.example.test/sub", "--header"]) == 0
    assert capsys.readouterr().out.strip() == "sub_sid=sub-val"

    # Non-ASCII path (`/café` and schemeless `app.example.test/café/menu`) matches `Path=/caf%C3%A9`!
    assert cli.main(["cookies", "https://app.example.test/café", "--header"]) == 0
    assert capsys.readouterr().out.strip() == "cafe_sid=cafe-val"

    assert cli.main(["cookies", "app.example.test/café/menu", "--header"]) == 0
    assert capsys.readouterr().out.strip() == "cafe_sid=cafe-val"

    # Schemeless URL whose query contains `://` must still normalize to `https://`!
    assert (
        cli.main(
            [
                "cookies",
                "app.example.test/café?next=https://other.example.test/",
                "--header",
            ]
        )
        == 0
    )
    assert capsys.readouterr().out.strip() == "cafe_sid=cafe-val"


def test_okta_cookies_rfc3986_dot_segments_preserve_trailing_slash(
    monkeypatch, tmp_path, capsys
) -> None:
    import time

    sessions_dir = tmp_path / "sessions"
    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", sessions_dir)
    sessions_dir.mkdir(parents=True)
    now = int(time.time())
    (sessions_dir / "example.test.json").write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "app_slash",
                        "value": "v1",
                        "domain": "example.test",
                        "path": "/app/",
                        "secure": True,
                        "expires": now + 3600,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    for matching_url in (
        "https://example.test/app/.",
        "https://example.test/app/sub/..",
        "https://example.test/app/./",
        "https://example.test/app/.?x=1",
    ):
        assert cli.main(["cookies", matching_url, "--header"]) == 0, matching_url
        assert capsys.readouterr().out.strip() == "app_slash=v1", matching_url

    # `/app` (no trailing slash) must NOT match `Path=/app/`.
    assert cli.main(["cookies", "https://example.test/app", "--header"]) == 1
    assert "No live cookies match this URL" in capsys.readouterr().err


def test_okta_login_json_and_mcp_surface_1password_error_instead_of_generic_missing(
    monkeypatch, capsys, tmp_path
) -> None:
    import asyncio

    from okta_auth import adapter, onepassword, server

    async def fail_perform_login(**kwargs):
        raise AssertionError("sign-in must not start without credentials")

    settings = AppSettings(default_url="https://portal.example.com", credential_provider="op")
    monkeypatch.setattr(cli, "perform_login", fail_perform_login)
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setenv("OKTA_USERNAME", "op://Private/Okta/username")
    monkeypatch.setenv("OKTA_PASSWORD", "op://Private/Okta/password")
    monkeypatch.delenv("OKTA_TOTP_SECRET", raising=False)

    # 1. Mock `op` failing with "1Password vault locked" -> `login --json` returns structured JSON
    #    with the actual 1Password failure reason (not only "Username is required") and strips
    #    query, fragment, and userinfo from the returned URL!
    monkeypatch.setattr(
        onepassword,
        "read_refs",
        lambda _refs: (_ for _ in ()).throw(onepassword.OpError("1Password vault locked", 1)),
    )
    sensitive_url = "https://user:secret@app.example/login?state=synthetic#frag=1"
    exit_code = cli.main(["login", sensitive_url, "--json"])
    assert exit_code == 1
    captured1 = capsys.readouterr()
    out = captured1.out.strip()
    assert "\n" not in out
    assert "?state=" not in out and "?state=" not in captured1.err
    assert "user:secret@" not in out and "user:secret@" not in captured1.err
    assert "#frag=" not in out and "#frag=" not in captured1.err
    payload = json.loads(out)
    assert payload["success"] is False
    assert payload["url"] == "https://app.example/login"
    assert (
        "Could not read the username and password from 1Password: 1Password vault locked"
        in payload["message"]
    )

    # 2. MCP `okta_login` and `adapter.ensure_login` also surface the 1Password failure
    #    and sanitize query/fragment/userinfo from MCP error payload URL.
    monkeypatch.setattr(server, "load_settings", lambda: settings)
    monkeypatch.setattr(server, "perform_login", fail_perform_login)
    mcp_raw = asyncio.run(server.okta_login(sensitive_url))
    assert "?state=" not in mcp_raw and "user:secret@" not in mcp_raw and "#frag=" not in mcp_raw
    mcp_payload = json.loads(mcp_raw)
    assert mcp_payload["success"] is False
    assert mcp_payload["url"] == "https://app.example/login"
    assert "1Password vault locked" in mcp_payload["message"]

    monkeypatch.setattr(
        "okta_auth.runtime_credentials.load_settings",
        lambda: settings,
    )
    with pytest.raises(adapter.OktaAdapterError, match="1Password vault locked"):
        adapter.ensure_login("https://portal.example.com")

    # 3. Real `install_fake_op(..., fail=True)` still surfaces op exit status without leaking stderr.
    monkeypatch.undo()
    monkeypatch.setattr(cli, "perform_login", fail_perform_login)
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setenv("OKTA_USERNAME", "op://Private/Okta/username")
    monkeypatch.setenv("OKTA_PASSWORD", "op://Private/Okta/password")
    monkeypatch.delenv("OKTA_TOTP_SECRET", raising=False)
    install_fake_op(monkeypatch, {}, fail=True)

    assert cli.main(["login", "https://portal.example.com", "--json"]) == 1
    captured = capsys.readouterr()
    payload2 = json.loads(captured.out.strip())
    assert payload2["success"] is False
    assert (
        "Could not read the username and password from 1Password: op inject exited with status 1"
        in payload2["message"]
    )
    assert "dismissed" not in payload2["message"]
    assert "dismissed" not in captured.err


def test_okta_cli_sanitizes_urls_in_check_and_http_login_json_responses(
    monkeypatch, capsys, tmp_path
) -> None:
    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setattr(cli, "load_settings", lambda: AppSettings())
    monkeypatch.setattr(cli, "load_stored_credentials", lambda: StoredCredentials())

    # 1. Empty store `okta check --json` strips userinfo, query, and fragment.
    check_url = "https://user:dummy@round10.invalid/?state=marker#frag"
    assert cli.main(["check", "--json", check_url]) == 1
    check_cap = capsys.readouterr()
    for leak in ("user:dummy@", "?state=marker", "#frag"):
        assert leak not in check_cap.out
        assert leak not in check_cap.err
    check_payload = json.loads(check_cap.out.strip())
    assert check_payload["valid"] is False
    assert check_payload["url"] == "https://round10.invalid/"

    # 2. `okta login --json` rejecting `http://` strips userinfo, query, and fragment.
    http_url = "http://user:dummy@round10.invalid/?state=marker#frag"
    assert (
        cli.main(
            [
                "login",
                "--json",
                http_url,
                "--username",
                "dummy@example.edu",
                "--password",
                "dummy-pass",
            ]
        )
        == 1
    )
    login_cap = capsys.readouterr()
    for leak in ("user:dummy@", "?state=marker", "#frag"):
        assert leak not in login_cap.out
        assert leak not in login_cap.err
    login_payload = json.loads(login_cap.out.strip())
    assert login_payload["success"] is False
    assert login_payload["url"] == "http://round10.invalid/"
    assert "https" in login_payload["message"]


def test_okta_cli_strips_userinfo_from_schemeless_cookies_and_expired_check_domain_key(
    monkeypatch, capsys, tmp_path
) -> None:
    import time

    from okta_auth.core import Cookie

    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", tmp_path / "sessions")

    # 1. Empty store schemeless & protocol-relative URLs with userinfo:
    for empty_url in (
        "user:dummy@example.invalid/?q=x#f",
        "//user:dummy@example.invalid/?q=x#f",
    ):
        assert cli.main(["cookies", "--json", empty_url]) == 1
        cookies_cap = capsys.readouterr()
        for leak in ("user:dummy@", "user_dummy@", "?q=x", "#f"):
            assert leak not in cookies_cap.out
            assert leak not in cookies_cap.err
        cookies_payload = json.loads(cookies_cap.err.strip())
        assert cookies_payload["url"] == "https://example.invalid/"

    # 2. Protocol-relative `//example.invalid/` locates an existing `example.invalid.json` session!
    cli.session_store.save_session(
        "https://example.invalid/",
        [Cookie("sid", "proto-live", "example.invalid", "/", int(time.time()) + 3600)],
    )
    assert cli.main(["cookies", "--header", "//example.invalid/"]) == 0
    assert capsys.readouterr().out.strip() == "sid=proto-live"

    # 3. Pre-upgrade legacy `user_dummy@example.invalid.json` session remains reachable on
    #    both `check` and `delete` while redacting `domain_key` and `url` in JSON output!
    userinfo_url = "https://user:dummy@example.invalid/"
    sessions_dir = tmp_path / "sessions"
    legacy_file = sessions_dir / "user_dummy@example.invalid.json"
    legacy_file.write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "sid",
                        "value": "legacy-expired",
                        "domain": "example.invalid",
                        "path": "/",
                        "expires": int(time.time()) - 60,
                    }
                ],
                "origins": [],
            }
        ),
        encoding="utf-8",
    )
    assert cli.main(["check", "--json", userinfo_url]) == 1
    legacy_check_cap = capsys.readouterr()
    for leak in ("user:dummy@", "user_dummy@"):
        assert leak not in legacy_check_cap.out
        assert leak not in legacy_check_cap.err
    legacy_check = json.loads(legacy_check_cap.out.strip())
    assert legacy_check["valid"] is False
    assert legacy_check["message"] == "Session expired or invalid"
    assert legacy_check["domain_key"] == "example.invalid"
    assert legacy_check["url"] == "https://example.invalid/"

    assert cli.main(["delete", "--json", userinfo_url]) == 0
    legacy_del_cap = capsys.readouterr()
    for leak in ("user:dummy@", "user_dummy@"):
        assert leak not in legacy_del_cap.out
        assert leak not in legacy_del_cap.err
    legacy_del = json.loads(legacy_del_cap.out.strip())
    assert legacy_del["deleted"] is True
    assert legacy_del["url"] == "https://example.invalid/"
    assert not legacy_file.exists()


def test_okta_cli_protocol_relative_check_and_userinfo_message_redaction(
    monkeypatch, capsys, tmp_path
) -> None:
    import time

    import httpx

    from okta_auth.auth import login as login_mod
    from okta_auth.core import Cookie
    from okta_auth.core.client import Client

    sessions_dir = tmp_path / "sessions"
    monkeypatch.setattr(cli.session_store, "SESSIONS_DIR", sessions_dir)

    # 1. Protocol-relative `//example.invalid/` against a live stored session returns valid=True.
    cli.session_store.save_session(
        "https://example.invalid/",
        [Cookie("sid", "live-proto-sid", "example.invalid", "/", int(time.time()) + 3600)],
    )

    class OkTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            assert request.url.scheme == "https"
            assert request.url.host == "example.invalid"
            assert "sid=live-proto-sid" in request.headers.get("cookie", "")
            return httpx.Response(200, text="<html>Signed in</html>")

    real_client_init = Client.__init__

    def patched_client_init(self, transport=None, *args, **kwargs):
        real_client_init(self, OkTransport(), *args, **kwargs)

    monkeypatch.setattr(Client, "__init__", patched_client_init)
    assert cli.main(["check", "--json", "//example.invalid/"]) == 0
    check_cap = capsys.readouterr()
    check_payload = json.loads(check_cap.out.strip())
    assert check_payload["valid"] is True
    assert check_payload["domain_key"] == "example.invalid"
    assert check_payload["url"] == "https://example.invalid/"

    # 2. Same-host login to `https://user:dummy@example.invalid/` redacts `user_dummy@` from `message` too.
    monkeypatch.setattr(Client, "__init__", real_client_init)
    from okta_auth.core.sign_in import SignInResult

    async def fake_sign_in(**kwargs):
        return SignInResult(
            cookies=[Cookie("app_sid", "v1", "example.invalid", "/", int(time.time()) + 3600)],
            landing_url="https://example.invalid/",
            device_token=None,
            okta_session=[],
        )

    monkeypatch.setattr(login_mod, "sign_in", fake_sign_in)
    userinfo_url = "https://user:dummy@example.invalid/"
    assert (
        cli.main(
            [
                "login",
                "--json",
                userinfo_url,
                "--username",
                "alice@example.edu",
                "--password",
                "secret",
            ]
        )
        == 0
    )
    login_cap = capsys.readouterr()
    for leak in ("user:dummy@", "user_dummy@"):
        assert leak not in login_cap.out
        assert leak not in login_cap.err
    login_payload = json.loads(login_cap.out.strip())
    assert login_payload["success"] is True
    assert login_payload["domain_key"] == "example.invalid"
    assert login_payload["url"] == "https://example.invalid/"
    assert login_payload["message"] == "Session saved for example.invalid"

    # 3. PermissionError on legacy `user_dummy@example.invalid.json` never leaks `user_dummy@` in
    #    `delete --json` or `cookies --json` error messages.
    legacy_file = sessions_dir / "user_dummy@example.invalid.json"
    legacy_file.write_text('{"cookies": []}', encoding="utf-8")

    def fail_delete(_url: str) -> bool:
        raise PermissionError(13, "Permission denied", str(legacy_file))

    monkeypatch.setattr(cli.session_store, "delete_session", fail_delete)
    assert cli.main(["delete", "--json", userinfo_url]) == 1
    del_cap = capsys.readouterr()
    for leak in ("user:dummy@", "user_dummy@"):
        assert leak not in del_cap.out
        assert leak not in del_cap.err
    del_payload = json.loads(del_cap.out.strip())
    assert del_payload["deleted"] is False
    assert "Permission denied" in del_payload["message"]

    orig_open = open

    def fail_open(path, *args, **kwargs):
        if str(path) == str(legacy_file):
            raise PermissionError(13, "Permission denied", str(legacy_file))
        return orig_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", fail_open)
    assert cli.main(["cookies", "--json", userinfo_url]) == 1
    ck_cap = capsys.readouterr()
    for leak in ("user:dummy@", "user_dummy@"):
        assert leak not in ck_cap.out
        assert leak not in ck_cap.err
    ck_payload = json.loads(ck_cap.err.strip())
    assert "Permission denied" in ck_payload["error"]
