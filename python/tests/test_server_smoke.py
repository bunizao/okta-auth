import asyncio
import json

from fake_op import install_fake_op
from okta_auth import server
from okta_auth.credential_store import StoredCredentials
from okta_auth.settings import AppSettings


def test_server_exports_tools() -> None:
    expected = [
        "okta_login",
        "okta_check_session",
        "okta_list_sessions",
        "okta_delete_session",
        "okta_get_cookies",
        "main",
    ]
    for name in expected:
        assert hasattr(server, name)


def test_okta_login_uses_stored_credentials(monkeypatch) -> None:
    async def fake_perform_login(**kwargs):
        assert kwargs["username"] == "user@example.com"
        assert kwargs["password"] == "secret"
        assert kwargs["totp_secret"] == "JBSWY3DPEHPK3PXP"
        return {"success": True, "url": kwargs["url"], "message": "ok", "domain_key": "example.com"}

    monkeypatch.setattr(server, "perform_login", fake_perform_login)
    monkeypatch.setattr(server, "load_settings", lambda: AppSettings(credential_provider="keyring"))
    monkeypatch.setattr(
        server,
        "load_stored_credentials",
        lambda: StoredCredentials(
            username="user@example.com",
            password="secret",
            totp_secret="JBSWY3DPEHPK3PXP",
        ),
    )

    payload = json.loads(asyncio.run(server.okta_login(url="https://portal.example.com")))

    assert payload["success"] is True


def test_okta_login_with_op_provider_reports_env_file(monkeypatch) -> None:
    monkeypatch.setattr(
        server,
        "load_settings",
        lambda: AppSettings(credential_provider="op", op_env_file="/tmp/op.env"),
    )
    monkeypatch.setattr(server, "load_stored_credentials", lambda: StoredCredentials())

    payload = json.loads(asyncio.run(server.okta_login(url="https://portal.example.com")))

    assert payload["success"] is False
    assert "op run --env-file=/tmp/op.env" in payload["message"]


def test_okta_login_resolves_op_env_file(monkeypatch, tmp_path) -> None:
    env_path = tmp_path / "op.env"
    env_path.write_text(
        "\n".join(
            [
                "OKTA_USERNAME=op://Private/Okta/username",
                "OKTA_PASSWORD=op://Private/Okta/password",
                "",
            ]
        ),
        encoding="utf-8",
    )

    async def fake_perform_login(**kwargs):
        assert kwargs["username"] == "user@example.com"
        assert kwargs["password"] == "secret"
        assert kwargs["totp_secret"] is None
        return {"success": True, "url": kwargs["url"], "message": "ok", "domain_key": "example.com"}

    monkeypatch.setattr(server, "perform_login", fake_perform_login)
    monkeypatch.setattr(
        server,
        "load_settings",
        lambda: AppSettings(credential_provider="op", op_env_file=str(env_path)),
    )
    install_fake_op(
        monkeypatch,
        {"op://Private/Okta/username": "user@example.com", "op://Private/Okta/password": "secret"},
    )

    payload = json.loads(asyncio.run(server.okta_login(url="https://portal.example.com")))

    assert payload["success"] is True


def test_okta_login_skips_keyring_when_env_provides_all_credentials(monkeypatch) -> None:
    async def fake_perform_login(**kwargs):
        assert kwargs["username"] == "env-user"
        assert kwargs["password"] == "env-pass"
        assert kwargs["totp_secret"] == "JBSWY3DPEHPK3PXP"
        return {"success": True, "url": kwargs["url"], "message": "ok", "domain_key": "example.com"}

    monkeypatch.setattr(server, "perform_login", fake_perform_login)
    monkeypatch.setattr(server, "load_settings", lambda: AppSettings(credential_provider="keyring"))
    monkeypatch.setattr(
        server,
        "load_stored_credentials",
        lambda: (_ for _ in ()).throw(AssertionError("keyring must not be called")),
    )
    monkeypatch.setenv("OKTA_USERNAME", "env-user")
    monkeypatch.setenv("OKTA_PASSWORD", "env-pass")
    monkeypatch.setenv("OKTA_TOTP_SECRET", "JBSWY3DPEHPK3PXP")

    payload = json.loads(asyncio.run(server.okta_login(url="https://portal.example.com")))
    assert payload["success"] is True


def test_mcp_server_lazily_registers_all_tools() -> None:
    names = {tool.name for tool in server.mcp._tool_manager.list_tools()}
    assert names == {
        "okta_login",
        "okta_check_session",
        "okta_list_sessions",
        "okta_delete_session",
        "okta_get_cookies",
    }


def _mock_http_scope(client):
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def _scope():
        yield client

    return _scope


def test_mcp_verified_session_ttl_cache_and_invalidation(monkeypatch, tmp_path) -> None:
    import time

    from fake_sso import PASSWORD, SP, TARGET, TOTP_SECRET, USERNAME, FakeOptions, fake_sso
    from okta_auth.auth import session_store
    from okta_auth.core import Cookie
    from okta_auth.core.client import make_http_client

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    server._invalidate_verified_cache()
    fake = fake_sso(FakeOptions(now=time.time))
    shared = make_http_client(fake.transport)
    monkeypatch.setattr(server, "_http_client_scope", _mock_http_scope(shared))

    # Seed an active session on disk.
    session_store.save_session(TARGET, [Cookie("MoodleSession", "authed", SP)])

    # 1. Cold check hits HTTP once and caches.
    r1 = json.loads(asyncio.run(server.okta_check_session(TARGET)))
    assert r1["valid"] is True
    assert len(fake.requests) == 1

    # 2. Warm check for the EXACT same URL within TTL returns immediately with 0 HTTP requests.
    fake.requests.clear()
    r2 = json.loads(asyncio.run(server.okta_check_session(TARGET)))
    assert r2["valid"] is True
    assert fake.requests == []

    # 3. Cross-URL check on the SAME host must NOT reuse TARGET's cache entry!
    other_url = f"https://{SP}/admin"
    r_other = json.loads(asyncio.run(server.okta_check_session(other_url)))
    assert r_other["valid"] is False  # fake_sso returns 404 for /admin
    assert len(fake.requests) == 1

    # 4. okta_login NEVER short-circuits with cached success (e.g. agent recovering from a 401).
    fake.requests.clear()
    monkeypatch.setenv("OKTA_USERNAME", USERNAME)
    monkeypatch.setenv("OKTA_PASSWORD", PASSWORD)
    monkeypatch.setenv("OKTA_TOTP_SECRET", TOTP_SECRET)
    r3 = json.loads(asyncio.run(server.okta_login(TARGET)))
    assert r3["success"] is True
    assert r3.get("cached") is None
    assert len(fake.requests) > 0

    # 5. force_refresh=True bypasses the verified TTL cache.
    fake.requests.clear()
    r4 = json.loads(asyncio.run(server.okta_check_session(TARGET, force_refresh=True)))
    assert r4["valid"] is True
    assert len(fake.requests) == 1

    # 6. okta_delete_session invalidates the cache immediately.
    fake.requests.clear()
    asyncio.run(server.okta_delete_session(TARGET))
    r5 = json.loads(asyncio.run(server.okta_check_session(TARGET)))
    assert r5["valid"] is False

    # 7. Fresh okta_login warms okta_check_session for exact TARGET.
    r6 = json.loads(asyncio.run(server.okta_login(TARGET)))
    assert r6["success"] is True

    fake.requests.clear()
    r7 = json.loads(asyncio.run(server.okta_check_session(TARGET)))
    assert r7["valid"] is True
    assert fake.requests == []
    asyncio.run(shared.aclose())


def test_mcp_check_session_cache_invalidates_when_matched_cookie_expires(
    monkeypatch, tmp_path
) -> None:
    import time

    from fake_sso import SP, TARGET, FakeOptions, fake_sso
    from okta_auth.auth import session_store
    from okta_auth.core import Cookie
    from okta_auth.core.client import make_http_client

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    server._invalidate_verified_cache()
    now = 1_800_000_000.0
    monkeypatch.setattr(time, "time", lambda: now)

    fake = fake_sso(FakeOptions(now=lambda: now))
    shared = make_http_client(fake.transport)
    monkeypatch.setattr(server, "_http_client_scope", _mock_http_scope(shared))

    # Save a cookie expiring in 5 seconds.
    session_store.save_session(
        TARGET, [Cookie("MoodleSession", "authed", SP, expires=int(now + 5))]
    )

    r1 = json.loads(asyncio.run(server.okta_check_session(TARGET)))
    assert r1["valid"] is True
    assert len(fake.requests) == 1

    # Still valid at +1s -> cache hit (0 HTTP).
    now += 1.0
    fake.requests.clear()
    r2 = json.loads(asyncio.run(server.okta_check_session(TARGET)))
    assert r2["valid"] is True
    assert fake.requests == []

    # Past cookie expiry (+6s, still well inside 30s TTL!) -> cache must miss and report invalid!
    now += 5.0
    r3 = json.loads(asyncio.run(server.okta_check_session(TARGET)))
    assert r3["valid"] is False
    asyncio.run(shared.aclose())


def test_mcp_check_session_cache_skips_publish_if_session_file_replaced_in_flight(
    monkeypatch, tmp_path
) -> None:
    import time

    from fake_sso import SP, TARGET, FakeOptions, fake_sso
    from okta_auth.auth import session_store
    from okta_auth.core import Cookie
    from okta_auth.core.client import make_http_client

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    server._invalidate_verified_cache()
    fake = fake_sso(FakeOptions(now=time.time))

    replaced = False

    def replace_in_flight(request):
        nonlocal replaced
        if not replaced and request.url.host == SP:
            replaced = True
            # Replace the session file on disk with an invalid/stale cookie while check is in flight!
            session_store.save_session(
                TARGET, [Cookie("MoodleSession", "invalid-after-replace", SP)]
            )
        return None

    fake.set_override(replace_in_flight)
    shared = make_http_client(fake.transport)
    monkeypatch.setattr(server, "_http_client_scope", _mock_http_scope(shared))

    session_store.save_session(TARGET, [Cookie("MoodleSession", "authed", SP)])
    r1 = json.loads(asyncio.run(server.okta_check_session(TARGET)))
    assert r1["valid"] is True
    assert replaced is True

    # Because the session file changed while r1 was in flight, r1 MUST NOT be cached
    # under the replaced file's identity — immediate next call verifies live and returns False!
    fake.requests.clear()
    r2 = json.loads(asyncio.run(server.okta_check_session(TARGET)))
    assert r2["valid"] is False
    assert len(fake.requests) >= 1
    asyncio.run(shared.aclose())


def test_mcp_lifespan_pools_and_closes_http_client_and_direct_call_uses_scoped_client() -> None:
    async def run_check():
        # Inside lifespan: pooled client is reused across scopes and closed on exit.
        async with server._server_lifespan(server.mcp):
            async with server._http_client_scope() as c1:
                async with server._http_client_scope() as c2:
                    assert c1 is c2
                    assert not c1.is_closed
            pooled = c1
            assert not pooled.is_closed
        assert pooled.is_closed

        # Outside lifespan: each scope creates a fresh client and closes it on exit.
        async with server._http_client_scope() as scoped1:
            assert scoped1 is not pooled
            assert not scoped1.is_closed
        assert scoped1.is_closed

    asyncio.run(run_check())


def test_mcp_delete_session_reports_unlink_oserror(monkeypatch, tmp_path) -> None:
    from pathlib import Path

    from fake_sso import OKTA, SP, TARGET, USERNAME
    from okta_auth.auth import session_store
    from okta_auth.core import Cookie

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    session_store.save_session(TARGET, [Cookie("MoodleSession", "authed", SP)])
    session_store.save_okta_session(
        [Cookie("sid", "okta-session", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    okta_file = tmp_path / "okta-sessions" / f"{OKTA}.json"
    real_unlink = Path.unlink

    def fail_okta_unlink(self: Path, *args, **kwargs) -> None:
        if self == okta_file:
            raise PermissionError("permission denied")
        real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_okta_unlink)
    payload = json.loads(asyncio.run(server.okta_delete_session(TARGET)))
    assert payload["deleted"] is False
    assert "Failed to delete session" in payload["message"]


def test_mcp_okta_login_isolates_okta_session_by_username(monkeypatch, tmp_path) -> None:
    import time

    from fake_sso import (
        OKTA,
        ONTRACK_APP,
        PASSWORD,
        TARGET,
        TOTP_SECRET,
        USERNAME,
        FakeOptions,
        fake_sso,
    )
    from okta_auth.auth import session_store
    from okta_auth.core.client import make_http_client

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    server._invalidate_verified_cache()
    fake = fake_sso(FakeOptions(now=time.time))
    shared = make_http_client(fake.transport)
    monkeypatch.setattr(server, "_http_client_scope", _mock_http_scope(shared))

    # Alice logs in first, saving okta_session tagged with Alice's username.
    r_alice = json.loads(
        asyncio.run(
            server.okta_login(TARGET, username=USERNAME, password=PASSWORD, totp_secret=TOTP_SECRET)
        )
    )
    assert r_alice["success"] is True

    # Bob calls okta_login with explicit username -> must NOT reuse Alice's okta_session!
    fake.requests.clear()
    r_bob = json.loads(
        asyncio.run(
            server.okta_login(
                ONTRACK_APP, username="bob@example.edu", password=PASSWORD, totp_secret=TOTP_SECRET
            )
        )
    )
    assert r_bob["success"] is False
    assert r_bob["error_code"] == "credentials_rejected"
    assert all("sid" not in r.cookies for r in fake.requests if r.url.host == OKTA)
    asyncio.run(shared.aclose())
