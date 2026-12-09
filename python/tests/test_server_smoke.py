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


def test_mcp_tools_list_compacts_schemas_while_preserving_mcp_contracts(
    monkeypatch, tmp_path
) -> None:
    from okta_auth.auth import session_store

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")

    async def inspect_mcp() -> None:
        tools = await server.mcp.list_tools()
        assert len(tools) == 5
        for tool in tools:
            dumped = tool.model_dump(by_alias=True, exclude_none=True)
            # Existing MCP 2.3 clients expecting outputSchema keep working.
            assert "outputSchema" in dumped
            schema_json = json.dumps(dumped["inputSchema"])
            assert '"title"' not in schema_json
            assert '"anyOf"' not in schema_json
        login_tool = next(t for t in tools if t.name == "okta_login")
        assert "credentials_rejected" in (login_tool.description or "")
        assert "mfa_unsupported" in (login_tool.description or "")
        # Optional nullable arguments keep nullability in JSON Schema.
        assert login_tool.input_schema["properties"]["username"]["type"] == ["string", "null"]
        cookies_tool = next(t for t in tools if t.name == "okta_get_cookies")
        assert cookies_tool.input_schema["properties"]["domain_filter"]["type"] == [
            "string",
            "null",
        ]

        # call_tool preserves structured_content.result AND emits compact single-line JSON.
        result = await server.mcp.call_tool("okta_list_sessions", {})
        assert len(result.content) == 1
        text = result.content[0].text
        assert "\n" not in text
        assert json.loads(text) == {"count": 0, "sessions": []}
        assert result.structured_content == {"result": text}

        # Explicit null optional params are accepted by MCP tool validation & JSON Schema.
        import jsonschema

        jsonschema.validate(
            {
                "url": "https://portal.example.edu/",
                "username": None,
                "password": None,
                "totp_secret": None,
            },
            login_tool.input_schema,
        )
        jsonschema.validate(
            {"url": "https://missing.example.edu/", "domain_filter": None},
            cookies_tool.input_schema,
        )
        null_cookies = await server.mcp.call_tool(
            "okta_get_cookies",
            {"url": "https://missing.example.edu/", "domain_filter": None},
        )
        assert json.loads(null_cookies.content[0].text) == {
            "error": "No stored session found for this URL",
            "url": "https://missing.example.edu/",
        }

    asyncio.run(inspect_mcp())


def test_mcp_get_cookies_filters_expired_and_supports_header_and_names_formats(
    monkeypatch, tmp_path
) -> None:
    import time

    from okta_auth.auth import session_store
    from okta_auth.core import Cookie

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    url = "https://learning.example.edu/app/page"
    now = int(time.time())
    session_store.save_session(
        url,
        [
            Cookie("session", "root-secret", "learning.example.edu", "/", now + 3600, True, True),
            Cookie("session", "app-secret", "learning.example.edu", "/app", None, True, True),
            Cookie("expired", "dead-secret", "learning.example.edu", "/", now - 60, True, True),
            Cookie("other", "other-secret", "learning.example.edu", "/other", now + 3600),
        ],
    )

    # Default JSON format: compact, excludes expired cookie, preserves live + session cookies.
    raw_json = asyncio.run(server.okta_get_cookies(url))
    assert "\n" not in raw_json
    parsed = json.loads(raw_json)
    assert parsed["count"] == 3
    assert {c["name"] for c in parsed["cookies"]} == {"session", "other"}

    # Header format: longest path first, excludes /other and expired cookies.
    raw_header = asyncio.run(server.okta_get_cookies(url, format="header"))
    assert "\n" not in raw_header
    parsed_header = json.loads(raw_header)
    assert parsed_header["count"] == 2
    assert parsed_header["header"] == "session=app-secret; session=root-secret"

    # Names format: deduplicated names only, zero secret values in output!
    raw_names = asyncio.run(server.okta_get_cookies(url, format="names"))
    assert "\n" not in raw_names
    assert "root-secret" not in raw_names
    assert "app-secret" not in raw_names
    assert json.loads(raw_names) == {"count": 2, "names": ["session", "other"], "url": url}

    # Query/fragment secrets are stripped from ALL okta_get_cookies modes and error payloads.
    secret_url = f"{url}?code=QUERY_SECRET#access_token=FRAG_SECRET"
    for fmt in ("json", "header", "names", "invalid_fmt"):
        out = asyncio.run(server.okta_get_cookies(secret_url, format=fmt))  # type: ignore[arg-type]
        assert "QUERY_SECRET" not in out
        assert "FRAG_SECRET" not in out
        assert json.loads(out)["url"] == url
    missing_out = asyncio.run(
        server.okta_get_cookies("https://missing.example.edu/cb?code=QUERY_SECRET#tok=FRAG_SECRET")
    )
    assert "QUERY_SECRET" not in missing_out
    assert "FRAG_SECRET" not in missing_out
    assert json.loads(missing_out)["url"] == "https://missing.example.edu/cb"


def test_mcp_list_sessions_trims_redundant_fields_and_strips_query_strings(
    monkeypatch, tmp_path
) -> None:
    from okta_auth.auth import session_store
    from okta_auth.core import Cookie

    sessions_dir = tmp_path / "sessions"
    monkeypatch.setattr(session_store, "SESSIONS_DIR", sessions_dir)
    url_with_query = (
        "https://learning.example.edu/login/index.php?SAMLRequest=SECRET123&RelayState=foo"
    )
    session_store.save_session(
        url_with_query, [Cookie("MoodleSession", "authed", "learning.example.edu")]
    )

    # session_store.list_sessions() itself stays unchanged.
    raw_store = session_store.list_sessions()
    assert "saved_at" in raw_store[0]
    assert raw_store[0]["origin_count"] == 0
    assert raw_store[0]["session_file_exists"] is True

    # MCP okta_list_sessions trims noisy fields and strips query strings.
    raw_mcp = asyncio.run(server.okta_list_sessions())
    assert "\n" not in raw_mcp
    assert "SAMLRequest" not in raw_mcp
    assert "SECRET123" not in raw_mcp
    payload = json.loads(raw_mcp)
    assert payload["count"] == 1
    entry = payload["sessions"][0]
    assert entry["url"] == "https://learning.example.edu/login/index.php"
    assert "saved_at" not in entry
    assert "saved_at_iso" in entry
    assert entry["origin_count"] == 0
    assert "session_file_exists" not in entry

    # Also strips #fragment tokens when there is no query string!
    frag_url = "https://spa.example.edu/callback#access_token=FRAG_SECRET&id_token=ID_SECRET"
    session_store.save_session(frag_url, [Cookie("spa", "ok", "spa.example.edu")])
    raw_mcp2 = asyncio.run(server.okta_list_sessions())
    assert "FRAG_SECRET" not in raw_mcp2
    assert "ID_SECRET" not in raw_mcp2
    urls = {s["url"] for s in json.loads(raw_mcp2)["sessions"]}
    assert "https://spa.example.edu/callback" in urls


def test_mcp_get_cookies_header_security_and_bool_expires(monkeypatch, tmp_path) -> None:
    import time

    from okta_auth.auth import session_store

    sessions_dir = tmp_path / "sessions"
    monkeypatch.setattr(session_store, "SESSIONS_DIR", sessions_dir)
    sessions_dir.mkdir(parents=True)
    now = int(time.time())
    session_file = sessions_dir / "app.example.edu.json"
    session_file.write_text(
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
                        "name": "other_sub",
                        "value": "sibling-val",
                        "domain": "other.example.edu",
                        "path": "/",
                        "secure": True,
                        "expires": now + 3600,
                    },
                    # Non-secure cookie with bool expires=True must NOT be treated as expired!
                    {
                        "name": "prefs",
                        "value": "dark",
                        "domain": "app.example.edu",
                        "path": "/",
                        "secure": False,
                        "expires": True,
                    },
                    # Other host and empty domain must NEVER leak even when domain_filter is passed!
                    {
                        "name": "okta_sid",
                        "value": "secret-idp",
                        "domain": "example.okta.com",
                        "path": "/",
                        "secure": True,
                        "expires": now + 3600,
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

    # 1. Exact-host policy only: excludes parent (.example.edu), sibling, okta, and empty domain!
    res_empty_filter = json.loads(
        asyncio.run(
            server.okta_get_cookies("https://app.example.edu/", domain_filter="", format="header")
        )
    )
    assert res_empty_filter["header"] == "sid=exact-val; prefs=dark"
    assert "parent-val" not in res_empty_filter["header"]
    assert "sibling-val" not in res_empty_filter["header"]
    assert "secret-idp" not in res_empty_filter["header"]
    assert "empty_dom" not in res_empty_filter["header"]

    # 2. domain_filter NEVER disables exact-host matching (cannot leak okta.com or parent cookies)!
    res_okta_filter = json.loads(
        asyncio.run(
            server.okta_get_cookies(
                "https://app.example.edu/", domain_filter="okta.com", format="header"
            )
        )
    )
    assert res_okta_filter == {"count": 0, "header": "", "url": "https://app.example.edu/"}

    res_parent_filter = json.loads(
        asyncio.run(
            server.okta_get_cookies(
                "https://app.example.edu/", domain_filter="example.edu", format="header"
            )
        )
    )
    assert res_parent_filter["header"] == "sid=exact-val; prefs=dark"

    # 3. Plain HTTP URL must omit Secure cookies (keeping only non-secure cookies).
    res_http = json.loads(
        asyncio.run(server.okta_get_cookies("http://app.example.edu/", format="header"))
    )
    assert res_http["header"] == "prefs=dark"

    # 4. Schemeless URL normalizes to https:// so host & Secure matching still work.
    res_schemeless = json.loads(
        asyncio.run(server.okta_get_cookies("app.example.edu", format="header"))
    )
    assert res_schemeless["header"] == "sid=exact-val; prefs=dark"
    count_path, header_path = server._cookie_header_for_url(
        "app.example.edu/sub",
        [
            {
                "name": "sid",
                "value": "exact-val",
                "domain": "app.example.edu",
                "path": "/sub",
                "secure": True,
            }
        ],
    )
    assert (count_path, header_path) == (1, "sid=exact-val")

    # 5. Path parameters (e.g. /app;v=1) stay part of path per RFC 6265 so Path=/app does NOT match.
    path_cookies = [
        {"name": "root", "value": "r1", "domain": "app.example.edu", "path": "/", "secure": True},
        {
            "name": "scoped",
            "value": "a1",
            "domain": "app.example.edu",
            "path": "/app",
            "secure": True,
        },
    ]
    assert server._cookie_header_for_url("https://app.example.edu/app;v=1", path_cookies) == (
        1,
        "root=r1",
    )
    assert server._cookie_header_for_url("https://app.example.edu/app/page", path_cookies) == (
        2,
        "scoped=a1; root=r1",
    )


def test_mcp_get_cookies_normalizes_schemeless_path_and_non_ascii_percent_encoding(
    monkeypatch, tmp_path
) -> None:
    import time

    from okta_auth.auth import session_store

    sessions_dir = tmp_path / "sessions"
    monkeypatch.setattr(session_store, "SESSIONS_DIR", sessions_dir)
    sessions_dir.mkdir(parents=True)
    now = int(time.time())
    session_file = sessions_dir / "app.example.test.json"
    session_file.write_text(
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
                        "expires": now + 1800,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    # Schemeless URL with path finds `app.example.test.json` and matches `/sub`.
    res_sub = json.loads(
        asyncio.run(server.okta_get_cookies("app.example.test/sub", format="header"))
    )
    assert res_sub["count"] == 1
    assert res_sub["header"] == "sub_sid=sub-val"

    # Non-ASCII URL matches percent-encoded cookie `Path=/caf%C3%A9` (both full and schemeless).
    res_cafe = json.loads(
        asyncio.run(server.okta_get_cookies("https://app.example.test/café", format="header"))
    )
    assert res_cafe["count"] == 1
    assert res_cafe["header"] == "cafe_sid=cafe-val"

    res_cafe_schemeless = json.loads(
        asyncio.run(server.okta_get_cookies("app.example.test/café/menu", format="header"))
    )
    assert res_cafe_schemeless["count"] == 1
    assert res_cafe_schemeless["header"] == "cafe_sid=cafe-val"

    # Schemeless URL whose query contains `://` must still normalize to `https://`!
    res_cafe_query_scheme = json.loads(
        asyncio.run(
            server.okta_get_cookies(
                "app.example.test/café?next=https://other.example.test/", format="header"
            )
        )
    )
    assert res_cafe_query_scheme["count"] == 1
    assert res_cafe_query_scheme["header"] == "cafe_sid=cafe-val"
    assert res_cafe_query_scheme["url"] == "https://app.example.test/café"

    # Verified-session cache expiry helper uses the same percent-encoded path matching.
    has_live, earliest = server._earliest_live_cookie_expiry(
        "https://app.example.test/café", str(session_file)
    )
    assert has_live is True
    assert earliest == float(now + 1800)


def test_mcp_get_cookies_rfc3986_dot_segments_preserve_trailing_slash(
    monkeypatch, tmp_path
) -> None:
    import time

    from okta_auth.auth import session_store

    sessions_dir = tmp_path / "sessions"
    monkeypatch.setattr(session_store, "SESSIONS_DIR", sessions_dir)
    sessions_dir.mkdir(parents=True)
    now = int(time.time())
    session_file = sessions_dir / "example.test.json"
    session_file.write_text(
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
        res = json.loads(asyncio.run(server.okta_get_cookies(matching_url, format="header")))
        assert res["count"] == 1, matching_url
        assert res["header"] == "app_slash=v1", matching_url
        has_live, earliest = server._earliest_live_cookie_expiry(matching_url, str(session_file))
        assert has_live is True, matching_url
        assert earliest == float(now + 3600), matching_url

    # `/app` (no trailing slash) must NOT match `Path=/app/`.
    no_match = json.loads(
        asyncio.run(server.okta_get_cookies("https://example.test/app", format="header"))
    )
    assert no_match == {"count": 0, "header": "", "url": "https://example.test/app"}
    assert server._earliest_live_cookie_expiry("https://example.test/app", str(session_file)) == (
        False,
        None,
    )


def test_mcp_check_and_http_login_sanitize_userinfo_query_and_fragment(
    monkeypatch, tmp_path
) -> None:
    from okta_auth.auth import session_store
    from okta_auth.settings import AppSettings

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setattr(server, "load_settings", lambda: AppSettings())
    server._invalidate_verified_cache()

    # 1. Empty store `okta_check_session` strips userinfo, query, and fragment.
    check_url = "https://user:dummy@round10.invalid/?state=marker#frag"
    check_raw = asyncio.run(server.okta_check_session(check_url))
    for leak in ("user:dummy@", "?state=marker", "#frag"):
        assert leak not in check_raw
    check_payload = json.loads(check_raw)
    assert check_payload["valid"] is False
    assert check_payload["url"] == "https://round10.invalid/"

    # 2. `okta_login` rejecting `http://` strips userinfo, query, and fragment.
    http_url = "http://user:dummy@round10.invalid/?state=marker#frag"
    login_raw = asyncio.run(
        server.okta_login(http_url, username="dummy@example.edu", password="dummy-pass")
    )
    for leak in ("user:dummy@", "?state=marker", "#frag"):
        assert leak not in login_raw
    login_payload = json.loads(login_raw)
    assert login_payload["success"] is False
    assert login_payload["url"] == "http://round10.invalid/"
    assert "https" in login_payload["message"]


def test_mcp_strips_userinfo_from_schemeless_cookies_and_expired_check_domain_key(
    monkeypatch, tmp_path
) -> None:
    import time

    from okta_auth.auth import session_store
    from okta_auth.core import Cookie

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    server._invalidate_verified_cache()

    # 1. Empty store schemeless & protocol-relative URLs with userinfo:
    for empty_url in (
        "user:dummy@example.invalid/?q=x#f",
        "//user:dummy@example.invalid/?q=x#f",
    ):
        cookies_raw = asyncio.run(server.okta_get_cookies(empty_url))
        for leak in ("user:dummy@", "user_dummy@", "?q=x", "#f"):
            assert leak not in cookies_raw
        cookies_payload = json.loads(cookies_raw)
        assert cookies_payload["url"] == "https://example.invalid/"

    # 2. Protocol-relative `//example.invalid/` locates an existing `example.invalid.json` session!
    session_store.save_session(
        "https://example.invalid/",
        [Cookie("sid", "proto-live", "example.invalid", "/", int(time.time()) + 3600)],
    )
    proto_hit = json.loads(
        asyncio.run(server.okta_get_cookies("//example.invalid/", format="header"))
    )
    assert proto_hit == {"count": 1, "header": "sid=proto-live", "url": "https://example.invalid/"}

    # 3. Pre-upgrade legacy `user_dummy@example.invalid.json` session remains reachable on
    #    both `okta_check_session` and `okta_delete_session` while redacting `domain_key` and `url`!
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
    legacy_check_raw = asyncio.run(server.okta_check_session(userinfo_url))
    for leak in ("user:dummy@", "user_dummy@"):
        assert leak not in legacy_check_raw
    legacy_check = json.loads(legacy_check_raw)
    assert legacy_check["valid"] is False
    assert legacy_check["message"] == "Session expired or invalid"
    assert legacy_check["domain_key"] == "example.invalid"
    assert legacy_check["url"] == "https://example.invalid/"

    legacy_del_raw = asyncio.run(server.okta_delete_session(userinfo_url))
    for leak in ("user:dummy@", "user_dummy@"):
        assert leak not in legacy_del_raw
    legacy_del = json.loads(legacy_del_raw)
    assert legacy_del["deleted"] is True
    assert legacy_del["url"] == "https://example.invalid/"
    assert not legacy_file.exists()


def test_mcp_protocol_relative_check_and_userinfo_message_redaction(monkeypatch, tmp_path) -> None:
    import time

    import httpx

    from okta_auth.auth import login as login_mod
    from okta_auth.auth import session_store
    from okta_auth.core import Cookie
    from okta_auth.core.client import Client
    from okta_auth.core.sign_in import SignInResult
    from okta_auth.settings import AppSettings

    sessions_dir = tmp_path / "sessions"
    monkeypatch.setattr(session_store, "SESSIONS_DIR", sessions_dir)
    monkeypatch.setattr(server, "load_settings", lambda: AppSettings())
    server._invalidate_verified_cache()

    # 1. Protocol-relative `//example.invalid/` against a live stored session returns valid=True.
    session_store.save_session(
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
        kwargs.pop("http_client", None)
        real_client_init(self, OkTransport(), *args, **kwargs)

    monkeypatch.setattr(Client, "__init__", patched_client_init)
    check_payload = json.loads(asyncio.run(server.okta_check_session("//example.invalid/")))
    assert check_payload["valid"] is True
    assert check_payload["domain_key"] == "example.invalid"
    assert check_payload["url"] == "https://example.invalid/"

    # 2. Same-host MCP `okta_login` to `https://user:dummy@example.invalid/` redacts `message`, `domain_key`, `url`.
    monkeypatch.setattr(Client, "__init__", real_client_init)

    async def fake_sign_in(**kwargs):
        return SignInResult(
            cookies=[Cookie("app_sid", "v1", "example.invalid", "/", int(time.time()) + 3600)],
            landing_url="https://example.invalid/",
            device_token=None,
            okta_session=[],
        )

    monkeypatch.setattr(login_mod, "sign_in", fake_sign_in)
    userinfo_url = "https://user:dummy@example.invalid/"
    login_raw = asyncio.run(
        server.okta_login(userinfo_url, username="alice@example.edu", password="secret")
    )
    for leak in ("user:dummy@", "user_dummy@"):
        assert leak not in login_raw
    login_payload = json.loads(login_raw)
    assert login_payload["success"] is True
    assert login_payload["domain_key"] == "example.invalid"
    assert login_payload["url"] == "https://example.invalid/"
    assert login_payload["message"] == "Session saved for example.invalid"

    # 3. PermissionError on legacy `user_dummy@example.invalid.json` never leaks `user_dummy@` in
    #    MCP `okta_delete_session` or `okta_get_cookies`.
    legacy_file = sessions_dir / "user_dummy@example.invalid.json"
    legacy_file.write_text('{"cookies": []}', encoding="utf-8")

    def fail_delete(_url: str) -> bool:
        raise PermissionError(13, "Permission denied", str(legacy_file))

    monkeypatch.setattr(session_store, "delete_session", fail_delete)
    del_raw = asyncio.run(server.okta_delete_session(userinfo_url))
    for leak in ("user:dummy@", "user_dummy@"):
        assert leak not in del_raw
    del_payload = json.loads(del_raw)
    assert del_payload["deleted"] is False
    assert "Permission denied" in del_payload["message"]

    orig_open = open

    def fail_open(path, *args, **kwargs):
        if str(path) == str(legacy_file):
            raise PermissionError(13, "Permission denied", str(legacy_file))
        return orig_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", fail_open)
    ck_raw = asyncio.run(server.okta_get_cookies(userinfo_url))
    for leak in ("user:dummy@", "user_dummy@"):
        assert leak not in ck_raw
    ck_payload = json.loads(ck_raw)
    assert "Permission denied" in ck_payload["error"]
