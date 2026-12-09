import json

import httpx
import pytest

from fake_op import install_fake_op
from okta_auth import adapter, runtime_credentials
from okta_auth.auth import login, session_store
from okta_auth.core import Cookie
from okta_auth.credential_store import StoredCredentials
from okta_auth.runtime_credentials import RuntimeCredentials
from okta_auth.settings import AppSettings


def test_get_cookie_value_prefers_exact_target_domain(monkeypatch, tmp_path) -> None:
    session_path = tmp_path / "session.json"
    session_path.write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "MoodleSession",
                        "value": "parent",
                        "domain": ".example.edu",
                        "path": "/",
                    },
                    {
                        "name": "MoodleSession",
                        "value": "exact",
                        "domain": "school.example.edu",
                        "path": "/",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(adapter, "get_session_path", lambda _url: str(session_path))

    assert adapter.get_cookie_value("https://school.example.edu", "MoodleSession") == "exact"


def test_ensure_login_reuses_active_session(monkeypatch) -> None:
    monkeypatch.setattr(adapter, "get_session_path", lambda _url: "/tmp/session.json")

    async def fake_verify_session(**_kwargs):
        return {
            "valid": True,
            "domain_key": "school.example.edu",
            "message": "Session is active",
            "url": "https://school.example.edu",
        }

    monkeypatch.setattr(adapter, "verify_session", fake_verify_session)

    called = {"perform_login": False}

    async def fake_perform_login(**_kwargs):
        called["perform_login"] = True
        return {"success": True}

    monkeypatch.setattr(adapter, "perform_login", fake_perform_login)

    result = adapter.ensure_login("https://school.example.edu")

    assert result["success"] is True
    assert result["performed_login"] is False
    assert called["perform_login"] is False


def test_ensure_login_uses_stored_credentials(monkeypatch) -> None:
    monkeypatch.setattr(adapter, "get_session_path", lambda _url: None)
    monkeypatch.setattr(
        runtime_credentials, "load_settings", lambda: AppSettings(credential_provider="keyring")
    )
    monkeypatch.setattr(
        runtime_credentials,
        "load_stored_credentials",
        lambda: StoredCredentials(
            username="user@example.com",
            password="secret",
            totp_secret="JBSWY3DPEHPK3PXP",
        ),
    )

    async def fake_perform_login(**kwargs):
        assert kwargs["username"] == "user@example.com"
        assert kwargs["password"] == "secret"
        assert kwargs["totp_secret"] == "JBSWY3DPEHPK3PXP"
        return {
            "success": True,
            "domain_key": "school.example.edu",
            "message": "Session saved",
            "url": kwargs["url"],
        }

    monkeypatch.setattr(adapter, "perform_login", fake_perform_login)

    result = adapter.ensure_login("https://school.example.edu")

    assert result["performed_login"] is True


def test_ensure_login_reauthenticates_after_a_same_host_login_page(monkeypatch, tmp_path) -> None:
    url = "https://school.example.edu/login"
    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    session_store.save_session(url, [Cookie("session", "anon", "school.example.edu")])
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, text='<form><input type="password"></form>')
    )

    async def verify_stored_session(**kwargs):
        return await login.verify_session(**kwargs, transport=transport)

    async def fake_perform_login(**kwargs):
        assert kwargs["url"] == url
        return {"success": True, "url": url}

    monkeypatch.setattr(adapter, "verify_session", verify_stored_session)
    monkeypatch.setattr(adapter, "perform_login", fake_perform_login)
    monkeypatch.setattr(
        adapter,
        "resolve_credentials",
        lambda: RuntimeCredentials("test-user", "test-password", None, None, AppSettings()),
    )

    result = adapter.ensure_login(url)

    assert result["performed_login"] is True


def test_ensure_login_reports_missing_credentials(monkeypatch) -> None:
    monkeypatch.setattr(adapter, "get_session_path", lambda _url: None)
    monkeypatch.setattr(
        runtime_credentials,
        "load_settings",
        lambda: AppSettings(credential_provider="op", op_env_file="/tmp/op.env"),
    )
    monkeypatch.setattr(runtime_credentials, "load_stored_credentials", lambda: StoredCredentials())

    with pytest.raises(adapter.OktaAdapterError) as exc:
        adapter.ensure_login("https://school.example.edu")

    assert "op run --env-file=/tmp/op.env" in str(exc.value)


def test_ensure_login_resolves_op_env_file(monkeypatch, tmp_path) -> None:
    env_path = tmp_path / "op.env"
    env_path.write_text(
        "\n".join(
            [
                "OKTA_USERNAME=op://Private/Okta/username",
                "OKTA_PASSWORD=op://Private/Okta/password",
                "OKTA_TOTP_SECRET=op://Private/Okta/totp_secret",
                "",
            ]
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(adapter, "get_session_path", lambda _url: None)
    monkeypatch.delenv("OKTA_USERNAME", raising=False)
    monkeypatch.delenv("OKTA_PASSWORD", raising=False)
    monkeypatch.delenv("OKTA_TOTP_SECRET", raising=False)
    monkeypatch.setattr(
        runtime_credentials,
        "load_settings",
        lambda: AppSettings(credential_provider="op", op_env_file=str(env_path)),
    )
    install_fake_op(
        monkeypatch,
        {"op://Private/Okta/username": "user@example.com", "op://Private/Okta/password": "secret"},
        codes={"op://Private/Okta/totp_secret?attribute=otp": "123456"},
    )

    async def fake_perform_login(**kwargs):
        assert kwargs["username"] == "user@example.com"
        assert kwargs["password"] == "secret"
        # The TOTP secret stays in 1Password: sign-in gets codes from it.
        assert kwargs["totp_secret"] is None
        assert await kwargs["totp_code"]() == "123456"
        return {
            "success": True,
            "domain_key": "school.example.edu",
            "message": "Session saved",
            "url": kwargs["url"],
        }

    monkeypatch.setattr(adapter, "perform_login", fake_perform_login)

    result = adapter.ensure_login("https://school.example.edu")

    assert result["performed_login"] is True


def test_ensure_login_ttl_skips_network_when_session_is_fresh(monkeypatch, tmp_path) -> None:
    url = "https://school.example.edu/login"
    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    session_store.save_session(url, [Cookie("MoodleSession", "authed", "school.example.edu")])

    def fail_transport(request: httpx.Request) -> httpx.Response:
        raise AssertionError("TTL fast path should not hit the network")

    result = adapter.ensure_login(
        url, ttl_seconds=60.0, transport=httpx.MockTransport(fail_transport)
    )
    assert result["success"] is True
    assert result["performed_login"] is False


def test_ensure_login_reuses_okta_redirect_and_skips_idx_with_okta_session(
    monkeypatch, tmp_path
) -> None:
    import time

    from fake_sso import OKTA, PASSWORD, SP, TARGET, TOTP_SECRET, USERNAME, FakeOptions, fake_sso

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    fake = fake_sso(FakeOptions(now=time.time))

    # First sign-in populates both app session and okta-session on disk.
    monkeypatch.setenv("OKTA_USERNAME", USERNAME)
    monkeypatch.setenv("OKTA_PASSWORD", PASSWORD)
    monkeypatch.setenv("OKTA_TOTP_SECRET", TOTP_SECRET)
    first = adapter.ensure_login(TARGET, transport=fake.transport)
    assert first["performed_login"] is True

    # Expire only the app cookie on disk; keep okta-session intact.
    session_store.save_session(TARGET, [Cookie("MoodleSession", "expired", SP)])
    fake.requests.clear()

    cred_calls = 0

    def fail_resolve():
        nonlocal cred_calls
        cred_calls += 1
        raise AssertionError("Credentials should not be resolved when okta_session succeeds")

    monkeypatch.setattr(adapter, "resolve_credentials", fail_resolve)

    second = adapter.ensure_login(TARGET, transport=fake.transport)
    assert second["performed_login"] is True
    assert cred_calls == 0
    # Verify bounced straight to Okta (with sid+DT), got SAML form, posted ACS -> 0 duplicate pre-Okta GET TARGET, 0 IDX!
    # (2 GETs total: 1 initial probe + 1 post-ACS verification because ACS lands on /my/ instead of /login/index.php.)
    assert len([r for r in fake.requests if str(r.url) == TARGET]) == 2
    assert [r for r in fake.requests if r.url.path.startswith("/idp/idx/")] == []
    assert all(r.cookies.get("DT") == "dt-1" for r in fake.requests if r.url.host == OKTA)


def test_ensure_login_persists_oidc_refreshed_cookies_and_updates_cache(
    monkeypatch, tmp_path
) -> None:
    import time

    from fake_sso import OKTA, SP, TARGET, USERNAME, FakeOptions, fake_sso

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    fake = fake_sso(FakeOptions(now=time.time))
    callback = f"https://{SP}/auth/oidc/callback"

    def oidc_override(request):
        if (
            request.url.host == SP
            and request.url.path == "/login/index.php"
            and request.cookies.get("MoodleSession") != "authed"
        ):
            return httpx.Response(
                302, headers={"location": f"https://{OKTA}/oauth2/v1/authorize?client_id=moodle"}
            )
        if request.url.host == OKTA and request.url.path == "/oauth2/v1/authorize":
            if request.cookies.get("sid") == "okta-session":
                return httpx.Response(302, headers={"location": f"{callback}?code=c1"})
        if request.url.host == SP and request.url.path == "/auth/oidc/callback":
            return httpx.Response(
                302,
                headers={
                    "location": f"https://{SP}/my/",
                    "set-cookie": "MoodleSession=authed; Path=/; Secure; HttpOnly",
                },
            )
        return None

    fake.set_override(oidc_override)
    session_store.save_session(TARGET, [Cookie("MoodleSession", "expired", SP)])
    session_store.save_okta_session(
        [Cookie("sid", "okta-session", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    # Prime adapter cookie cache with the stale value first.
    assert adapter.get_cookie_value(TARGET, "MoodleSession") == "expired"

    result = adapter.ensure_login(TARGET, transport=fake.transport)
    assert result["success"] is True
    # Adapter cache must reflect the refreshed OIDC cookie saved to disk!
    assert adapter.get_cookie_value(TARGET, "MoodleSession") == "authed"


def test_get_cookie_value_caches_file_reads_until_modified(monkeypatch, tmp_path) -> None:
    session_path = tmp_path / "session.json"
    session_path.write_text(
        json.dumps({"cookies": [{"name": "MoodleSession", "value": "v1", "domain": "sp.edu"}]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(adapter, "get_session_path", lambda _url: str(session_path))

    assert adapter.get_cookie_value("https://sp.edu", "MoodleSession") == "v1"
    # Second call uses cache; modifying content+size invalidates it automatically.
    assert adapter.get_cookie_value("https://sp.edu", "MoodleSession") == "v1"
    session_path.write_text(
        json.dumps(
            {"cookies": [{"name": "MoodleSession", "value": "v2-updated", "domain": "sp.edu"}]}
        ),
        encoding="utf-8",
    )
    assert adapter.get_cookie_value("https://sp.edu", "MoodleSession") == "v2-updated"


def test_get_cookies_returns_copies_so_caller_mutation_does_not_corrupt_cache(
    monkeypatch, tmp_path
) -> None:
    session_path = tmp_path / "session.json"
    session_path.write_text(
        json.dumps(
            {"cookies": [{"name": "MoodleSession", "value": "secret-v1", "domain": "sp.edu"}]}
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(adapter, "get_session_path", lambda _url: str(session_path))

    first = adapter.get_cookies("https://sp.edu")
    assert first[0]["value"] == "secret-v1"
    first[0]["value"] = "REDACTED"

    all_cookies = adapter.get_cookies("https://sp.edu", target_domain_only=False)
    assert all_cookies[0]["value"] == "secret-v1"
    all_cookies[0]["value"] = "MUTATED"

    assert adapter.get_cookies("https://sp.edu")[0]["value"] == "secret-v1"
    assert adapter.get_cookie_value("https://sp.edu", "MoodleSession") == "secret-v1"


def test_ensure_login_ignores_non_okta_signed_out_redirect_and_starts_fresh_sso(
    monkeypatch, tmp_path
) -> None:
    import time

    from fake_sso import PASSWORD, SP, TARGET, TOTP_SECRET, USERNAME, FakeOptions, fake_sso

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setenv("OKTA_USERNAME", USERNAME)
    monkeypatch.setenv("OKTA_PASSWORD", PASSWORD)
    monkeypatch.setenv("OKTA_TOTP_SECRET", TOTP_SECRET)

    fake = fake_sso(FakeOptions(now=time.time))

    def signed_out_redirect(request) -> httpx.Response | None:
        if (
            request.url.host == SP
            and request.url.path == "/login/index.php"
            and request.cookies.get("MoodleSession") == "stale-cookie"
        ):
            return httpx.Response(
                302, headers={"location": "https://signedout.example.edu/session-expired"}
            )
        if request.url.host == "signedout.example.edu":
            return httpx.Response(200, text="<html><body>You have been signed out.</body></html>")
        return None

    fake.set_override(signed_out_redirect)
    session_store.save_session(TARGET, [Cookie("MoodleSession", "stale-cookie", SP)])

    result = adapter.ensure_login(TARGET, transport=fake.transport)
    assert result["success"] is True
    assert result["performed_login"] is True
    assert adapter.get_cookie_value(TARGET, "MoodleSession") == "authed"


def test_adapter_pre_probe_revision_protects_concurrently_refreshed_idp_session(
    monkeypatch, tmp_path
) -> None:
    import time

    from fake_sso import OKTA, SP, TARGET, USERNAME, FakeOptions, fake_sso

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.delenv("OKTA_USERNAME", raising=False)
    monkeypatch.delenv("OKTA_PASSWORD", raising=False)
    monkeypatch.delenv("OKTA_TOTP_SECRET", raising=False)

    session_store.save_session(TARGET, [Cookie("MoodleSession", "expired", SP)])
    session_store.save_okta_session(
        [Cookie("sid", "stale-sid", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )

    fake = fake_sso(FakeOptions(now=time.time))

    def race_401(request) -> httpx.Response | None:
        if request.url.host == OKTA and request.cookies.get("sid") == "stale-sid":
            # Concurrent login refreshes Alice's Okta slot BEFORE perform_login starts!
            session_store.save_okta_session(
                [Cookie("sid", "fresh-sid", OKTA)],
                app_url=TARGET,
                username=USERNAME,
                idp_host=OKTA,
                is_default_account=True,
            )
            return httpx.Response(401, text="Unauthorized")
        return None

    fake.set_override(race_401)
    monkeypatch.setattr(
        adapter,
        "resolve_credentials",
        lambda: (_ for _ in ()).throw(AssertionError("should not resolve creds on pre-IDX 401")),
    )

    with pytest.raises(adapter.OktaAdapterError) as exc_info:
        adapter.ensure_login(TARGET, transport=fake.transport)
    assert exc_info.value.code == "http_401"
    # Pre-probe revision CAS prevented evicting the concurrently written `fresh-sid`!
    assert [c.value for c in session_store.read_okta_session(TARGET)] == ["fresh-sid"]


def test_sliding_refresh_probe_does_not_undo_logout_or_overwrite_newer_login(
    monkeypatch, tmp_path
) -> None:
    from fake_sso import SP, TARGET

    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")

    # 1. Logout during in-flight sliding-refresh probe must NOT recreate the deleted session.
    session_store.save_session(TARGET, [Cookie("MoodleSession", "v1", SP)])

    class LogoutRaceTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            session_store.delete_session(TARGET)
            return httpx.Response(
                200,
                text="<html>Welcome</html>",
                headers={"set-cookie": "MoodleSession=refreshed-after-logout; Path=/; Secure"},
            )

    res1 = adapter.ensure_login(TARGET, transport=LogoutRaceTransport())
    assert res1["success"] is True
    assert session_store.get_session_path(TARGET) is None

    # 2. Newer login during in-flight sliding-refresh probe must NOT be overwritten.
    session_store.save_session(TARGET, [Cookie("MoodleSession", "v1", SP)])

    class NewerLoginRaceTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            session_store.save_session(TARGET, [Cookie("MoodleSession", "brand-new-login", SP)])
            return httpx.Response(
                200,
                text="<html>Welcome</html>",
                headers={"set-cookie": "MoodleSession=stale-refresh; Path=/; Secure"},
            )

    res2 = adapter.ensure_login(TARGET, transport=NewerLoginRaceTransport())
    assert res2["success"] is True
    assert adapter.get_cookie_value(TARGET, "MoodleSession") == "brand-new-login"


def test_ensure_login_ttl_shortcut_requires_path_matching_live_cookie(
    monkeypatch, tmp_path
) -> None:
    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    session_store.save_session(
        "https://sp.edu/a",
        [Cookie("MoodleSession", "scoped-a", "sp.edu", path="/a", secure=True)],
    )

    # Matching path `/a/sub` takes TTL shortcut with ZERO HTTP requests.
    class FailTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            raise AssertionError("TTL shortcut should not make HTTP requests for matching path")

    ok = adapter.ensure_login("https://sp.edu/a/sub", ttl_seconds=600, transport=FailTransport())
    assert ok["success"] is True
    assert ok["performed_login"] is False

    # Non-matching path `/b` MUST NOT take TTL shortcut and must verify over HTTP!
    hits: list[str] = []

    class ProbeTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            hits.append(str(request.url))
            return httpx.Response(200, text="<html>Dashboard</html>")

    checked = adapter.ensure_login("https://sp.edu/b", ttl_seconds=600, transport=ProbeTransport())
    assert checked["success"] is True
    assert hits == ["https://sp.edu/b"]


def test_delayed_adapter_probe_does_not_overwrite_newer_shared_idp_session(
    monkeypatch, tmp_path
) -> None:
    from fake_sso import OKTA, USERNAME

    app_x = "https://app-x.example.edu/dashboard"
    app_y = "https://app-y.example.edu/dashboard"
    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.delenv("OKTA_USERNAME", raising=False)
    monkeypatch.delenv("OKTA_PASSWORD", raising=False)

    # Initial shared Okta IdP session (rev1) + App X SP session.
    session_store.save_session(app_x, [Cookie("appx_sess", "expired", "app-x.example.edu")])
    session_store.save_okta_session(
        [Cookie("sid", "old-idp-sid", OKTA)],
        app_url=app_x,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )

    class DelayedOidcProbeTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.host == "app-x.example.edu" and request.url.path == "/dashboard":
                return httpx.Response(
                    302, headers={"location": f"https://{OKTA}/oauth2/v1/authorize?client_id=x"}
                )
            if request.url.host == OKTA:
                # While App X's probe is in flight, App Y performs a fresh login and writes rev2!
                session_store.save_okta_session(
                    [Cookie("sid", "app-y-fresher-sid", OKTA)],
                    app_url=app_y,
                    username=USERNAME,
                    idp_host=OKTA,
                    is_default_account=True,
                )
                return httpx.Response(
                    302,
                    headers=[
                        ("location", "https://app-x.example.edu/callback?code=ok"),
                        ("set-cookie", "sid=stale-probe-sid; Path=/; Secure; HttpOnly"),
                    ],
                )
            if request.url.host == "app-x.example.edu" and request.url.path == "/callback":
                return httpx.Response(
                    200,
                    text="<html>App X Dashboard</html>",
                    headers={"set-cookie": "appx_sess=refreshed-x; Path=/; Secure; HttpOnly"},
                )
            return httpx.Response(404, text="Not Found")

    res = adapter.ensure_login(app_x, transport=DelayedOidcProbeTransport())
    assert res["success"] is True
    assert res["performed_login"] is False
    # App X's SP cookie refreshed cleanly, while App Y's fresher shared IdP session was preserved by CAS!
    assert adapter.get_cookie_value(app_x, "appx_sess") == "refreshed-x"
    assert [c.value for c in session_store.read_okta_session(f"https://{OKTA}/")] == [
        "app-y-fresher-sid"
    ]


def test_delayed_adapter_probe_on_unseen_idp_b_does_not_overwrite_concurrent_login_to_b(
    monkeypatch, tmp_path
) -> None:
    from fake_sso import USERNAME

    idp_a = "idp-a.okta.com"
    idp_b = "idp-b.okta.com"
    app_x = "https://app-x.example.edu/dashboard"
    app_y = "https://app-y.example.edu/dashboard"
    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.delenv("OKTA_USERNAME", raising=False)
    monkeypatch.delenv("OKTA_PASSWORD", raising=False)

    # App X is mapped to A; B does NOT exist on disk at all when App X's probe begins!
    session_store.save_session(app_x, [Cookie("appx_sess", "expired", "app-x.example.edu")])
    session_store.save_okta_session(
        [Cookie("sid", "a-sid", idp_a)],
        app_url=app_x,
        username=USERNAME,
        idp_host=idp_a,
        is_default_account=True,
    )
    assert not (tmp_path / "okta-sessions" / f"{idp_b}.json").exists()

    class UnseenBRaceTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.host == "app-x.example.edu" and request.url.path == "/dashboard":
                return httpx.Response(
                    302, headers={"location": f"https://{idp_a}/oauth2/v1/authorize?client_id=x"}
                )
            if request.url.host == idp_a:
                return httpx.Response(
                    302, headers={"location": f"https://{idp_b}/oauth2/v1/authorize?client_id=x"}
                )
            if request.url.host == idp_b:
                # Mid-flight, App Y signs in through B and saves BOTH a brand-new B
                # session AND a brand-new B device token (`new-dt`) for Alice!
                session_store.save_device_token(app_y, "new-dt", idp_b)
                session_store.save_okta_session(
                    [Cookie("sid", "app-y-fresh-b", idp_b)],
                    app_url=app_y,
                    username=USERNAME,
                    idp_host=idp_b,
                    is_default_account=True,
                )
                return httpx.Response(
                    302,
                    headers=[
                        ("location", "https://app-x.example.edu/callback?code=ok"),
                        ("set-cookie", "sid=stale-probe-b; Path=/; Secure; HttpOnly"),
                        ("set-cookie", "DT=stale-probe-dt; Path=/; Secure; HttpOnly"),
                    ],
                )
            if request.url.host == "app-x.example.edu" and request.url.path == "/callback":
                return httpx.Response(
                    200,
                    text="<html>App X Dashboard</html>",
                    headers={"set-cookie": "appx_sess=refreshed-x; Path=/; Secure; HttpOnly"},
                )
            return httpx.Response(404, text="Not Found")

    res = adapter.ensure_login(app_x, transport=UnseenBRaceTransport())
    assert res["success"] is True
    assert res["performed_login"] is False
    # EXPECT-ABSENT CAS prevented App X's delayed probe from clobbering EITHER
    # App Y's brand-new B session OR App Y's brand-new B device token!
    assert [c.value for c in session_store.read_okta_session(f"https://{idp_b}/")] == [
        "app-y-fresh-b"
    ]
    assert session_store.read_all_device_tokens().get(idp_b) == "new-dt"

    # Also verify save_device_token CAS independently protects an existing DT when
    # expected_token doesn't match (or is None when a token already exists).
    assert session_store.save_device_token(app_x, "stale-dt", idp_b, expected_token=None) is False
    assert (
        session_store.save_device_token(app_x, "stale-dt", idp_b, expected_token="wrong-dt")
        is False
    )
    assert session_store.read_all_device_tokens().get(idp_b) == "new-dt"
    assert (
        session_store.save_device_token(app_x, "rotated-dt", idp_b, expected_token="new-dt") is True
    )
    assert session_store.read_all_device_tokens().get(idp_b) == "rotated-dt"
