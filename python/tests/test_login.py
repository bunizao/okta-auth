"""perform_login and verify_session against the fake SSO, with a temporary store."""

import asyncio
import json
import os
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from fake_sso import (
    OKTA,
    ONTRACK,
    ONTRACK_APP,
    ONTRACK_LANDING,
    PASSWORD,
    SP,
    TARGET,
    TOTP_SECRET,
    USERNAME,
    FakeOptions,
    fake_sso,
)
from okta_auth.auth import login, session_store
from okta_auth.core import Cookie


@pytest.fixture(autouse=True)
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    return tmp_path


def test_perform_login_saves_only_the_target_cookies_and_the_device_token(store) -> None:
    # An existing Okta session keeps the clock out of it: no TOTP step.
    fake = fake_sso(FakeOptions(now=time.time, okta_session=True))

    result = asyncio.run(login.perform_login(TARGET, USERNAME, PASSWORD, transport=fake.transport))

    assert result == {
        "success": True,
        "domain_key": SP,
        "message": f"Session saved for {SP}",
        "url": TARGET,
        "cookie_count": 2,
    }
    session_file = store / "sessions" / f"{SP}.json"
    saved = json.loads(session_file.read_text())
    assert {(c["name"], c["domain"], c["expires"]) for c in saved["cookies"]} == {
        ("MoodleSession", SP, -1),
        ("MDL_SSP_SessID", SP, -1),
    }
    assert stat.S_IMODE(session_file.stat().st_mode) == 0o600
    device_tokens = store / "device-tokens.json"
    assert json.loads(device_tokens.read_text()) == {OKTA: "dt-1"}
    assert stat.S_IMODE(device_tokens.stat().st_mode) == 0o600

    # The next sign-in presents the same device to Okta.
    fake.requests.clear()
    asyncio.run(login.perform_login(TARGET, USERNAME, PASSWORD, transport=fake.transport))
    assert all(r.cookies.get("DT") == "dt-1" for r in fake.requests if r.url.host == OKTA)


def test_perform_login_reports_rejected_credentials_by_code_without_saving(store) -> None:
    fake = fake_sso(FakeOptions(now=time.time))

    result = asyncio.run(
        login.perform_login(TARGET, USERNAME, "wrong password", transport=fake.transport)
    )

    assert result["success"] is False
    assert result["error_code"] == "credentials_rejected"
    assert "wrong password" not in result["message"]
    assert not (store / "sessions" / f"{SP}.json").exists()


def test_perform_login_reports_bad_input_without_a_code() -> None:
    result = asyncio.run(login.perform_login("http://portal.example.com", USERNAME, PASSWORD))

    assert result["success"] is False
    assert result["error_code"] is None
    assert "https" in result["message"]


def test_verify_session_sends_only_the_target_cookies_from_a_playwright_file(store) -> None:
    fake = fake_sso(FakeOptions(now=time.time))
    session_store.ensure_sessions_dir()
    (store / "sessions" / f"{SP}.json").write_text(
        json.dumps(
            {
                "cookies": [
                    {"name": "MoodleSession", "value": "authed", "domain": SP, "expires": -1},
                    {"name": "DT", "value": "dt-1", "domain": f".{OKTA}", "expires": -1},
                ],
                "origins": [],
            }
        )
    )

    result = asyncio.run(login.verify_session(TARGET, transport=fake.transport))

    assert result["valid"] is True
    assert [r.cookies for r in fake.requests] == [{"MoodleSession": "authed"}]


def test_verify_session_reports_a_session_okta_no_longer_honours(store) -> None:
    fake = fake_sso(FakeOptions(now=time.time))
    session_store.save_session(TARGET, [])

    result = asyncio.run(login.verify_session(TARGET, transport=fake.transport))

    assert result["valid"] is False
    assert result["message"] == "Session expired or invalid"


def test_verify_session_reports_a_missing_session() -> None:
    result = asyncio.run(login.verify_session(TARGET))

    assert result["valid"] is False
    assert result["domain_key"] is None


def test_verify_session_rejects_an_empty_cookie_store_without_sending_requests() -> None:
    fake = fake_sso(FakeOptions(now=time.time))
    session_store.save_session(TARGET, [])

    result = asyncio.run(login.verify_session(TARGET, transport=fake.transport))

    assert result["valid"] is False
    assert fake.requests == []


def test_verify_session_rejects_a_same_host_login_page() -> None:
    session_store.save_session(TARGET, [Cookie("MoodleSession", "anon", SP)])
    requests = []

    def login_page(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200, text='<form><input name="username"><input type="password"></form>'
        )

    result = asyncio.run(login.verify_session(TARGET, transport=httpx.MockTransport(login_page)))

    assert result["valid"] is False
    assert len(requests) == 1


def test_verify_session_rejects_an_unresolved_redirect() -> None:
    session_store.save_session(TARGET, [Cookie("MoodleSession", "anon", SP)])
    transport = httpx.MockTransport(lambda request: httpx.Response(302))

    result = asyncio.run(login.verify_session(TARGET, transport=transport))

    assert result["valid"] is False


def test_saves_no_session_for_an_app_that_sets_no_cookies_but_keeps_the_device_token(
    store,
) -> None:
    # Like the real OnTrack: a one-time token in the landing URL, no cookies.
    fake = fake_sso(FakeOptions(now=time.time, okta_session=True))
    fake.set_override(
        lambda request: (
            httpx.Response(302, headers={"location": ONTRACK_LANDING})
            if request.method == "POST"
            and request.url.host == ONTRACK
            and request.url.path == "/api/auth/jwt"
            else None
        )
    )

    result = asyncio.run(
        login.perform_login(ONTRACK_APP, USERNAME, PASSWORD, transport=fake.transport)
    )

    assert result["success"] is False
    assert result["error_code"] == "handoff_failed"
    assert "authToken" not in result["message"]
    assert session_store.list_sessions() == []
    assert session_store.read_device_token(ONTRACK_APP) == "dt-1"


def test_persists_okta_session_per_idp_host_and_reuses_it_across_apps_without_credentials_or_mfa(
    store,
) -> None:
    from okta_auth.core.idx import Credentials

    fake = fake_sso(FakeOptions(now=time.time))
    first = asyncio.run(
        login.perform_login(
            TARGET,
            USERNAME,
            PASSWORD,
            TOTP_SECRET,
            transport=fake.transport,
            is_default_account=True,
        )
    )
    assert first["success"] is True

    okta_file = store / "okta-sessions" / f"{OKTA}.json"
    assert okta_file.exists()
    assert stat.S_IMODE(okta_file.stat().st_mode) == 0o600
    assert json.loads((store / "device-tokens.json").read_text()) == {OKTA: "dt-1"}

    fake.requests.clear()
    cred_loads = 0

    async def load_creds() -> Credentials:
        nonlocal cred_loads
        cred_loads += 1
        return Credentials(USERNAME, PASSWORD, TOTP_SECRET)

    second = asyncio.run(
        login.perform_login(ONTRACK_APP, credentials_resolver=load_creds, transport=fake.transport)
    )
    assert second["success"] is True
    assert cred_loads == 0
    assert [r for r in fake.requests if r.url.path.startswith("/idp/idx/")] == []
    assert all(r.cookies.get("DT") == "dt-1" for r in fake.requests if r.url.host == OKTA)


def test_reads_legacy_app_host_keys_from_device_tokens_as_fallback(store) -> None:
    (store / "device-tokens.json").write_text(json.dumps({SP: "dt-legacy"}))
    assert session_store.read_device_token(TARGET) == "dt-legacy"


def test_persists_error_device_token_keyed_by_idp_host_when_sign_in_fails(store) -> None:
    fake = fake_sso(FakeOptions(now=time.time))
    result = asyncio.run(
        login.perform_login(TARGET, USERNAME, "wrong password", transport=fake.transport)
    )
    assert result["success"] is False
    assert result["error_code"] == "credentials_rejected"
    assert json.loads((store / "device-tokens.json").read_text()) == {OKTA: "dt-1"}


def test_isolates_persisted_okta_session_by_username(store, monkeypatch) -> None:
    from okta_auth.core.idx import Credentials

    fake = fake_sso(FakeOptions(now=time.time))
    first = asyncio.run(
        login.perform_login(
            TARGET,
            USERNAME,
            PASSWORD,
            TOTP_SECRET,
            transport=fake.transport,
            is_default_account=True,
        )
    )
    assert first["success"] is True

    saved_okta = json.loads((store / "okta-sessions" / f"{OKTA}.json").read_text())
    assert saved_okta["defaultAccount"] == USERNAME.lower()
    assert USERNAME.lower() in saved_okta["accounts"]

    # Signing in explicitly as Bob must NOT reuse Alice's okta_session.
    fake.requests.clear()
    bob_res = asyncio.run(
        login.perform_login(
            ONTRACK_APP, "bob@example.edu", PASSWORD, TOTP_SECRET, transport=fake.transport
        )
    )
    assert bob_res["success"] is False
    assert bob_res["error_code"] == "credentials_rejected"
    assert all("sid" not in r.cookies for r in fake.requests if r.url.host == OKTA)

    # Same applies when OKTA_USERNAME selects Bob with a lazy resolver.
    fake.requests.clear()
    monkeypatch.setenv("OKTA_USERNAME", "bob@example.edu")
    lazy_calls = 0

    async def load_bob() -> Credentials:
        nonlocal lazy_calls
        lazy_calls += 1
        return Credentials("bob@example.edu", PASSWORD, TOTP_SECRET)

    bob_lazy = asyncio.run(
        login.perform_login(ONTRACK_APP, credentials_resolver=load_bob, transport=fake.transport)
    )
    assert bob_lazy["success"] is False
    assert lazy_calls == 1
    assert all("sid" not in r.cookies for r in fake.requests if r.url.host == OKTA)

    # Same user (case-insensitive) DOES reuse okta_session.
    assert (
        len(
            session_store.read_okta_session(
                ONTRACK_APP, username=USERNAME.upper(), explicit_credentials=True
            )
        )
        == 2
    )


def test_one_off_login_as_bob_does_not_replace_default_account_alice(store) -> None:
    from okta_auth.core.idx import Credentials

    alice_fake = fake_sso(FakeOptions(now=time.time))
    r_alice = asyncio.run(
        login.perform_login(
            TARGET,
            USERNAME,
            PASSWORD,
            TOTP_SECRET,
            transport=alice_fake.transport,
            is_default_account=True,
        )
    )
    assert r_alice["success"] is True

    # Bob signs in explicitly as a one-off account (is_default_account defaults to False).
    bob_user = "bob@example.edu"
    bob_fake = fake_sso(FakeOptions(now=time.time))

    def bob_override_full(request) -> httpx.Response | None:
        from fake_sso import ONTRACK, ONTRACK_APP_PATH, SAML_RESPONSE, _password_state

        if request.url.host == OKTA and request.url.path == "/idp/idx/identify":
            body = json.loads(request.body)
            if body.get("identifier") == bob_user:
                from fake_sso import IDX

                return httpx.Response(
                    200,
                    headers={"content-type": IDX},
                    json=_password_state(),
                )
        if request.url.host == OKTA and request.url.path == "/login/token/redirect":
            return httpx.Response(
                302,
                headers={
                    "location": f"https://{OKTA}{ONTRACK_APP_PATH}",
                    "set-cookie": "sid=bob-session; Path=/; Secure; HttpOnly",
                },
            )
        if (
            request.url.host == OKTA
            and request.url.path == ONTRACK_APP_PATH
            and request.cookies.get("sid") == "bob-session"
        ):
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=(
                    f'<form method="POST" action="https://{ONTRACK}/api/auth/jwt">'
                    f'<input name="SAMLResponse" value="{SAML_RESPONSE}">'
                    "</form>"
                ),
            )
        return None

    bob_fake.set_override(bob_override_full)
    r_bob = asyncio.run(
        login.perform_login(
            ONTRACK_APP,
            bob_user,
            PASSWORD,
            TOTP_SECRET,
            transport=bob_fake.transport,
        )
    )
    assert r_bob["success"] is True

    saved = json.loads((store / "okta-sessions" / f"{OKTA}.json").read_text())
    assert saved["defaultAccount"] == USERNAME.lower()
    assert set(saved["accounts"].keys()) == {USERNAME.lower(), bob_user}

    # Next default login (no explicit username/env) MUST reuse Alice's slot, NOT Bob's!
    alice_fake.requests.clear()
    cred_calls = 0

    async def load_alice() -> Credentials:
        nonlocal cred_calls
        cred_calls += 1
        return Credentials(USERNAME, PASSWORD, TOTP_SECRET)

    r_default = asyncio.run(
        login.perform_login(
            ONTRACK_APP, credentials_resolver=load_alice, transport=alice_fake.transport
        )
    )
    assert r_default["success"] is True
    assert cred_calls == 0
    assert any(r.cookies.get("sid") == "okta-session" for r in alice_fake.requests)
    assert all(r.cookies.get("sid") != "bob-session" for r in alice_fake.requests)
    # Verify defaultAccount remained Alice and Bob's slot is still preserved too.
    saved_after = json.loads((store / "okta-sessions" / f"{OKTA}.json").read_text())
    assert saved_after["defaultAccount"] == USERNAME.lower()
    assert set(saved_after["accounts"].keys()) == {USERNAME.lower(), bob_user}
    # Explicit lookup for Bob still finds Bob's own cached session (with bob-session, not Alice's).
    bob_cookies = session_store.read_okta_session(
        ONTRACK_APP, username=bob_user, explicit_credentials=True
    )
    assert any(c.name == "sid" and c.value == "bob-session" for c in bob_cookies)


def test_evicts_rejected_cached_idp_session_slot_while_preserving_other_accounts_and_dt(
    store,
) -> None:
    from okta_auth.core.idx import Credentials

    # Persist BOTH Alice (default) and Bob (one-off) slots plus a DT.
    session_store.save_device_token(TARGET, "dt-1", OKTA)
    session_store.save_okta_session(
        [Cookie("sid", "stale-alice-sid", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    session_store.save_okta_session(
        [Cookie("sid", "valid-bob-sid", OKTA)],
        app_url=TARGET,
        username="bob@example.edu",
        idp_host=OKTA,
        is_default_account=False,
    )

    fake = fake_sso(FakeOptions(now=time.time))
    rejected_once = False

    def reject_stale_sid(request: httpx.Request) -> httpx.Response | None:
        nonlocal rejected_once
        if (
            not rejected_once
            and request.url.host == OKTA
            and request.cookies.get("sid") == "stale-alice-sid"
        ):
            rejected_once = True
            return httpx.Response(401, text="Session expired")
        return None

    fake.set_override(reject_stale_sid)

    cred_calls = 0

    async def load_alice() -> Credentials:
        nonlocal cred_calls
        cred_calls += 1
        return Credentials(USERNAME, PASSWORD, TOTP_SECRET)

    # First call hits pre-IDX 401 -> fails cleanly without retrying, evicts Alice's slot,
    # preserves Bob's slot and DT.
    first = asyncio.run(
        login.perform_login(TARGET, credentials_resolver=load_alice, transport=fake.transport)
    )
    assert first["success"] is False
    assert first["error_code"] == "http_401"
    assert cred_calls == 0
    assert session_store.read_okta_session(TARGET) == []
    assert session_store.read_device_token(TARGET) == "dt-1"
    assert (
        len(
            session_store.read_okta_session(
                TARGET, username="bob@example.edu", explicit_credentials=True
            )
        )
        == 1
    )

    # Second call sends NO stale `sid`, falls back to IDX via resolver, and recovers cleanly!
    fake.requests.clear()
    second = asyncio.run(
        login.perform_login(TARGET, credentials_resolver=load_alice, transport=fake.transport)
    )
    assert second["success"] is True
    assert cred_calls == 1
    first_okta_req = next(r for r in fake.requests if r.url.host == OKTA)
    assert "sid" not in first_okta_req.cookies
    assert first_okta_req.cookies.get("DT") == "dt-1"


def test_refuses_legacy_okta_session_without_username_for_explicit_and_default(store) -> None:
    okta_file = store / "okta-sessions" / f"{OKTA}.json"
    okta_file.parent.mkdir(parents=True, exist_ok=True)
    okta_file.write_text(
        json.dumps(
            {
                "host": OKTA,
                "savedAt": "2026-01-01T00:00:00Z",
                "cookies": [
                    {
                        "name": "sid",
                        "value": "legacy-sid",
                        "domain": OKTA,
                        "path": "/",
                        "expires": -1,
                        "httpOnly": True,
                        "secure": True,
                    }
                ],
            }
        )
    )

    assert (
        session_store.read_okta_session(TARGET, username=USERNAME, explicit_credentials=True) == []
    )
    assert session_store.read_okta_session(TARGET, explicit_credentials=True) == []
    assert session_store.read_okta_session(TARGET) == []


def test_delete_session_clears_associated_okta_session_while_preserving_device_token(store) -> None:
    fake = fake_sso(FakeOptions(now=time.time))
    asyncio.run(
        login.perform_login(
            TARGET,
            USERNAME,
            PASSWORD,
            TOTP_SECRET,
            transport=fake.transport,
            is_default_account=True,
        )
    )
    assert len(session_store.read_okta_session(TARGET)) == 2

    assert session_store.delete_session(TARGET) is True
    assert session_store.get_session_path(TARGET) is None
    assert session_store.read_okta_session(TARGET) == []
    assert session_store.read_device_token(TARGET) == "dt-1"


def test_delete_session_and_clear_okta_sessions_raise_on_non_enoent_unlink_error(
    store, monkeypatch
) -> None:
    from pathlib import Path

    session_store.save_session(TARGET, [Cookie("MoodleSession", "authed", SP)])
    session_store.save_okta_session(
        [Cookie("sid", "okta-session", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    okta_file = store / "okta-sessions" / f"{OKTA}.json"
    real_unlink = Path.unlink

    def fail_okta_unlink(self: Path, *args, **kwargs) -> None:
        if self == okta_file:
            raise PermissionError("read-only okta session")
        real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_okta_unlink)
    with pytest.raises(PermissionError):
        session_store.delete_session(TARGET)
    with pytest.raises(PermissionError):
        session_store.clear_okta_sessions()

    # FileNotFoundError remains idempotent success.
    monkeypatch.setattr(Path, "unlink", real_unlink)
    okta_file.unlink()
    session_store.clear_okta_sessions()


def test_keys_device_token_under_idp_host_even_when_okta_session_is_empty(store) -> None:
    fake = fake_sso(FakeOptions(now=time.time, okta_session=True))

    class StripSessionTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            res = await fake.transport.handle_async_request(request)
            if request.url.host != OKTA:
                return res
            headers = [
                (k, v)
                for k, v in res.headers.multi_items()
                if k.lower() != "set-cookie" or v.startswith("DT=")
            ]
            return httpx.Response(res.status_code, headers=headers, content=res.content)

    result = asyncio.run(
        login.perform_login(TARGET, USERNAME, PASSWORD, transport=StripSessionTransport())
    )
    assert result["success"] is True
    assert json.loads((store / "device-tokens.json").read_text()) == {OKTA: "dt-1"}
    assert session_store.read_okta_session(TARGET) == []


def test_verify_or_probe_session_preserves_untouched_cookies_persists_deletions_and_clears_stale_saml_cookies(
    store,
) -> None:
    from okta_auth.core.client import make_http_client

    # Part 1: OIDC bounce via okta_session refreshes MoodleSession while leaving an
    # untouched live cookie (`csrf_token=keep`) in the SP jar -> BOTH must persist!
    fake_oidc = fake_sso(FakeOptions(now=time.time))
    callback = f"https://{SP}/auth/oidc/callback"

    def oidc_override(request):
        if (
            request.url.host == SP
            and request.url.path == "/login/index.php"
            and request.cookies.get("MoodleSession") != "authed"
        ):
            return httpx.Response(
                302,
                headers={"location": f"https://{OKTA}/oauth2/v1/authorize?client_id=moodle"},
            )
        if request.url.host == OKTA and request.url.path == "/oauth2/v1/authorize":
            if request.cookies.get("sid") == "okta-session":
                return httpx.Response(302, headers={"location": f"{callback}?code=c1"})
            return httpx.Response(
                200, text="<script>var stateToken = '02.id.abc\\x2Ddef';</script>"
            )
        if request.url.host == SP and request.url.path == "/auth/oidc/callback":
            return httpx.Response(
                302,
                headers={
                    "location": f"https://{SP}/my/",
                    "set-cookie": "MoodleSession=authed; Path=/; Secure; HttpOnly",
                },
            )
        return None

    fake_oidc.set_override(oidc_override)
    session_store.save_session(
        TARGET,
        [Cookie("MoodleSession", "expired", SP), Cookie("csrf_token", "keep", SP)],
    )
    session_store.save_okta_session(
        [Cookie("sid", "okta-session", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )

    async def run_oidc_probe():
        async with make_http_client(fake_oidc.transport) as http_client:
            return await login.verify_or_probe_session(TARGET, http_client=http_client)

    status, probe_client, probe_page = asyncio.run(run_oidc_probe())
    assert status["valid"] is True
    assert status.get("refreshed") is True
    assert probe_client is None
    assert probe_page is None
    saved_cookies = {c.name: c.value for c in session_store.load_cookies(TARGET)}
    assert saved_cookies == {"MoodleSession": "authed", "csrf_token": "keep"}

    # Part 2: Deletion-only cookie expiry (server sends Max-Age=0) must persist to disk!
    def delete_cookie_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="<html><body>Welcome back</body></html>",
            headers={"set-cookie": "csrf_token=; Path=/; Max-Age=0"},
        )

    async def run_delete_probe():
        async with make_http_client(httpx.MockTransport(delete_cookie_handler)) as http_client:
            return await login.verify_or_probe_session(TARGET, http_client=http_client)

    status_del, _, _ = asyncio.run(run_delete_probe())
    assert status_del["valid"] is True
    assert status_del.get("refreshed") is True
    saved_after_del = {c.name: c.value for c in session_store.load_cookies(TARGET)}
    assert saved_after_del == {"MoodleSession": "authed"}

    # Part 3: SAML bounce hands off probe_client with stale disk cookies wiped (keeping live SP cookies).
    fake_saml = fake_sso(FakeOptions(now=time.time))
    session_store.save_session(
        TARGET,
        [Cookie("MoodleSession", "expired", SP), Cookie("stale_only", "old", SP)],
    )

    async def run_saml_probe():
        async with make_http_client(fake_saml.transport) as http_client:
            return await login.verify_or_probe_session(TARGET, http_client=http_client)

    status2, probe_client2, probe_page2 = asyncio.run(run_saml_probe())
    assert status2["valid"] is False
    assert probe_client2 is not None
    assert probe_page2 is not None
    jar_cookies = {c.name: c.value for c in probe_client2.jar.list(SP)}
    assert "stale_only" not in jar_cookies
    assert jar_cookies.get("MoodleSession") == "anon"
    assert jar_cookies.get("MDL_SSP_SessID") == "ssp-1"


def test_concurrent_save_okta_session_serializes_without_losing_slots_or_default(store) -> None:
    from concurrent.futures import ThreadPoolExecutor

    users = [f"user{i}@example.edu" for i in range(8)]

    def save_one(args: tuple[str, str, bool]) -> None:
        user, sid_val, is_default = args
        session_store.save_okta_session(
            [Cookie("sid", sid_val, OKTA)],
            app_url=TARGET,
            username=user,
            idp_host=OKTA,
            is_default_account=is_default,
        )

    jobs = [(USERNAME, "alice-sid", True)] + [(u, f"sid-{i}", False) for i, u in enumerate(users)]
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        list(pool.map(save_one, jobs))

    saved = json.loads((store / "okta-sessions" / f"{OKTA}.json").read_text())
    assert saved["defaultAccount"] == USERNAME.lower()
    assert set(saved["accounts"].keys()) == {USERNAME.lower(), *users}
    assert saved["accounts"][USERNAME.lower()]["cookies"][0]["value"] == "alice-sid"


def test_pre_idx_rejection_evicts_only_rejecting_idp_host_after_cross_idp_redirect(store) -> None:
    from okta_auth.core.idx import Credentials

    idp_b = "idp-b.okta.com"
    session_store.save_device_token(TARGET, "dt-a", OKTA)
    session_store.save_okta_session(
        [Cookie("sid", "sid-a", OKTA)],
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    session_store.save_okta_session(
        [Cookie("sid", "sid-b", idp_b)],
        username=USERNAME,
        idp_host=idp_b,
        is_default_account=True,
    )

    fake = fake_sso(FakeOptions(now=time.time))

    def hop_override(request) -> httpx.Response | None:
        if request.url.host == OKTA and "/sso/saml" in request.url.path:
            return httpx.Response(
                302,
                headers={
                    "location": f"https://{idp_b}/app/migrated/sso/saml",
                    "set-cookie": "DT=dt-a-fresh; Path=/; Secure; HttpOnly",
                },
            )
        if request.url.host == idp_b:
            return httpx.Response(403, text="Forbidden")
        return None

    fake.set_override(hop_override)

    async def load_alice() -> Credentials:
        return Credentials(USERNAME, PASSWORD, TOTP_SECRET)

    res = asyncio.run(
        login.perform_login(TARGET, credentials_resolver=load_alice, transport=fake.transport)
    )
    assert res["success"] is False
    assert res["error_code"] == "http_403"
    # IdP B's slot was evicted, while IdP A's slot and device token stayed intact!
    assert not (store / "okta-sessions" / f"{idp_b}.json").exists()
    assert (store / "okta-sessions" / f"{OKTA}.json").exists()
    remaining = session_store.read_okta_session()
    assert [(c.domain, c.value) for c in remaining] == [(OKTA, "sid-a")]
    tokens = json.loads((store / "device-tokens.json").read_text())
    assert tokens.get(OKTA) == "dt-a"
    assert idp_b not in tokens


def test_idp_migration_does_not_send_previous_idp_device_token_to_new_idp(store) -> None:
    idp_b = "idp-b.okta.com"
    session_store.save_device_token(TARGET, "dt-from-a", OKTA)
    session_store.save_okta_session(
        [Cookie("sid", "sid-a", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )

    fake = fake_sso(FakeOptions(now=time.time))
    seen_at_b: list[str] = []

    class MigratedTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.host == SP and request.url.path == "/login/index.php":
                res = await fake.transport.handle_async_request(request)
                loc = res.headers.get("location")
                if loc and OKTA in loc:
                    headers = [
                        (k, v.replace(OKTA, idp_b) if k.lower() == "location" else v)
                        for k, v in res.headers.multi_items()
                    ]
                    return httpx.Response(res.status_code, headers=headers, content=res.content)
                return res
            if request.url.host == idp_b:
                seen_at_b.append(request.headers.get("cookie", ""))
                rewritten_url = httpx.URL(str(request.url).replace(idp_b, OKTA))
                proxied_req = httpx.Request(
                    request.method,
                    rewritten_url,
                    headers=request.headers,
                    content=request.content,
                )
                res = await fake.transport.handle_async_request(proxied_req)
                headers = [
                    (k, v.replace(OKTA, idp_b) if k.lower() == "location" else v)
                    for k, v in res.headers.multi_items()
                ]
                body = res.text.replace(OKTA, idp_b).encode("utf-8")
                return httpx.Response(res.status_code, headers=headers, content=body)
            return await fake.transport.handle_async_request(request)

    result = asyncio.run(
        login.perform_login(TARGET, USERNAME, PASSWORD, TOTP_SECRET, transport=MigratedTransport())
    )
    assert result["success"] is True
    assert len(seen_at_b) > 0
    assert all("dt-from-a" not in hdr for hdr in seen_at_b)
    tokens = json.loads((store / "device-tokens.json").read_text())
    assert tokens[OKTA] == "dt-from-a"
    assert tokens[idp_b] == "dt-1"


def test_verify_or_probe_session_deletes_idp_slot_when_bounce_expires_last_idp_cookie(
    store,
) -> None:
    from okta_auth.core.client import make_http_client

    fake_oidc = fake_sso(FakeOptions(now=time.time))
    callback = f"https://{SP}/auth/oidc/callback"

    def expire_idp_override(request) -> httpx.Response | None:
        if (
            request.url.host == SP
            and request.url.path == "/login/index.php"
            and request.cookies.get("MoodleSession") != "authed"
        ):
            return httpx.Response(
                302, headers={"location": f"https://{OKTA}/oauth2/v1/authorize?client_id=moodle"}
            )
        if request.url.host == OKTA and request.url.path == "/oauth2/v1/authorize":
            return httpx.Response(
                302,
                headers=[
                    ("location", f"{callback}?code=c1"),
                    ("set-cookie", "sid=; Path=/; Max-Age=0"),
                ],
            )
        if request.url.host == SP and request.url.path == "/auth/oidc/callback":
            return httpx.Response(
                302,
                headers={
                    "location": f"https://{SP}/my/",
                    "set-cookie": "MoodleSession=authed; Path=/; Secure; HttpOnly",
                },
            )
        return None

    fake_oidc.set_override(expire_idp_override)
    session_store.save_session(TARGET, [Cookie("MoodleSession", "expired", SP)])
    session_store.save_okta_session(
        [Cookie("sid", "okta-session", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    session_store.save_okta_session(
        [Cookie("sid", "bob-session", OKTA)],
        app_url=TARGET,
        username="bob@example.edu",
        idp_host=OKTA,
        is_default_account=False,
    )

    async def run_probe():
        async with make_http_client(fake_oidc.transport) as http_client:
            return await login.verify_or_probe_session(TARGET, http_client=http_client)

    status, _, _ = asyncio.run(run_probe())
    assert status["valid"] is True
    assert status.get("refreshed") is True
    # Alice's IdP slot must be deleted since Okta expired her last IdP cookie, while Bob's stays!
    assert session_store.read_okta_session(TARGET) == []
    bob_cookies = session_store.read_okta_session(
        TARGET, username="bob@example.edu", explicit_credentials=True
    )
    assert [c.value for c in bob_cookies] == ["bob-session"]


def test_confirmed_cross_idp_redirect_switches_idp_host_and_persists_new_idp_session_and_dt(
    store,
) -> None:
    idp_b = "idp-b.okta.com"
    session_store.save_device_token(TARGET, "dt-a", OKTA)
    session_store.save_device_token(f"https://{idp_b}/", "dt-b", idp_b)

    fake = fake_sso(FakeOptions(now=time.time))
    seen_at_b: list[str] = []

    class CrossIdpTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.host == OKTA and "/sso/saml" in request.url.path:
                return httpx.Response(
                    302,
                    headers={
                        "location": f"https://{idp_b}/app/example_moodle/exk1/sso/saml?SAMLRequest=migrated"
                    },
                )
            if request.url.host == idp_b:
                seen_at_b.append(request.headers.get("cookie", ""))
                rewritten_url = httpx.URL(str(request.url).replace(idp_b, OKTA))
                proxied_req = httpx.Request(
                    request.method,
                    rewritten_url,
                    headers=request.headers,
                    content=request.content,
                )
                res = await fake.transport.handle_async_request(proxied_req)
                headers = [
                    (k, v.replace(OKTA, idp_b) if k.lower() == "location" else v)
                    for k, v in res.headers.multi_items()
                ]
                body = res.text.replace(OKTA, idp_b).encode("utf-8")
                return httpx.Response(res.status_code, headers=headers, content=body)
            return await fake.transport.handle_async_request(request)

    result = asyncio.run(
        login.perform_login(TARGET, USERNAME, PASSWORD, TOTP_SECRET, transport=CrossIdpTransport())
    )
    assert result["success"] is True
    assert len(seen_at_b) > 0
    assert all("DT=dt-b" in hdr and "dt-a" not in hdr for hdr in seen_at_b)
    saved_b = session_store.read_okta_session(
        f"https://{idp_b}/", username=USERNAME, explicit_credentials=True
    )
    assert len(saved_b) > 0
    assert all(c.domain == idp_b for c in saved_b)


def test_unified_lockfile_removes_lock_and_reclaims_dead_pid_lock(store) -> None:
    session_store.save_okta_session(
        [Cookie("sid", "s1", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    lock_file = store / "okta-sessions" / f"{OKTA}.json.lock"
    # Unified cross-language protocol always removes .lock on release (TS/Python interop).
    assert not lock_file.exists()

    # Dead-PID lockfile (written in unified JSON format) is reclaimed cleanly under concurrency.
    lock_file.write_text(
        json.dumps(
            {"pid": 99_999_999, "token": "dead-owner", "createdAt": int(time.time() * 1000)}
        ),
        encoding="utf-8",
    )

    def write_slot(acct: str, val: str, default: bool) -> None:
        session_store.save_okta_session(
            [Cookie("sid", val, OKTA)],
            app_url=TARGET,
            username=acct,
            idp_host=OKTA,
            is_default_account=default,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(write_slot, USERNAME, "alice-sid", True)
        f2 = pool.submit(write_slot, "bob@example.edu", "bob-sid", False)
        f1.result()
        f2.result()

    assert not lock_file.exists()
    data = json.loads((store / "okta-sessions" / f"{OKTA}.json").read_text(encoding="utf-8"))
    assert data["defaultAccount"] == USERNAME.lower()
    assert sorted(data["accounts"].keys()) == sorted([USERNAME.lower(), "bob@example.edu"])


def test_unified_lockfile_never_reclaims_live_pid_and_reclaims_corrupt_after_60s(store) -> None:
    session_store.save_okta_session(
        [Cookie("sid", "seed", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    lock_file = store / "okta-sessions" / f"{OKTA}.json.lock"

    # 1. Live-PID lock backdated 2 minutes must NEVER be reclaimed while owner PID is alive.
    live_payload = json.dumps(
        {"pid": os.getpid(), "token": "live-owner", "createdAt": int((time.time() - 120) * 1000)}
    )
    lock_file.write_text(live_payload, encoding="utf-8")
    old_ts = time.time() - 120
    os.utime(lock_file, (old_ts, old_ts))

    observed_still_live: list[bool] = []

    def release_after_wait() -> None:
        time.sleep(0.06)
        try:
            observed_still_live.append(lock_file.read_text(encoding="utf-8") == live_payload)
        except OSError:
            observed_still_live.append(False)
        lock_file.unlink(missing_ok=True)

    releaser = threading.Thread(target=release_after_wait)
    releaser.start()
    session_store.save_okta_session(
        [Cookie("sid", "after-release", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    releaser.join()
    assert observed_still_live == [True]
    assert not lock_file.exists()

    # 2. Corrupt/empty lockfile older than 60s IS reclaimed cleanly.
    lock_file.write_text("", encoding="utf-8")
    corrupt_old = time.time() - 70
    os.utime(lock_file, (corrupt_old, corrupt_old))
    session_store.save_okta_session(
        [Cookie("sid", "bob-sid", OKTA)],
        app_url=TARGET,
        username="bob@example.edu",
        idp_host=OKTA,
    )
    assert not lock_file.exists()
    assert [
        c.value
        for c in session_store.read_okta_session(
            TARGET, username="bob@example.edu", explicit_credentials=True
        )
    ] == ["bob-sid"]


def test_ts_after_python_shared_store_lock_interop(store) -> None:
    """After Python writes to the shared store, TypeScript O_CREAT|O_EXCL writers
    must immediately acquire every lockfile with zero leftover `.lock` files, and
    Python must respect a live cross-process lock until the other process releases it."""
    session_store.save_session(TARGET, [Cookie("MoodleSession", "py-sp", SP)])
    session_store.save_device_token(TARGET, "py-dt", OKTA)
    session_store.save_okta_session(
        [Cookie("sid", "py-sid", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )

    lock_paths = [
        store / "sessions" / f"{SP}.json.lock",
        store / "device-tokens.json.lock",
        store / "idp-hosts.json.lock",
        store / "okta-sessions" / f"{OKTA}.json.lock",
    ]
    # Zero permanent `.lock` files left behind by Python: TS O_CREAT|O_EXCL acquires immediately.
    for lp in lock_paths:
        assert not lp.exists()
        fd = os.open(lp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(
                fd,
                json.dumps(
                    {"pid": os.getpid(), "token": "ts-writer", "createdAt": int(time.time() * 1000)}
                ).encode(),
            )
        finally:
            os.close(fd)
        lp.unlink()

    # Cross-process: spawn a real short-lived subprocess holding a TS-format JSON lock
    # for 100ms, verify Python waits cleanly until the child releases it (never clobbering!).
    import subprocess
    import sys

    okta_lock = store / "okta-sessions" / f"{OKTA}.json.lock"
    okta_file = store / "okta-sessions" / f"{OKTA}.json"
    holder_code = (
        "import json, os, sys, time; "
        "lp, fp = sys.argv[1], sys.argv[2]; "
        "fd = os.open(lp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600); "
        "os.write(fd, json.dumps({'pid': os.getpid(), 'token': 'ts-child', 'createdAt': int(time.time()*1000)}).encode()); "
        "os.close(fd); "
        "print('LOCKED', flush=True); "
        "time.sleep(0.12); "
        "data = json.loads(open(fp).read()); "
        "data['accounts']['ts@example.edu'] = {'savedAt': '2026-01-01T00:00:00Z', 'revision': 'ts-rev-1', 'cookies': [{'name': 'sid', 'value': 'ts-sid', 'domain': 'example.okta.com', 'path': '/', 'expires': -1, 'httpOnly': True, 'secure': True}]}; "
        "open(fp, 'w').write(json.dumps(data)); "
        "os.unlink(lp)"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", holder_code, str(okta_lock), str(okta_file)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        assert proc.stdout.readline().strip() == "LOCKED"
        session_store.save_okta_session(
            [Cookie("sid", "py-bob", OKTA)],
            app_url=TARGET,
            username="bob@example.edu",
            idp_host=OKTA,
        )
    finally:
        assert proc.wait(timeout=5) == 0

    assert not okta_lock.exists()
    # Both the external writer's `ts@example.edu` slot AND Python's `bob@example.edu` slot survived!
    assert [
        c.value
        for c in session_store.read_okta_session(
            TARGET, username="ts@example.edu", explicit_credentials=True
        )
    ] == ["ts-sid"]
    assert [
        c.value
        for c in session_store.read_okta_session(
            TARGET, username="bob@example.edu", explicit_credentials=True
        )
    ] == ["py-bob"]


def test_oidc_bounce_app_to_a_to_b_to_app_persists_last_idp_b(store) -> None:
    from okta_auth.core.idx import Credentials

    idp_a = "idp-a.okta.com"
    idp_b = "idp-b.okta.com"
    app = "https://oidc-app.example.edu/dashboard"
    session_store.save_okta_session(
        [Cookie("sid", "a-sid", idp_a)], username=USERNAME, idp_host=idp_a, is_default_account=True
    )
    session_store.save_okta_session(
        [Cookie("sid", "b-sid", idp_b)], username=USERNAME, idp_host=idp_b, is_default_account=True
    )
    session_store.save_device_token(f"https://{idp_a}/", "dt-a", idp_a)
    session_store.save_device_token(f"https://{idp_b}/", "dt-b", idp_b)

    app_authed = False

    class OidcBounceTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal app_authed
            host = request.url.host
            path = request.url.path
            cookie_hdr = request.headers.get("cookie", "")
            if host == "oidc-app.example.edu" and path == "/dashboard":
                if app_authed and "app_sess=ok" in cookie_hdr:
                    return httpx.Response(200, text="<html>Dashboard</html>")
                return httpx.Response(
                    302, headers={"location": f"https://{idp_a}/oauth2/v1/authorize?client_id=1"}
                )
            if host == idp_a:
                return httpx.Response(
                    302, headers={"location": f"https://{idp_b}/oauth2/v1/authorize?client_id=2"}
                )
            if host == idp_b:
                return httpx.Response(
                    302,
                    headers=[
                        ("location", "https://oidc-app.example.edu/callback?code=abc"),
                        ("set-cookie", "sid=b-fresh; Path=/; Secure; HttpOnly"),
                        ("set-cookie", "DT=dt-b-rotated; Path=/; Secure; HttpOnly"),
                    ],
                )
            if host == "oidc-app.example.edu" and path == "/callback":
                app_authed = True
                return httpx.Response(
                    200,
                    text="<html>Welcome</html>",
                    headers={"set-cookie": "app_sess=ok; Path=/; Secure; HttpOnly"},
                )
            return httpx.Response(404, text="Not Found")

    async def fail_if_called() -> Credentials:
        raise AssertionError("should not ask for credentials on OIDC bounce")

    res = asyncio.run(
        login.perform_login(
            app, credentials_resolver=fail_if_called, transport=OidcBounceTransport()
        )
    )
    assert res["success"] is True
    idp_map = json.loads((store / "idp-hosts.json").read_text(encoding="utf-8"))
    assert idp_map["oidc-app.example.edu"] == idp_b
    assert [c.value for c in session_store.read_okta_session(f"https://{idp_b}/")] == ["b-fresh"]
    assert session_store.read_device_token(f"https://{idp_b}/", idp_b) == "dt-b-rotated"
    assert [c.value for c in session_store.read_okta_session(f"https://{idp_a}/")] == ["a-sid"]


def test_unique_revisions_across_rapid_saves_for_cas_eviction(store) -> None:
    revisions: list[str] = []
    for i in range(3):
        session_store.save_okta_session(
            [Cookie("sid", f"sid-{i}", OKTA)],
            app_url=TARGET,
            username=USERNAME,
            idp_host=OKTA,
            is_default_account=True,
        )
        _, _, revs = session_store.read_okta_session_state(TARGET)
        revisions.append(revs[OKTA])
    assert len(set(revisions)) == 3
    session_store.delete_okta_session_account(OKTA, USERNAME, expected_revision=revisions[0])
    assert [c.value for c in session_store.read_okta_session(TARGET)] == ["sid-2"]
    session_store.delete_okta_session_account(OKTA, USERNAME, expected_revision=revisions[2])
    assert session_store.read_okta_session(TARGET) == []


def test_pre_idx_403_without_sent_seeded_cookie_does_not_evict(store) -> None:
    from okta_auth.core.idx import Credentials

    session_store.save_okta_session(
        [Cookie("sid", "scoped-a", OKTA, path="/a")],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    seen_cookies: list[str] = []

    class Transport403(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            seen_cookies.append(request.headers.get("cookie", ""))
            return httpx.Response(403, text="Forbidden")

    async def load_alice() -> Credentials:
        return Credentials(USERNAME, PASSWORD, TOTP_SECRET)

    res = asyncio.run(
        login.perform_login(
            f"https://{OKTA}/b/app",
            credentials_resolver=load_alice,
            transport=Transport403(),
        )
    )
    assert res["success"] is False
    assert res["error_code"] == "http_403"
    assert len(seen_cookies) == 1
    assert "sid=scoped-a" not in seen_cookies[0]
    assert [c.value for c in session_store.read_okta_session(TARGET)] == ["scoped-a"]


def test_unwritable_device_tokens_preserves_credentials_rejected(store) -> None:
    # Turning device-tokens.json into a directory guarantees os.replace raises OSError.
    (store / "device-tokens.json").mkdir(parents=True, exist_ok=True)
    fake = fake_sso(FakeOptions(now=time.time))
    res = asyncio.run(
        login.perform_login(
            TARGET, USERNAME, "wrong-password", TOTP_SECRET, transport=fake.transport
        )
    )
    assert res["success"] is False
    assert res["error_code"] == "credentials_rejected"


def test_pre_upgrade_app_host_device_token_used_when_unmapped_and_persisted_under_idp(
    store,
) -> None:
    (store / "device-tokens.json").write_text(json.dumps({SP: "dt-legacy-app"}), encoding="utf-8")
    assert session_store.read_legacy_app_device_token(TARGET) == "dt-legacy-app"

    fake = fake_sso(FakeOptions(now=time.time))
    seen_at_sp: list[str] = []
    seen_at_okta: list[str] = []

    class SpyTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            cookie_hdr = request.headers.get("cookie", "")
            if request.url.host == SP:
                seen_at_sp.append(cookie_hdr)
            elif request.url.host == OKTA:
                seen_at_okta.append(cookie_hdr)
            return await fake.transport.handle_async_request(request)

    res = asyncio.run(
        login.perform_login(TARGET, USERNAME, PASSWORD, TOTP_SECRET, transport=SpyTransport())
    )
    assert res["success"] is True
    assert all("DT=" not in hdr for hdr in seen_at_sp)
    assert "DT=dt-legacy-app" in seen_at_okta[0]
    assert session_store.read_device_token(TARGET, OKTA)
    assert session_store.read_legacy_app_device_token(TARGET) is None


def test_okta_session_computed_after_final_verification() -> None:
    from okta_auth.core.sign_in import sign_in

    clock = [time.time()]
    expires_sec = int(clock[0]) + 5
    fake = fake_sso(FakeOptions(now=lambda: clock[0]))
    target_hits = 0

    class AdvancingTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal target_hits
            if request.url.host == SP and request.url.path == "/login/index.php":
                target_hits += 1
                if target_hits == 2:
                    clock[0] += 10.0
            res = await fake.transport.handle_async_request(request)
            if request.url.host == OKTA and "/sso/saml" in request.url.path:
                from email.utils import formatdate

                exp_hdr = formatdate(expires_sec, usegmt=True)
                headers = list(res.headers.raw)
                headers.append(
                    (b"set-cookie", f"sid=short-lived; Path=/; Expires={exp_hdr}; Secure".encode())
                )
                headers.append(
                    (
                        b"set-cookie",
                        f"JSESSIONID=j-short; Path=/; Expires={exp_hdr}; Secure".encode(),
                    )
                )
                return httpx.Response(res.status_code, headers=headers, content=res.content)
            return res

    result = asyncio.run(
        sign_in(
            url=TARGET,
            username=USERNAME,
            password=PASSWORD,
            totp_secret=TOTP_SECRET,
            okta_session=[Cookie("sid", "short-lived", OKTA, expires=expires_sec)],
            transport=AdvancingTransport(),
            now=lambda: clock[0],
        )
    )
    assert len(result.cookies) > 0
    assert result.okta_session == []


def test_cas_eviction_preserves_concurrently_refreshed_idp_session_on_delayed_401(store) -> None:
    from okta_auth.core.idx import Credentials

    session_store.save_okta_session(
        [Cookie("sid", "stale-sid", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )

    fake = fake_sso(FakeOptions(now=time.time))

    def race_override(request) -> httpx.Response | None:
        if request.url.host == OKTA and request.cookies.get("sid") == "stale-sid":
            # Simulate a concurrent login refreshing Alice's slot while this request was in flight!
            session_store.save_okta_session(
                [Cookie("sid", "fresh-sid", OKTA)],
                app_url=TARGET,
                username=USERNAME,
                idp_host=OKTA,
                is_default_account=True,
            )
            return httpx.Response(401, text="Unauthorized")
        return None

    fake.set_override(race_override)

    async def load_alice() -> Credentials:
        return Credentials(USERNAME, PASSWORD, TOTP_SECRET)

    res = asyncio.run(
        login.perform_login(TARGET, credentials_resolver=load_alice, transport=fake.transport)
    )
    assert res["success"] is False
    assert res["error_code"] == "http_401"
    # CAS prevented the delayed 401 from deleting the newer `fresh-sid` session!
    assert [c.value for c in session_store.read_okta_session(TARGET)] == ["fresh-sid"]


def test_http_404_on_retired_app_link_does_not_evict_cached_idp_session(store) -> None:
    from okta_auth.core.idx import Credentials

    session_store.save_okta_session(
        [Cookie("sid", "valid-sid", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )

    fake = fake_sso(FakeOptions(now=time.time))
    fake.set_override(
        lambda request: (
            httpx.Response(404, text="Not Found")
            if request.url.host == OKTA and "/retired/sso/saml" in request.url.path
            else None
        )
    )

    async def load_alice() -> Credentials:
        return Credentials(USERNAME, PASSWORD, TOTP_SECRET)

    res = asyncio.run(
        login.perform_login(
            f"https://{OKTA}/app/retired/sso/saml",
            credentials_resolver=load_alice,
            transport=fake.transport,
        )
    )
    assert res["success"] is False
    assert res["error_code"] == "http_404"
    # A 404 on a missing/retired app link must NOT evict the valid cached IdP session!
    assert [c.value for c in session_store.read_okta_session(TARGET)] == ["valid-sid"]


def test_legacy_app_host_dt_consumed_on_first_confirmed_idp_a_never_leaks_to_idp_b(
    store,
) -> None:
    idp_b = "idp-b.okta.com"
    # Pre-upgrade unmapped app: has legacy app-host DT + scoped DT for A (OKTA), NO DT for B.
    (store / "device-tokens.json").write_text(
        json.dumps({SP: "dt-legacy-app", OKTA: "dt-a"}), encoding="utf-8"
    )
    assert session_store.read_legacy_app_device_token(TARGET) == "dt-legacy-app"

    fake = fake_sso(FakeOptions(now=time.time))
    seen_at_a: list[str] = []
    seen_at_b: list[str] = []

    class HopTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            cookie_hdr = request.headers.get("cookie", "")
            if request.url.host == OKTA and "/sso/saml" in request.url.path:
                seen_at_a.append(cookie_hdr)
                return httpx.Response(
                    302, headers={"location": str(request.url).replace(OKTA, idp_b)}
                )
            if request.url.host == idp_b:
                seen_at_b.append(cookie_hdr)
                rewritten = httpx.Request(
                    request.method,
                    str(request.url).replace(idp_b, OKTA),
                    headers=request.headers,
                    content=request.content,
                )
                proxied = await fake.transport.handle_async_request(rewritten)
                headers = []
                for k, v in proxied.headers.raw:
                    if k.lower() == b"location":
                        headers.append((k, v.decode().replace(OKTA, idp_b).encode()))
                    else:
                        headers.append((k, v))
                return httpx.Response(
                    proxied.status_code,
                    headers=headers,
                    content=proxied.text.replace(OKTA, idp_b).encode(),
                )
            return await fake.transport.handle_async_request(request)

    res = asyncio.run(
        login.perform_login(TARGET, USERNAME, PASSWORD, TOTP_SECRET, transport=HopTransport())
    )
    assert res["success"] is True
    assert "DT=dt-a" in seen_at_a[0]
    assert len(seen_at_b) > 0
    assert all("dt-legacy-app" not in hdr and "dt-a" not in hdr for hdr in seen_at_b)
    saved_tokens = json.loads((store / "device-tokens.json").read_text(encoding="utf-8"))
    assert saved_tokens.get(idp_b) not in ("dt-legacy-app", "dt-a")


def test_monotonic_reclaim_guards_preserve_live_guard_and_serialize_racing_processes(
    store,
) -> None:
    import hashlib
    import subprocess
    import sys

    session_store.save_okta_session(
        [Cookie("sid", "seed", OKTA)],
        app_url=TARGET,
        username="seed@example.edu",
        idp_host=OKTA,
    )
    okta_dir = store / "okta-sessions"
    lock_file = okta_dir / f"{OKTA}.json.lock"

    # 1. Dead lock + crashed `.0` guard: TWO separate Python child processes race on disk
    #    to claim `.1` atomically via link(), reclaim `.lock`, and serialize their writes.
    dead_token_1 = "dead-lock-token-1"
    lock_file.write_text(
        json.dumps(
            {"pid": 99_999_999, "token": dead_token_1, "createdAt": int(time.time() * 1000)}
        ),
        encoding="utf-8",
    )
    st1 = lock_file.stat()
    digest1 = hashlib.sha256(dead_token_1.encode("utf-8")).hexdigest()[:16]
    dead_guard_0 = okta_dir / f"{lock_file.name}.reclaim.{st1.st_ino}.{digest1}.0"
    dead_guard_0.write_text(
        json.dumps(
            {
                "pid": 99_999_998,
                "token": "crashed-reclaimer-0",
                "createdAt": int(time.time() * 1000),
            }
        ),
        encoding="utf-8",
    )

    worker_code = (
        "import pathlib, sys; "
        "from okta_auth.auth import session_store; "
        "from okta_auth.core import Cookie; "
        "root, acct, val, is_def = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4] == '1'; "
        "session_store.SESSIONS_DIR = root / 'sessions'; "
        "session_store.save_okta_session([Cookie('sid', val, 'example.okta.com')], "
        "app_url='https://sp.example.edu/login/index.php', username=acct, "
        "idp_host='example.okta.com', is_default_account=is_def)"
    )
    p1 = subprocess.Popen(
        [sys.executable, "-c", worker_code, str(store), USERNAME, "alice-race", "1"]
    )
    p2 = subprocess.Popen(
        [sys.executable, "-c", worker_code, str(store), "bob@example.edu", "bob-race", "0"]
    )
    assert p1.wait(timeout=10) == 0
    assert p2.wait(timeout=10) == 0

    data = json.loads((okta_dir / f"{OKTA}.json").read_text(encoding="utf-8"))
    assert data["defaultAccount"] == USERNAME.lower()
    assert sorted(data["accounts"].keys()) == sorted(
        ["seed@example.edu", USERNAME.lower(), "bob@example.edu"]
    )
    leftover_1 = [p.name for p in okta_dir.iterdir() if ".lock" in p.name or ".reclaim" in p.name]
    assert leftover_1 == []

    # 2. Dead lock + LIVE-PID `.reclaim.<ino>.<hash>.0` (backdated 2m):
    #    `.0` must NEVER be unlinked and `.1` must NEVER be created while `.0` is live.
    dead_token_2 = "dead-lock-token-2"
    lock_file.write_text(
        json.dumps(
            {"pid": 99_999_999, "token": dead_token_2, "createdAt": int((time.time() - 120) * 1000)}
        ),
        encoding="utf-8",
    )
    st2 = lock_file.stat()
    digest2 = hashlib.sha256(dead_token_2.encode("utf-8")).hexdigest()[:16]
    live_guard_0 = okta_dir / f"{lock_file.name}.reclaim.{st2.st_ino}.{digest2}.0"
    guard_1 = okta_dir / f"{lock_file.name}.reclaim.{st2.st_ino}.{digest2}.1"
    live_guard_payload = json.dumps(
        {
            "pid": os.getpid(),
            "token": "live-reclaimer-0",
            "createdAt": int((time.time() - 120) * 1000),
        }
    )
    live_guard_0.write_text(live_guard_payload, encoding="utf-8")
    old_ts = time.time() - 120
    os.utime(live_guard_0, (old_ts, old_ts))

    observed_guard: list[str] = []
    guard_1_seen: list[bool] = []

    def release_guard() -> None:
        time.sleep(0.06)
        try:
            observed_guard.append(live_guard_0.read_text(encoding="utf-8"))
        except OSError:
            observed_guard.append("")
        guard_1_seen.append(guard_1.exists())
        live_guard_0.unlink(missing_ok=True)

    t = threading.Thread(target=release_guard)
    t.start()
    session_store.save_okta_session(
        [Cookie("sid", "alice-2", OKTA)],
        app_url=TARGET,
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    t.join()
    assert observed_guard == [live_guard_payload]
    assert guard_1_seen == [False]
    leftover_2 = [p.name for p in okta_dir.iterdir() if ".lock" in p.name or ".reclaim" in p.name]
    assert leftover_2 == []


def test_is_pid_alive_windows_uses_kernel32_and_never_calls_os_kill(monkeypatch) -> None:
    import ctypes
    import sys

    monkeypatch.setattr(sys, "platform", "win32")

    def forbidden_kill(*_args, **_kwargs) -> None:
        raise AssertionError("os.kill must NEVER be called on Windows!")

    monkeypatch.setattr(os, "kill", forbidden_kill)

    state: dict[str, object] = {
        "handle": 1234,
        "exit_code": 259,
        "get_exit_ok": 1,
        "last_error": 0,
        "closed": [],
        "open_calls": [],
    }

    class FakeKernel32:
        def OpenProcess(self, access: int, _inherit: bool, pid: int) -> int:
            calls = state["open_calls"]
            assert isinstance(calls, list)
            calls.append((access, pid))
            return int(state["handle"])  # type: ignore[arg-type]

        def GetExitCodeProcess(self, _handle: int, out_ptr: object) -> int:
            if state["get_exit_ok"]:
                out_ptr._obj.value = int(state["exit_code"])  # type: ignore[attr-defined]
            return int(state["get_exit_ok"])  # type: ignore[arg-type]

        def CloseHandle(self, handle: int) -> int:
            closed = state["closed"]
            assert isinstance(closed, list)
            closed.append(handle)
            return 1

    monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: FakeKernel32(), raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: int(state["last_error"]), raising=False)  # type: ignore[arg-type]

    # 1. STILL_ACTIVE (259) -> alive, handle closed
    assert session_store._is_pid_alive(4242) is True
    assert state["closed"] == [1234]

    # 2. Exited (exit_code == 0) -> dead, handle closed
    state["exit_code"] = 0
    assert session_store._is_pid_alive(4242) is False
    assert state["closed"] == [1234, 1234]

    # 3. OpenProcess fails with ERROR_ACCESS_DENIED (5) -> alive (another user's process)
    state["handle"] = 0
    state["last_error"] = 5
    assert session_store._is_pid_alive(4242) is True

    # 4. OpenProcess fails with ERROR_INVALID_PARAMETER (87) -> dead (no such PID)
    state["handle"] = 0
    state["last_error"] = 87
    assert session_store._is_pid_alive(4242) is False

    # 5. Unexpected error -> falls back to PROCESS_QUERY_INFORMATION (0x0400) -> conservatively alive
    state["open_calls"] = []
    state["handle"] = 0
    state["last_error"] = 13
    assert session_store._is_pid_alive(4242) is True
    assert state["open_calls"] == [(0x1000, 4242), (0x0400, 4242)]


def test_detects_unseen_custom_okta_domain_b_on_oidc_bounce_and_rejects_cdn_bounce(store) -> None:
    from okta_auth.core.errors import OktaSignInError
    from okta_auth.core.idx import Credentials
    from okta_auth.core.sign_in import sign_in

    idp_a = "idp-a.okta.com"
    custom_idp_b = "login.example.edu"
    custom_idp_c = "sso.custom-corp.edu"
    app1 = "https://custom-oidc-1.example.edu/dashboard"
    app2 = "https://custom-oidc-2.example.edu/dashboard"

    session_store.save_okta_session(
        [Cookie("sid", "a-sid", idp_a)], username=USERNAME, idp_host=idp_a, is_default_account=True
    )

    # Case 1: Custom domain B sets Okta `sid` cookie (NO x-okta-request-id, NOT *.okta.com, NOT in okta_hosts).
    app1_authed = False

    class CustomCookieTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal app1_authed
            host = request.url.host
            path = request.url.path
            cookie_hdr = request.headers.get("cookie", "")
            if host == "custom-oidc-1.example.edu" and path == "/dashboard":
                if app1_authed and "app1_sess=ok" in cookie_hdr:
                    return httpx.Response(200, text="<html>Dashboard 1</html>")
                return httpx.Response(
                    302, headers={"location": f"https://{idp_a}/oauth2/v1/authorize?client_id=1"}
                )
            if host == idp_a:
                return httpx.Response(
                    302, headers={"location": f"https://{custom_idp_b}/login/step?state=1"}
                )
            if host == custom_idp_b:
                return httpx.Response(
                    302,
                    headers=[
                        ("location", "https://custom-oidc-1.example.edu/callback?code=c1"),
                        ("set-cookie", "sid=b-custom-fresh; Path=/; Secure; HttpOnly"),
                    ],
                )
            if host == "custom-oidc-1.example.edu" and path == "/callback":
                app1_authed = True
                return httpx.Response(
                    200,
                    text="<html>Welcome 1</html>",
                    headers={"set-cookie": "app1_sess=ok; Path=/; Secure; HttpOnly"},
                )
            return httpx.Response(404, text="Not Found")

    async def fail_creds() -> Credentials:
        raise AssertionError("should not ask for credentials")

    res1 = asyncio.run(
        login.perform_login(
            app1, credentials_resolver=fail_creds, transport=CustomCookieTransport()
        )
    )
    assert res1["success"] is True
    idp_map = json.loads((store / "idp-hosts.json").read_text(encoding="utf-8"))
    assert idp_map["custom-oidc-1.example.edu"] == custom_idp_b
    saved_b = json.loads(
        (store / "okta-sessions" / f"{custom_idp_b}.json").read_text(encoding="utf-8")
    )
    assert [c["value"] for c in saved_b["accounts"][USERNAME.lower()]["cookies"]] == [
        "b-custom-fresh"
    ]

    # Case 2: Custom domain C emits `x-okta-request-id` and sets a non-standard cookie.
    app2_authed = False

    class CustomHeaderTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal app2_authed
            host = request.url.host
            path = request.url.path
            cookie_hdr = request.headers.get("cookie", "")
            if host == "custom-oidc-2.example.edu" and path == "/dashboard":
                if app2_authed and "app2_sess=ok" in cookie_hdr:
                    return httpx.Response(200, text="<html>Dashboard 2</html>")
                return httpx.Response(
                    302, headers={"location": f"https://{idp_a}/oauth2/v1/authorize?client_id=2"}
                )
            if host == idp_a:
                return httpx.Response(
                    302, headers={"location": f"https://{custom_idp_c}/auth/complete"}
                )
            if host == custom_idp_c:
                return httpx.Response(
                    302,
                    headers=[
                        ("location", "https://custom-oidc-2.example.edu/callback?code=c2"),
                        ("x-okta-request-id", "req-custom-123"),
                        ("set-cookie", "okta_custom=c-fresh; Path=/; Secure; HttpOnly"),
                    ],
                )
            if host == "custom-oidc-2.example.edu" and path == "/callback":
                app2_authed = True
                return httpx.Response(
                    200,
                    text="<html>Welcome 2</html>",
                    headers={"set-cookie": "app2_sess=ok; Path=/; Secure; HttpOnly"},
                )
            return httpx.Response(404, text="Not Found")

    res2 = asyncio.run(
        login.perform_login(
            app2, credentials_resolver=fail_creds, transport=CustomHeaderTransport()
        )
    )
    assert res2["success"] is True
    saved_c = json.loads(
        (store / "okta-sessions" / f"{custom_idp_c}.json").read_text(encoding="utf-8")
    )
    assert [c["value"] for c in saved_c["accounts"][USERNAME.lower()]["cookies"]] == ["c-fresh"]

    # Case 3: Plain CDN bounce `app -> cdn.example.edu -> app` (NO known Okta host, NO x-okta-request-id)
    # must STILL be rejected even if cdn sets a `sid` cookie!
    class CdnBounceTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.host == "cdn-app.example.edu" and request.url.path == "/":
                return httpx.Response(302, headers={"location": "https://cdn.example.edu/edge"})
            if request.url.host == "cdn.example.edu":
                return httpx.Response(
                    302,
                    headers=[
                        ("location", "https://cdn-app.example.edu/home"),
                        ("set-cookie", "sid=cdn-fake; Path=/; Secure"),
                    ],
                )
            return httpx.Response(200, text="<html>Public Landing</html>")

    with pytest.raises(OktaSignInError) as exc_info:
        asyncio.run(
            sign_in(
                url="https://cdn-app.example.edu/",
                username=USERNAME,
                password=PASSWORD,
                transport=CdnBounceTransport(),
            )
        )
    assert exc_info.value.code == "unexpected_step"


def test_oidc_bounce_app_to_a_to_b_to_app_persists_b_cookies_when_b_unseen(store) -> None:
    from okta_auth.core.idx import Credentials

    idp_a = "idp-a.okta.com"
    idp_b = "idp-b.okta.com"
    app = "https://oidc-migrate.example.edu/dashboard"
    # Only A has a saved session for Alice; B has NEVER been saved yet.
    session_store.save_okta_session(
        [Cookie("sid", "a-sid", idp_a)], username=USERNAME, idp_host=idp_a, is_default_account=True
    )
    # Unrelated IdP with a different user to verify source-IdP attribution picks Alice, not Carol.
    session_store.save_okta_session(
        [Cookie("sid", "c-sid", "idp-c.okta.com")],
        username="carol@example.edu",
        idp_host="idp-c.okta.com",
        is_default_account=True,
    )

    app_authed = False

    class BounceTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal app_authed
            host = request.url.host
            path = request.url.path
            cookie_hdr = request.headers.get("cookie", "")
            if host == "oidc-migrate.example.edu" and path == "/dashboard":
                if app_authed and "app_sess=ok" in cookie_hdr:
                    return httpx.Response(200, text="<html>Dashboard</html>")
                return httpx.Response(
                    302, headers={"location": f"https://{idp_a}/oauth2/v1/authorize?client_id=1"}
                )
            if host == idp_a:
                return httpx.Response(
                    302, headers={"location": f"https://{idp_b}/oauth2/v1/authorize?client_id=2"}
                )
            if host == idp_b:
                return httpx.Response(
                    302,
                    headers=[
                        ("location", "https://oidc-migrate.example.edu/callback?code=abc"),
                        ("set-cookie", "sid=b-brand-new; Path=/; Secure; HttpOnly"),
                    ],
                )
            if host == "oidc-migrate.example.edu" and path == "/callback":
                app_authed = True
                return httpx.Response(
                    200,
                    text="<html>Welcome</html>",
                    headers={"set-cookie": "app_sess=ok; Path=/; Secure; HttpOnly"},
                )
            return httpx.Response(404, text="Not Found")

    async def fail_if_called() -> Credentials:
        raise AssertionError("should not ask for credentials on OIDC bounce")

    res = asyncio.run(
        login.perform_login(app, credentials_resolver=fail_if_called, transport=BounceTransport())
    )
    assert res["success"] is True
    b_file = json.loads((store / "okta-sessions" / f"{idp_b}.json").read_text(encoding="utf-8"))
    assert b_file["defaultAccount"] == USERNAME.lower()
    assert list(b_file["accounts"].keys()) == [USERNAME.lower()]
    assert [c["value"] for c in b_file["accounts"][USERNAME.lower()]["cookies"]] == ["b-brand-new"]


def test_preserves_custom_idp_domain_b_across_repeated_oidc_bounce_during_final_check() -> None:
    from okta_auth.core.sign_in import sign_in

    idp_a = "idp-a.okta.com"
    custom_idp_b = "login.example.edu"
    app = "https://repeat-bounce.example.edu/dashboard"
    dashboard_hits = 0

    class RepeatBounceTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal dashboard_hits
            host = request.url.host
            path = request.url.path
            if host == "repeat-bounce.example.edu" and path == "/dashboard":
                dashboard_hits += 1
                # BOTH Pass 1 (`first`) AND Pass 2 (`check`) bounce APP -> A -> B -> APP/callback!
                return httpx.Response(
                    302, headers={"location": f"https://{idp_a}/oauth2/v1/authorize?client_id=1"}
                )
            if host == idp_a:
                return httpx.Response(
                    302, headers={"location": f"https://{custom_idp_b}/login/step?state=1"}
                )
            if host == custom_idp_b:
                return httpx.Response(
                    302,
                    headers=[
                        ("location", "https://repeat-bounce.example.edu/callback?code=ok"),
                        ("set-cookie", "sid=b; Path=/; Secure; HttpOnly"),
                    ],
                )
            if host == "repeat-bounce.example.edu" and path == "/callback":
                return httpx.Response(
                    200,
                    text="<html>Welcome</html>",
                    headers={"set-cookie": "app=ok; Path=/; Secure; HttpOnly"},
                )
            return httpx.Response(404, text="Not Found")

    result = asyncio.run(
        sign_in(
            url=app,
            username=USERNAME,
            password=PASSWORD,
            okta_session=[Cookie("sid", "a", idp_a)],
            transport=RepeatBounceTransport(),
        )
    )
    assert dashboard_hits == 2
    assert result.idp_host == custom_idp_b
    assert [(c.domain, c.value) for c in result.okta_session] == [(custom_idp_b, "b")]


def test_transient_io_read_errors_on_lock_or_guard_never_treated_as_corrupt(store) -> None:
    import hashlib

    session_store.save_okta_session(
        [Cookie("sid", "seed", OKTA)],
        app_url=TARGET,
        username="seed@example.edu",
        idp_host=OKTA,
    )
    okta_dir = store / "okta-sessions"
    lock_file = okta_dir / f"{OKTA}.json.lock"
    old_ts = time.time() - 120

    # 1. Live `.lock` whose read fails with PermissionError (0o000, backdated 2m): NEVER reclaimed!
    lock_file.write_text(
        json.dumps(
            {"pid": os.getpid(), "token": "live-unreadable", "createdAt": int(old_ts * 1000)}
        ),
        encoding="utf-8",
    )
    os.utime(lock_file, (old_ts, old_ts))
    os.chmod(lock_file, 0o000)

    lock_still_present: list[bool] = []
    reclaim_created: list[bool] = []

    def release_unreadable_lock() -> None:
        time.sleep(0.06)
        lock_still_present.append(lock_file.exists())
        reclaim_created.append(any(".reclaim." in p.name for p in okta_dir.iterdir()))
        os.chmod(lock_file, 0o600)
        lock_file.unlink(missing_ok=True)

    t1 = threading.Thread(target=release_unreadable_lock)
    t1.start()
    try:
        session_store.save_okta_session(
            [Cookie("sid", "after-lock-io", OKTA)],
            app_url=TARGET,
            username=USERNAME,
            idp_host=OKTA,
            is_default_account=True,
        )
    finally:
        t1.join()
        if lock_file.exists():
            os.chmod(lock_file, 0o600)
            lock_file.unlink(missing_ok=True)
    assert lock_still_present == [True]
    assert reclaim_created == [False]

    # 2. Dead `.lock` + unreadable `.reclaim.<ino>.<hash>.0` (backdated 2m, 0o000):
    #    must NEVER advance to `.1` and must NEVER unlink `.lock`!
    dead_token = "dead-with-unreadable-guard"
    lock_file.write_text(
        json.dumps({"pid": 99_999_999, "token": dead_token, "createdAt": int(old_ts * 1000)}),
        encoding="utf-8",
    )
    st_lock = lock_file.stat()
    digest = hashlib.sha256(dead_token.encode("utf-8")).hexdigest()[:16]
    guard_0 = okta_dir / f"{lock_file.name}.reclaim.{st_lock.st_ino}.{digest}.0"
    guard_1 = okta_dir / f"{lock_file.name}.reclaim.{st_lock.st_ino}.{digest}.1"
    guard_0.write_text(
        json.dumps(
            {"pid": os.getpid(), "token": "guard0-unreadable", "createdAt": int(old_ts * 1000)}
        ),
        encoding="utf-8",
    )
    os.utime(guard_0, (old_ts, old_ts))
    os.chmod(guard_0, 0o000)

    dead_lock_present: list[bool] = []
    guard_1_created: list[bool] = []

    def release_unreadable_guard() -> None:
        time.sleep(0.06)
        dead_lock_present.append(lock_file.exists())
        guard_1_created.append(guard_1.exists())
        os.chmod(guard_0, 0o600)
        guard_0.unlink(missing_ok=True)

    t2 = threading.Thread(target=release_unreadable_guard)
    t2.start()
    try:
        session_store.save_okta_session(
            [Cookie("sid", "after-guard-io", OKTA)],
            app_url=TARGET,
            username=USERNAME,
            idp_host=OKTA,
            is_default_account=True,
        )
    finally:
        t2.join()
        if guard_0.exists():
            os.chmod(guard_0, 0o600)
            guard_0.unlink(missing_ok=True)
    assert dead_lock_present == [True]
    assert guard_1_created == [False]
    leftovers = [p.name for p in okta_dir.iterdir() if ".lock" in p.name or ".reclaim" in p.name]
    assert leftovers == []


def test_use_idp_does_not_overwrite_fresh_rotated_dt_cookie_on_custom_idp() -> None:
    from okta_auth.core.sign_in import sign_in

    idp_a = "idp-a.okta.com"
    custom_idp_b = "login.example.edu"
    app = "https://dt-rotate.example.edu/dashboard"
    b_visits = 0
    b_cookies_seen: list[str] = []

    class RotateDtTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal b_visits
            host = request.url.host
            path = request.url.path
            cookie_hdr = request.headers.get("cookie", "")
            if host == "dt-rotate.example.edu" and path == "/dashboard":
                return httpx.Response(
                    302, headers={"location": f"https://{idp_a}/oauth2/v1/authorize?client_id=1"}
                )
            if host == idp_a:
                return httpx.Response(
                    302, headers={"location": f"https://{custom_idp_b}/login/step?state=1"}
                )
            if host == custom_idp_b:
                b_visits += 1
                b_cookies_seen.append(cookie_hdr)
                if b_visits == 1:
                    return httpx.Response(
                        302,
                        headers=[
                            ("location", "https://dt-rotate.example.edu/callback?code=c1"),
                            ("set-cookie", "DT=fresh-dt; Path=/; Secure; HttpOnly"),
                            ("set-cookie", "sid=b-sid; Path=/; Secure; HttpOnly"),
                        ],
                    )
                if "DT=fresh-dt" not in cookie_hdr:
                    return httpx.Response(401, text="Stale DT rejected")
                return httpx.Response(
                    302,
                    headers=[("location", "https://dt-rotate.example.edu/callback?code=c2")],
                )
            if host == "dt-rotate.example.edu" and path == "/callback":
                return httpx.Response(
                    200,
                    text="<html>Welcome</html>",
                    headers={"set-cookie": "app=ok; Path=/; Secure; HttpOnly"},
                )
            return httpx.Response(404, text="Not Found")

    result = asyncio.run(
        sign_in(
            url=app,
            username=USERNAME,
            password=PASSWORD,
            device_tokens={custom_idp_b: "old-dt"},
            okta_session=[Cookie("sid", "a-sid", idp_a)],
            transport=RotateDtTransport(),
        )
    )
    assert b_visits == 2
    assert "DT=fresh-dt" in b_cookies_seen[1]
    assert result.idp_host == custom_idp_b
    assert result.device_token == "fresh-dt"


def test_save_store_files_do_not_swallow_permission_error_or_wipe_existing_data(store) -> None:
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        pytest.skip("chmod 0o000 permission test requires non-root POSIX")

    # 1. Okta session file unreadable (PermissionError): neither unconditional nor
    #    expected_revision=None CAS write may swallow the error or wipe Alice's slot.
    session_store.save_okta_session(
        [Cookie("sid", "alice-sid", OKTA)],
        app_url=TARGET,
        username="alice@example.edu",
        idp_host=OKTA,
        is_default_account=True,
    )
    okta_file = store / "okta-sessions" / f"{OKTA}.json"
    os.chmod(okta_file, 0o000)
    try:
        with pytest.raises(PermissionError):
            session_store.save_okta_session(
                [Cookie("sid", "bob-sid", OKTA)],
                username="bob@example.edu",
                idp_host=OKTA,
            )
        with pytest.raises(PermissionError):
            session_store.save_okta_session(
                [Cookie("sid", "bob-sid", OKTA)],
                username="bob@example.edu",
                idp_host=OKTA,
                expected_revision=None,
            )
    finally:
        os.chmod(okta_file, 0o600)

    saved_okta = json.loads(okta_file.read_text(encoding="utf-8"))
    assert list(saved_okta["accounts"].keys()) == ["alice@example.edu"]
    assert saved_okta["accounts"]["alice@example.edu"]["cookies"][0]["value"] == "alice-sid"

    # 2. Device tokens file unreadable (PermissionError): must re-raise and preserve existing keys.
    session_store.save_device_token(TARGET, "existing-dt", idp_host=OKTA)
    dt_file = store / "device-tokens.json"
    os.chmod(dt_file, 0o000)
    try:
        with pytest.raises(PermissionError):
            session_store.save_device_token(
                TARGET, "other-dt", idp_host="idp-b.okta.com", expected_token=None
            )
    finally:
        os.chmod(dt_file, 0o600)

    saved_dt = json.loads(dt_file.read_text(encoding="utf-8"))
    assert saved_dt == {OKTA: "existing-dt"}


def test_invalid_utf8_lockfile_treated_as_corrupt_and_reclaimed(store) -> None:
    okta_dir = store / "okta-sessions"
    okta_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_file = okta_dir / f"{OKTA}.json.lock"
    lock_file.write_bytes(b"\xff\xfe\xfd")
    old_ts = time.time() - 120
    os.utime(lock_file, (old_ts, old_ts))

    assert session_store._read_lock_payload(lock_file) == ("corrupt", None)

    session_store.save_okta_session(
        [Cookie("sid", "recovered-sid", OKTA)],
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    saved = json.loads((okta_dir / f"{OKTA}.json").read_text(encoding="utf-8"))
    assert saved["accounts"][USERNAME.lower()]["cookies"][0]["value"] == "recovered-sid"
    leftovers = [p.name for p in okta_dir.iterdir() if ".lock" in p.name or ".reclaim" in p.name]
    assert leftovers == []


def test_remove_own_lock_recovers_from_transient_and_persistent_read_io_error(
    store, monkeypatch
) -> None:
    import errno
    from pathlib import Path

    okta_dir = store / "okta-sessions"
    lock_file = okta_dir / f"{OKTA}.json.lock"
    orig_read_bytes = Path.read_bytes

    # Case 1: Single transient EIO on first unlock read -> retry succeeds and removes lock.
    transient_failures = [1]

    def flaky_read_bytes(self: Path) -> bytes:
        if self == lock_file and transient_failures[0] > 0:
            transient_failures[0] -= 1
            raise OSError(errno.EIO, "simulated transient EIO")
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", flaky_read_bytes)
    session_store.save_okta_session(
        [Cookie("sid", "transient-ok", OKTA)],
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    monkeypatch.setattr(Path, "read_bytes", orig_read_bytes)
    assert transient_failures == [0]
    assert not lock_file.exists()

    # Case 2: Persistent EIO across all 3 unlock retries -> fallback inode-verified unlink
    #         removes our live-PID lock so subsequent writers never time out!
    persistent_calls = [0]

    def persistent_eio_read_bytes(self: Path) -> bytes:
        if self == lock_file:
            persistent_calls[0] += 1
            raise OSError(errno.EIO, "simulated persistent EIO")
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", persistent_eio_read_bytes)
    session_store.save_okta_session(
        [Cookie("sid", "persistent-ok", OKTA)],
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    monkeypatch.setattr(Path, "read_bytes", orig_read_bytes)
    assert persistent_calls[0] == 3
    assert not lock_file.exists()

    # Subsequent write succeeds cleanly without timing out.
    session_store.save_okta_session(
        [Cookie("sid", "after-eio-ok", OKTA)],
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    saved = json.loads((okta_dir / f"{OKTA}.json").read_text(encoding="utf-8"))
    assert saved["accounts"][USERNAME.lower()]["cookies"][0]["value"] == "after-eio-ok"


def test_remove_own_lock_retries_unlink_on_transient_io_error(store, monkeypatch) -> None:
    import errno
    from pathlib import Path

    okta_dir = store / "okta-sessions"
    lock_file = okta_dir / f"{OKTA}.json.lock"
    orig_unlink = Path.unlink
    unlink_failures_remaining = [2]

    def flaky_unlink(self: Path, missing_ok: bool = False) -> None:
        if self == lock_file and unlink_failures_remaining[0] > 0:
            unlink_failures_remaining[0] -= 1
            raise OSError(errno.EIO, "simulated transient unlink EIO")
        orig_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", flaky_unlink)
    session_store.save_okta_session(
        [Cookie("sid", "unlink-retry-1", OKTA)],
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    monkeypatch.setattr(Path, "unlink", orig_unlink)
    assert unlink_failures_remaining == [0]
    assert not lock_file.exists()

    # Immediately following write succeeds cleanly without timing out.
    session_store.save_okta_session(
        [Cookie("sid", "unlink-retry-2", OKTA)],
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    saved = json.loads((okta_dir / f"{OKTA}.json").read_text(encoding="utf-8"))
    assert saved["accounts"][USERNAME.lower()]["cookies"][0]["value"] == "unlink-retry-2"


def test_self_reclaims_abandoned_own_pid_lock_after_exhausted_unlink_retries(
    store, monkeypatch
) -> None:
    import errno
    from pathlib import Path

    okta_dir = store / "okta-sessions"
    lock_file = okta_dir / f"{OKTA}.json.lock"
    orig_unlink = Path.unlink
    # 8 consecutive EIO failures on lock_file: exhausts all 6 unlock attempts of write #1
    # (stranding our live-PID lock on disk) plus 2 more failures when write #2 reclaims it!
    unlink_failures_remaining = [8]

    def flaky_unlink(self: Path, missing_ok: bool = False) -> None:
        if self == lock_file and unlink_failures_remaining[0] > 0:
            unlink_failures_remaining[0] -= 1
            raise OSError(errno.EIO, "simulated persistent unlink EIO")
        orig_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", flaky_unlink)
    session_store.save_okta_session(
        [Cookie("sid", "abandoned-1", OKTA)],
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    assert unlink_failures_remaining == [2]
    assert lock_file.exists()

    # Write #2 immediately self-reclaims our abandoned own-PID lock without timing out!
    session_store.save_okta_session(
        [Cookie("sid", "abandoned-2", OKTA)],
        username=USERNAME,
        idp_host=OKTA,
        is_default_account=True,
    )
    monkeypatch.setattr(Path, "unlink", orig_unlink)
    assert unlink_failures_remaining == [0]
    assert not lock_file.exists()
    saved = json.loads((okta_dir / f"{OKTA}.json").read_text(encoding="utf-8"))
    assert saved["accounts"][USERNAME.lower()]["cookies"][0]["value"] == "abandoned-2"
    leftovers = [p.name for p in okta_dir.iterdir() if ".lock" in p.name or ".reclaim" in p.name]
    assert leftovers == []
