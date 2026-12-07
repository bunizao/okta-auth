"""Ports tests/sign-in.test.ts. Test names are the TypeScript case names in snake_case."""

from __future__ import annotations

import asyncio
import json
import logging
import traceback
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from fake_sso import (
    OKTA,
    ONTRACK,
    ONTRACK_APP,
    ONTRACK_AUTH_TOKEN,
    ONTRACK_LANDING,
    PASSWORD,
    SP,
    STATE_TOKEN,
    TARGET,
    TOTP_SECRET,
    USERNAME,
    FakeOptions,
    FakeSso,
    RecordedRequest,
    fake_sso,
    idx_json,
)
from okta_auth import OktaSignInError, SignInResult, sign_in, totp

NOW = datetime(2026, 11, 2, 3, 4, 5, tzinfo=timezone.utc).timestamp()


def now() -> float:
    return NOW


def setup(
    fake_options: dict[str, Any] | None = None, **sign_in_options: Any
) -> tuple[FakeSso, Callable[..., SignInResult]]:
    fake = fake_sso(FakeOptions(now=now, **(fake_options or {})))

    def run(**extra: Any) -> SignInResult:
        options: dict[str, Any] = {
            "url": TARGET,
            "username": USERNAME,
            "password": PASSWORD,
            "totp_secret": TOTP_SECRET,
            "transport": fake.transport,
            "now": now,
            **sign_in_options,
            **extra,
        }
        return asyncio.run(sign_in(**options))

    return fake, run


def idx_calls(requests: list[RecordedRequest]) -> list[RecordedRequest]:
    return [request for request in requests if request.url.path.startswith("/idp/idx/")]


def rejection(run: Callable[[], object]) -> OktaSignInError:
    with pytest.raises(OktaSignInError) as info:
        run()
    return info.value


def expect_no_secrets(error: BaseException) -> None:
    text = f"{error} {''.join(traceback.format_exception(error))}"
    for secret in [
        PASSWORD,
        TOTP_SECRET,
        STATE_TOKEN,
        "02.id.abc",
        "ssp-1",
        "j-1",
        "dt-1",
        "SAMLRequest=request",
        ONTRACK_AUTH_TOKEN,
        "okta-session",
    ]:
        assert secret not in text


def test_signs_in_identifier_first_password_then_google_otp_over_push_then_saml() -> None:
    fake, run = setup()
    result = run()

    assert [(c.name, c.value, c.domain) for c in result.cookies] == [
        ("MoodleSession", "authed", SP),
        ("MDL_SSP_SessID", "ssp-1", SP),
    ]
    assert result.device_token == "dt-1"

    steps = [(request.url.path, json.loads(request.body)) for request in idx_calls(fake.requests)]
    assert [path for path, _ in steps] == [
        "/idp/idx/introspect",
        "/idp/idx/identify",
        "/idp/idx/challenge/answer",
        "/idp/idx/challenge",
        "/idp/idx/challenge/answer",
    ]
    # Identifier first: the identify form had no credentials field, so none went.
    assert steps[1][1] == {"identifier": USERNAME, "stateHandle": STATE_TOKEN}
    assert steps[2][1] == {"credentials": {"passcode": PASSWORD}, "stateHandle": STATE_TOKEN}
    # Okta Verify (push only) was listed first; Google Authenticator was chosen.
    assert steps[3][1] == {
        "authenticator": {"id": "aut-google", "methodType": "otp"},
        "stateHandle": STATE_TOKEN,
    }
    passcode = steps[4][1]["credentials"]["passcode"]
    assert len(passcode) == 6 and passcode.isdigit()


def test_sends_the_password_with_the_identifier_when_the_identify_form_asks_for_it() -> None:
    fake, run = setup({"password_on_identify": True, "enrollments": ["google_otp"]})
    run()

    identify = next(r for r in idx_calls(fake.requests) if r.url.path == "/idp/idx/identify")
    assert json.loads(identify.body) == {
        "identifier": USERNAME,
        "credentials": {"passcode": PASSWORD},
        "stateHandle": STATE_TOKEN,
    }


def test_answers_okta_verify_with_a_totp_code_in_the_field_okta_names() -> None:
    fake, run = setup({"enrollments": ["okta_verify"]})
    run()

    select, answer = idx_calls(fake.requests)[-2:]
    assert json.loads(select.body)["authenticator"] == {"id": "aut-verify", "methodType": "totp"}
    code = json.loads(answer.body)["credentials"]["totp"]
    assert len(code) == 6 and code.isdigit()


def test_switches_away_from_a_pre_selected_okta_verify_to_google_authenticator() -> None:
    fake, run = setup({"enrollments": ["okta_verify", "google_otp"], "preselect": "okta_verify"})
    run()

    select, answer = idx_calls(fake.requests)[-2:]
    assert select.url.path == "/idp/idx/challenge"
    assert json.loads(select.body)["authenticator"] == {"id": "aut-google", "methodType": "otp"}
    code = json.loads(answer.body)["credentials"]["passcode"]
    assert len(code) == 6 and code.isdigit()


def test_answers_a_pre_selected_google_authenticator_challenge_directly() -> None:
    fake, run = setup({"enrollments": ["okta_verify", "google_otp"], "preselect": "google_otp"})
    run()

    assert not any(r.url.path == "/idp/idx/challenge" for r in idx_calls(fake.requests))


def test_answers_totp_with_a_code_from_totpcode_instead_of_the_secret() -> None:
    asked: list[float] = []

    async def totp_code() -> str:
        asked.append(now())
        return totp(TOTP_SECRET, now())

    fake, run = setup()
    result = run(totp_secret=None, totp_code=totp_code)

    assert len(asked) == 1
    assert next(c.value for c in result.cookies if c.name == "MoodleSession") == "authed"
    assert not any(TOTP_SECRET in r.body for r in fake.requests)


def test_never_asks_totpcode_when_okta_already_has_a_session() -> None:
    asked = 0

    async def totp_code() -> str:
        nonlocal asked
        asked += 1
        return str(asked)

    _, run = setup({"okta_session": True})
    run(totp_code=totp_code)

    assert asked == 0


def test_round_trips_the_device_token_so_okta_sees_the_same_device() -> None:
    fake, run = setup()
    first = run()
    assert first.device_token == "dt-1"

    fake.requests.clear()
    second = run(device_token=first.device_token)
    assert second.device_token == "dt-1"

    # The very first request to Okta already carries it.
    okta_requests = [r for r in fake.requests if r.url.host == OKTA]
    assert "SAMLRequest" in okta_requests[0].url.params
    assert okta_requests[0].cookies.get("DT") == "dt-1"
    assert all(r.cookies.get("DT") == "dt-1" for r in okta_requests)


def test_never_sends_one_host_s_cookies_to_another_host() -> None:
    fake, run = setup()
    result = run()

    okta_cookies = {"DT", "JSESSIONID", "sid"}
    sp_cookies = {"MoodleSession", "MDL_SSP_SessID"}
    for request in fake.requests:
        names = set(request.cookies)
        if request.url.host == OKTA:
            assert not names & sp_cookies
        if request.url.host == SP:
            assert not names & okta_cookies
    assert all(cookie.domain == SP for cookie in result.cookies)


def test_stops_after_one_wrong_password_with_credentials_rejected() -> None:
    fake, run = setup(password="wrong password")
    error = rejection(run)

    assert error.code == "credentials_rejected"
    assert "incorrectPassword" in str(error)
    attempts = [r for r in idx_calls(fake.requests) if r.url.path == "/idp/idx/challenge/answer"]
    assert len(attempts) == 1
    assert not any(r.url.path == "/login/token/redirect" for r in fake.requests)
    expect_no_secrets(error)


def test_keeps_oktas_device_token_on_a_failed_sign_in_without_printing_it() -> None:
    _, run = setup(password="wrong password")
    error = rejection(run)

    assert error.device_token == "dt-1"
    assert "dt-1" not in f"{error} {error!r}"


def test_reports_a_wrong_one_time_code_as_passcode_rejected() -> None:
    _, run = setup({"totp_secret": "KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ"})
    error = rejection(run)

    assert error.code == "passcode_rejected"
    assert "api.authn.otp.invalid" in str(error)
    expect_no_secrets(error)


def test_refuses_push_only_enrollment_with_mfa_unsupported() -> None:
    fake, run = setup({"enrollments": ["okta_verify_push"]})
    error = rejection(run)

    assert error.code == "mfa_unsupported"
    assert "okta_verify (push)" in str(error)
    assert not any(r.url.path == "/idp/idx/challenge" for r in idx_calls(fake.requests))


def test_skips_idx_when_okta_already_has_a_session() -> None:
    fake, run = setup({"okta_session": True})
    result = run()

    assert idx_calls(fake.requests) == []
    assert next(c.value for c in result.cookies if c.name == "MoodleSession") == "authed"


def test_returns_where_the_saml_post_landed() -> None:
    _, run = setup()
    assert run().landing_url == f"https://{SP}/my/"


def test_starts_at_an_okta_app_link_and_returns_the_app_s_landing_url_and_cookies() -> None:
    fake, run = setup()
    result = run(url=ONTRACK_APP)

    assert result.landing_url == ONTRACK_LANDING
    assert [(c.name, c.domain) for c in result.cookies] == [("doubtfire", ONTRACK)]
    assert len(idx_calls(fake.requests)) == 5
    assert not any(r.url.host == SP for r in fake.requests)


def test_sends_the_device_token_to_okta_on_an_okta_app_link() -> None:
    fake, run = setup()
    run(url=ONTRACK_APP, device_token="dt-known")

    assert all(r.cookies.get("DT") == "dt-known" for r in idx_calls(fake.requests))
    assert all("DT" not in r.cookies for r in fake.requests if r.url.host == ONTRACK)


def test_reports_handoff_failed_when_the_app_behind_an_okta_app_link_refuses_the_saml_post() -> (
    None
):
    _, run = setup({"sp_rejects": True})
    error = rejection(lambda: run(url=ONTRACK_APP))

    assert error.code == "handoff_failed"
    assert ONTRACK in str(error)
    expect_no_secrets(error)


def test_returns_okta_s_session_cookies_without_the_device_token() -> None:
    _, run = setup()
    result = run()

    assert [(c.name, c.domain) for c in result.okta_session] == [
        ("JSESSIONID", OKTA),
        ("sid", OKTA),
    ]


def test_reuses_an_okta_session_to_sign_in_to_a_second_app_without_mfa() -> None:
    fake, run = setup()
    first = run()
    answered = len(idx_calls(fake.requests))
    second = run(url=ONTRACK_APP, okta_session=first.okta_session)

    assert len(idx_calls(fake.requests)) == answered
    assert second.landing_url == ONTRACK_LANDING
    # Okta answered with the SAML form straight away; it is still Okta's page,
    # so the app's cookies come back, not Okta's.
    assert [(c.name, c.domain) for c in second.cookies] == [("doubtfire", ONTRACK)]
    assert [c.name for c in second.okta_session] == ["JSESSIONID", "sid"]
    assert [r for r in fake.requests if r.url.host != OKTA and "sid" in r.cookies] == []


def test_reports_handoff_failed_when_the_service_provider_rejects_the_saml_response() -> None:
    _, run = setup({"sp_rejects": True})
    error = rejection(run)

    assert error.code == "handoff_failed"
    assert OKTA in str(error)
    expect_no_secrets(error)


def test_gives_up_after_eight_idx_steps() -> None:
    fake, run = setup()
    skip = {
        "name": "skip",
        "href": f"https://{OKTA}/idp/idx/skip",
        "value": [{"name": "stateHandle", "value": STATE_TOKEN}],
    }
    fake.set_override(
        lambda request: (
            idx_json({"stateHandle": STATE_TOKEN, "remediation": {"value": [skip]}})
            if request.url.path in ("/idp/idx/introspect", "/idp/idx/skip")
            else None
        )
    )
    error = rejection(run)

    assert error.code == "unexpected_step"
    assert len([r for r in idx_calls(fake.requests) if r.url.path == "/idp/idx/skip"]) == 8


def test_names_unknown_remediation_forms_without_their_values() -> None:
    fake, run = setup()
    unknown = {
        "name": "enroll-profile",
        "href": "x",
        "value": [{"name": "stateHandle", "value": STATE_TOKEN}],
    }
    fake.set_override(
        lambda request: (
            idx_json({"stateHandle": STATE_TOKEN, "remediation": {"value": [unknown]}})
            if request.url.path == "/idp/idx/introspect"
            else None
        )
    )
    error = rejection(run)

    assert error.code == "unexpected_step"
    assert "enroll-profile" in str(error)
    expect_no_secrets(error)


def test_maps_http_failures_to_http_n_and_timeouts_to_network() -> None:
    down, run_down = setup()
    down.set_override(
        lambda request: httpx.Response(503, text="busy") if request.url.host == OKTA else None
    )
    assert rejection(run_down).code == "http_503"

    slow, run_slow = setup()

    def time_out(request: RecordedRequest) -> httpx.Response | None:
        if request.url.host == OKTA:
            # httpx's message carries the full URL, query string included.
            raise httpx.ReadTimeout(f"timed out reading {request.url}")
        return None

    slow.set_override(time_out)
    error = rejection(run_slow)
    assert error.code == "network"
    assert "timed out" in str(error)
    expect_no_secrets(error)


def test_rejects_bad_input_before_any_request() -> None:
    fake, run = setup()
    with pytest.raises(ValueError):
        run(url="http://learning.example.edu/")
    with pytest.raises(ValueError):
        run(totp_secret="not base32!")
    assert fake.requests == []


def test_rejects_malformed_base32_before_any_request() -> None:
    fake, run = setup()
    for secret in ("A", "AAA", "AAAAAA", "MZ", "M=Y"):
        with pytest.raises(ValueError):
            run(totp_secret=secret)
    assert fake.requests == []


def test_rejects_a_same_host_login_page_after_the_saml_post() -> None:
    _, run = setup({"sp_rejects": True, "sp_login_page": True})
    assert rejection(run).code == "handoff_failed"


def test_rejects_an_unfinished_redirect_after_the_saml_post() -> None:
    fake, run = setup()
    fake.set_override(
        lambda request: (
            httpx.Response(302)
            if str(request.url) == TARGET and request.cookies.get("MoodleSession") == "authed"
            else None
        )
    )
    assert rejection(run).code == "handoff_failed"


def test_preserves_saml_posts_across_same_origin_307_and_308_redirects() -> None:
    for status in (307, 308):
        fake, run = setup({"acs_redirect": status})
        result = run()
        assert next(c.value for c in result.cookies if c.name == "MoodleSession") == "authed"
        acs = next(r for r in fake.requests if r.url.path == "/canonical-acs")
        assert acs.method == "POST"
        assert "SAMLResponse" in parse_qs(acs.body)
        assert acs.headers.get("content-type") == "application/x-www-form-urlencoded"
        assert acs.cookies.get("acs-route") == "canonical"


@pytest.mark.parametrize("status", [307, 308])
def test_refuses_to_replay_saml_posts_across_origins(status: int) -> None:
    fake, run = setup()
    fake.set_override(
        lambda request: (
            httpx.Response(status, headers={"location": f"https://{SP}:8443/acs?token=private"})
            if "saml2-acs.php" in request.url.path
            else None
        )
    )
    error = rejection(run)
    assert error.code == "unexpected_step"
    assert "private" not in str(error)
    assert not any(r.url.port == 8443 for r in fake.requests)


@pytest.mark.parametrize("path", ["/login/index.php", "/idp/idx/introspect"])
@pytest.mark.parametrize("error_type", [httpx.ReadError, httpx.ReadTimeout])
def test_maps_interrupted_page_and_idx_response_bodies_to_network(
    path: str, error_type: type[httpx.HTTPError]
) -> None:
    class BrokenBody(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"partial body"
            raise error_type(f"{PASSWORD} {STATE_TOKEN}")

    fake, run = setup()
    fake.set_override(
        lambda request: (
            httpx.Response(200, stream=BrokenBody()) if request.url.path == path else None
        )
    )
    error = rejection(run)
    assert error.code == "network"
    expect_no_secrets(error)
    assert len([r for r in fake.requests if r.url.path == path]) == 1


@pytest.mark.parametrize("body", ["not json", "null", "[]", '"text"'])
def test_reports_invalid_successful_idx_responses_as_unexpected_step(body: str) -> None:
    fake, run = setup()
    fake.set_override(
        lambda request: (
            httpx.Response(200, text=body) if request.url.path == "/idp/idx/introspect" else None
        )
    )
    assert rejection(run).code == "unexpected_step"


def test_keeps_request_urls_out_of_logs_even_at_debug(caplog: pytest.LogCaptureFixture) -> None:
    # Python only: httpx logs full URLs (stateToken, SAMLRequest) at INFO.
    caplog.set_level(logging.DEBUG)
    _, run = setup()
    run()

    for secret in [PASSWORD, TOTP_SECRET, STATE_TOKEN, "stateToken=", "SAMLRequest="]:
        assert secret not in caplog.text


def test_reports_each_step_by_host_without_secrets() -> None:
    steps: list[str] = []
    _, run = setup()
    run(progress=steps.append)

    assert steps == [
        f"Opening {SP}",
        f"Signing in at {OKTA}",
        "Sending the username",
        "Sending the password",
        "Choosing the TOTP authenticator",
        "Sending a TOTP code",
        f"Posting the SAML response to {SP}",
        f"Checking that {SP} is signed in",
    ]
    for secret in [USERNAME, PASSWORD, TOTP_SECRET, STATE_TOKEN, "?"]:
        assert not any(secret in step for step in steps)


def test_always_verifies_original_target_after_acs_and_rejects_callback_scoped_cookie() -> None:
    my_url = f"https://{SP}/my/"
    fake, run = setup()
    result = run(url=my_url)
    assert result.idp_host == OKTA
    # Initial GET + ACS landing redirect + explicit post-ACS verification GET on target.
    assert len([r for r in fake.requests if str(r.url) == my_url]) == 3

    # Callback returning 200 with a callback-scoped cookie that fails on target must be rejected.
    cb_url = f"https://{SP}/app/callback"
    fake2, run2 = setup()

    def callback_scoped(request: RecordedRequest) -> httpx.Response | None:
        if (
            request.method == "POST"
            and request.url.host == SP
            and "saml2-acs.php" in request.url.path
        ):
            return httpx.Response(302, headers={"location": cb_url})
        if request.method == "GET" and str(request.url) == cb_url:
            return httpx.Response(
                200,
                text="<html><body>Callback OK</body></html>",
                headers={"set-cookie": "cb_only=1; Path=/app/callback; Secure; HttpOnly"},
            )
        if request.method == "GET" and str(request.url) == my_url:
            if request.cookies.get("MoodleSession") == "authed":
                return httpx.Response(200, text="<html><body>Dashboard</body></html>")
            return httpx.Response(
                302,
                headers={
                    "location": f"https://{OKTA}/app/example_moodle/exk1/sso/saml?SAMLRequest=abc"
                },
            )
        return None

    fake2.set_override(callback_scoped)
    assert rejection(lambda: run2(url=my_url)).code == "handoff_failed"


def test_client_rejects_unisolated_httpx_async_client_and_enforces_manual_redirects() -> None:
    import time

    from okta_auth.core.client import Client, make_http_client

    async def run_checks() -> None:
        # Arbitrary httpx.AsyncClient (which has its own cookie jar / redirect settings) is rejected.
        async with httpx.AsyncClient(follow_redirects=True) as raw_client:
            with pytest.raises(ValueError, match="make_http_client"):
                Client(None, time.time, http_client=raw_client)

        # Even if a make_http_client() instance has follow_redirects flipped to True,
        # Client.send() explicitly passes follow_redirects=False so every hop stays controlled.
        seen_urls: list[str] = []

        def redirect_handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            if request.url.path == "/start":
                return httpx.Response(
                    302,
                    headers={
                        "location": "https://other.example.edu/next",
                        "set-cookie": "hop=1; Path=/; Secure",
                    },
                )
            return httpx.Response(200, text="ok")

        async with make_http_client(httpx.MockTransport(redirect_handler)) as isolated:
            isolated.follow_redirects = True
            async with Client(None, time.time, http_client=isolated) as client:
                response = await client.send(httpx.URL("https://start.example.edu/start"))
                assert response.status_code == 302
                assert seen_urls == ["https://start.example.edu/start"]
                # httpx's own cookie jar remains completely empty.
                assert len(isolated.cookies) == 0

    asyncio.run(run_checks())


def test_core_reexports_sign_in_and_totp_functions_even_after_submodule_imports() -> None:
    import importlib

    import okta_auth.core as core_pkg

    importlib.import_module("okta_auth.core.sign_in")
    importlib.import_module("okta_auth.core.totp")

    from okta_auth.core import sign_in as exported_sign_in
    from okta_auth.core import totp as exported_totp

    assert callable(exported_sign_in)
    assert callable(exported_totp)
    assert core_pkg.sign_in is exported_sign_in
    assert core_pkg.totp is exported_totp


def test_does_not_skip_post_acs_verification_when_only_pre_auth_cookies_exist() -> None:
    my_url = f"https://{SP}/my/"
    fake, run = setup()

    def override(request: RecordedRequest) -> httpx.Response | None:
        if (
            request.method == "POST"
            and request.url.host == SP
            and "saml2-acs.php" in request.url.path
        ):
            # Redirects back to /my/ WITHOUT setting a new authenticated cookie.
            return httpx.Response(302, headers={"location": my_url})
        if (
            request.method == "GET"
            and str(request.url) == my_url
            and any(r.method == "POST" and r.url.host == SP for r in fake.requests)
        ):
            gets = len([r for r in fake.requests if r.method == "GET" and str(r.url) == my_url])
            if gets == 2:
                return httpx.Response(200, text="<p>Completing sign-in...</p>")
        return None

    fake.set_override(override)
    assert rejection(lambda: run(url=my_url)).code == "handoff_failed"


def test_does_not_skip_post_acs_verification_on_interstitial_path_even_with_new_cookie() -> None:
    my_url = f"https://{SP}/my/"
    fake, run = setup()
    fake.set_override(
        lambda request: (
            httpx.Response(
                200,
                text="<p>Continue</p>",
                headers={"set-cookie": "interstitial=1; Path=/; Secure; HttpOnly"},
            )
            if request.method == "POST"
            and request.url.host == SP
            and "saml2-acs.php" in request.url.path
            else None
        )
    )
    assert rejection(lambda: run(url=my_url)).code == "handoff_failed"


def test_does_not_mistake_cdn_redirect_bounce_for_signed_in_okta_bounce() -> None:
    fake, run = setup()
    bounced = False

    def override(request: RecordedRequest) -> httpx.Response | None:
        nonlocal bounced
        if request.url.host == SP and not bounced:
            bounced = True
            return httpx.Response(302, headers={"location": "https://cdn.example.edu/bounce"})
        if request.url.host == "cdn.example.edu":
            return httpx.Response(302, headers={"location": TARGET})
        if request.url.host == SP and bounced:
            return httpx.Response(
                200,
                text="<p>Public page</p>",
                headers={"set-cookie": "anon=1; Path=/; Secure; HttpOnly"},
            )
        return None

    fake.set_override(override)
    error = rejection(run)
    assert error.code == "unexpected_step"
    assert not any(r.url.host == OKTA for r in fake.requests)


def test_defers_lazy_credentials_resolution_when_okta_already_has_a_session() -> None:
    from okta_auth.core.idx import Credentials

    resolved = 0

    async def load_creds() -> Credentials:
        nonlocal resolved
        resolved += 1
        return Credentials(USERNAME, PASSWORD, TOTP_SECRET)

    _, run = setup({"okta_session": True})
    result = run(username="", password="", totp_secret=None, credentials_resolver=load_creds)
    assert resolved == 0
    assert next(c.value for c in result.cookies if c.name == "MoodleSession") == "authed"


def test_calls_lazy_credentials_resolution_when_okta_requires_idx_authentication() -> None:
    from okta_auth.core.idx import Credentials

    resolved = 0

    async def load_creds() -> Credentials:
        nonlocal resolved
        resolved += 1
        return Credentials(USERNAME, PASSWORD, TOTP_SECRET)

    _, run = setup()
    result = run(username="", password="", totp_secret=None, credentials_resolver=load_creds)
    assert resolved == 1
    assert next(c.value for c in result.cookies if c.name == "MoodleSession") == "authed"


def test_follow_handles_empty_location_header_on_302_without_response_not_read() -> None:
    import time

    from okta_auth.core.client import Client

    def empty_location(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": ""}, text="empty location body")

    async def run_follow():
        async with Client(httpx.MockTransport(empty_location), time.time) as client:
            return await client.follow(httpx.URL("https://sp.example.edu/start"))

    page = asyncio.run(run_follow())
    assert page.status == 302
    assert page.body == "empty location body"
