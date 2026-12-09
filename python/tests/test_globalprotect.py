"""Ports tests/globalprotect.test.ts. Test names are the TypeScript case names in snake_case."""

from __future__ import annotations

import asyncio
import traceback
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs

import pytest

from fake_sso import (
    GP,
    GP_COOKIE,
    OKTA,
    PASSWORD,
    SAML_RESPONSE,
    STATE_TOKEN,
    TOTP_SECRET,
    USERNAME,
    FakeOptions,
    FakeSso,
    RecordedRequest,
    fake_sso,
)
from okta_auth import GlobalProtectResult, OktaSignInError, sign_in_globalprotect

NOW = datetime(2026, 11, 2, 3, 4, 5, tzinfo=timezone.utc).timestamp()


def now() -> float:
    return NOW


def setup(**fake_options: Any) -> tuple[FakeSso, Callable[..., GlobalProtectResult]]:
    fake = fake_sso(FakeOptions(now=now, **{"enrollments": ["google_otp"], **fake_options}))

    def run(**extra: Any) -> GlobalProtectResult:
        options: dict[str, Any] = {
            "server": GP,
            "username": USERNAME,
            "password": PASSWORD,
            "totp_secret": TOTP_SECRET,
            "transport": fake.transport,
            "now": now,
            **extra,
        }
        return asyncio.run(sign_in_globalprotect(**options))

    return fake, run


def prelogins(requests: list[RecordedRequest]) -> list[str]:
    return [r.url.path for r in requests if r.url.path.endswith("/prelogin.esp")]


def form(body: str) -> dict[str, str]:
    return {name: values[0] for name, values in parse_qs(body).items()}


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
        GP_COOKIE,
        SAML_RESPONSE,
        "gprequest",
        "gp-anon",
    ]:
        assert secret not in text


def test_signs_in_through_the_gateway_with_a_redirect_binding_and_returns_the_prelogin_cookie() -> (
    None
):
    fake, run = setup()
    result = run()

    assert result == GlobalProtectResult(
        interface="gateway",
        user=USERNAME,
        cookie_name="prelogin-cookie",
        cookie=GP_COOKIE,
        device_token="dt-1",
    )
    assert prelogins(fake.requests) == ["/ssl-vpn/prelogin.esp"]

    prelogin = fake.requests[0]
    assert prelogin.method == "POST"
    assert prelogin.headers.get("user-agent") == "PAN GlobalProtect"
    assert form(prelogin.body).get("clientos") == "Mac"


def test_follows_a_post_binding_to_okta_and_reads_the_result_from_an_html_comment() -> None:
    fake, run = setup(gp_binding="POST", gp_result_in="comment")
    result = run(device_token="dt-9")

    assert result.cookie == GP_COOKIE
    assert result.device_token == "dt-9"
    saml_request = next(r for r in fake.requests if r.url.host == OKTA)
    assert saml_request.method == "POST"
    assert form(saml_request.body).get("SAMLRequest") == "gprequest"
    # The SAMLRequest sits in the body here, yet the first Okta request still carries the device token.
    assert saml_request.cookies.get("DT") == "dt-9"


def test_falls_back_to_the_portal_when_the_gateway_does_not_offer_saml() -> None:
    fake, run = setup(gp_saml=["portal"])
    result = run()

    assert prelogins(fake.requests) == ["/ssl-vpn/prelogin.esp", "/global-protect/prelogin.esp"]
    assert result.interface == "portal"
    # The portal also sends prelogin-cookie, set to the literal "empty".
    assert result.cookie_name == "portal-userauthcookie"
    assert result.cookie == GP_COOKIE


def test_asks_only_the_interface_it_is_told_to() -> None:
    fake, run = setup(gp_saml=["gateway"])
    error = rejection(lambda: run(interface="portal"))

    assert error.code == "unexpected_step"
    assert prelogins(fake.requests) == ["/global-protect/prelogin.esp"]


def test_sends_nothing_to_okta_when_neither_interface_offers_saml() -> None:
    fake, run = setup(gp_saml=[])
    error = rejection(run)

    assert error.code == "unexpected_step"
    assert f"{GP}/global-protect/prelogin.esp" in str(error)
    assert not any(r.url.host == OKTA for r in fake.requests)
    expect_no_secrets(error)


def test_sends_the_password_only_to_okta_and_the_saml_response_only_to_the_acs() -> None:
    fake, run = setup()
    run()

    for request in fake.requests:
        if PASSWORD in request.body:
            assert request.url.host == OKTA
        if "SAMLResponse" in request.body:
            assert request.url.host == GP
        if request.url.host == GP:
            assert "DT" not in request.cookies


def test_skips_idx_when_okta_already_has_a_session() -> None:
    fake, run = setup(okta_session=True)
    result = run()

    assert not any(r.url.path.startswith("/idp/idx/") for r in fake.requests)
    assert result.cookie == GP_COOKIE


def test_reports_handoff_failed_when_the_acs_rejects_the_saml_response() -> None:
    _, run = setup(sp_rejects=True)
    error = rejection(run)

    assert error.code == "handoff_failed"
    assert f"{GP}/SAML20/SP/ACS" in str(error)
    expect_no_secrets(error)


def test_rejects_bad_input_before_any_request() -> None:
    fake, run = setup()
    with pytest.raises(ValueError):
        run(server="https://vpn.example.edu")
    with pytest.raises(ValueError):
        run(server="vpn.example.edu/path")
    with pytest.raises(ValueError):
        run(totp_secret="not base32!")
    assert fake.requests == []


def test_rejects_malformed_base32_before_any_request() -> None:
    fake, run = setup()
    for secret in ("A", "AAA", "AAAAAA", "MZ", "M=Y"):
        with pytest.raises(ValueError):
            run(totp_secret=secret)
    assert fake.requests == []


def test_reports_which_interface_it_asks() -> None:
    steps: list[str] = []
    _, run = setup(gp_saml=["portal"], okta_session=True)
    run(progress=steps.append)

    assert steps == [
        f"Asking the gateway at {GP} for SAML sign-in",
        f"Asking the portal at {GP} for SAML sign-in",
        f"{OKTA} already has a session",
        f"Posting the SAML response to {GP}",
    ]


def test_caches_the_winning_interface_and_reuses_okta_session_without_idx_or_credentials() -> None:
    from okta_auth.core.idx import Credentials

    fake, run = setup(gp_saml=["portal"])
    first = run()
    assert prelogins(fake.requests) == ["/ssl-vpn/prelogin.esp", "/global-protect/prelogin.esp"]
    assert [c.name for c in first.okta_session] == ["JSESSIONID", "sid"]
    assert "okta-session" not in repr(first)

    fake.requests.clear()
    cred_loads = 0

    async def load_creds() -> Credentials:
        nonlocal cred_loads
        cred_loads += 1
        return Credentials(USERNAME, PASSWORD, TOTP_SECRET)

    second = run(
        username="",
        password="",
        totp_secret=None,
        okta_session=first.okta_session,
        credentials_resolver=load_creds,
    )
    assert cred_loads == 0
    assert prelogins(fake.requests) == ["/global-protect/prelogin.esp"]
    assert not any(r.url.path.startswith("/idp/idx/") for r in fake.requests)
    assert second.cookie == GP_COOKIE


def test_races_portal_in_parallel_when_gateway_hangs_and_cancels_the_hanging_gateway() -> None:
    import time

    import httpx

    fake, run = setup(gp_saml=["portal"], okta_session=True)
    gateway_cancelled = False

    class SlowGatewayTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal gateway_cancelled
            if request.url.path == "/ssl-vpn/prelogin.esp":
                try:
                    await asyncio.sleep(10.0)
                except asyncio.CancelledError:
                    gateway_cancelled = True
                    raise
            return await fake.transport.handle_async_request(request)

    t0 = time.perf_counter()
    result = run(transport=SlowGatewayTransport(), hedge_delay=0.025)
    elapsed = time.perf_counter() - t0

    assert result.interface == "portal"
    assert result.cookie == GP_COOKIE
    assert gateway_cancelled is True
    assert elapsed < 0.5
    # Gateway was only cancelled (slow), not failed, so portal must NOT be persisted.
    assert result.persist_interface is False


def test_prefers_gateway_when_both_interfaces_offer_saml_even_if_portal_answers_slightly_faster() -> (
    None
):
    import httpx

    fake, run = setup(gp_saml=["gateway", "portal"], okta_session=True)

    class SlightlySlowerGateway(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.path == "/ssl-vpn/prelogin.esp":
                await asyncio.sleep(0.015)
            return await fake.transport.handle_async_request(request)

    result = run(transport=SlightlySlowerGateway(), hedge_delay=0.0)
    assert result.interface == "gateway"
    assert result.cookie == GP_COOKIE


def test_does_not_cache_portal_when_gateway_was_only_slow_and_scopes_cache_per_http_client() -> (
    None
):
    from okta_auth.core import globalprotect as gp_mod
    from okta_auth.core.client import make_http_client

    fake, _ = setup(gp_saml=["portal"], okta_session=True)
    gp_mod._DEFAULT_INTERFACE_CACHE.clear()

    async def run_isolated_clients() -> None:
        # Custom http_client #1 learns portal -> cached on client1 ONLY, not global default!
        async with make_http_client(fake.transport) as client1:
            r1 = await sign_in_globalprotect(
                server=GP,
                username=USERNAME,
                password=PASSWORD,
                totp_secret=TOTP_SECRET,
                http_client=client1,
                now=now,
            )
            assert r1.interface == "portal"
            assert r1.persist_interface is True
            assert GP not in gp_mod._DEFAULT_INTERFACE_CACHE

            fake.requests.clear()
            r2 = await sign_in_globalprotect(
                server=GP,
                username=USERNAME,
                password=PASSWORD,
                totp_secret=TOTP_SECRET,
                http_client=client1,
                now=now,
            )
            assert r2.interface == "portal"
            assert prelogins(fake.requests) == ["/global-protect/prelogin.esp"]

        # Distinct custom http_client #2 does NOT inherit client1's cached portal!
        fake.requests.clear()
        async with make_http_client(fake.transport) as client2:
            r3 = await sign_in_globalprotect(
                server=GP,
                username=USERNAME,
                password=PASSWORD,
                totp_secret=TOTP_SECRET,
                http_client=client2,
                now=now,
            )
            assert r3.interface == "portal"
            assert prelogins(fake.requests) == [
                "/ssl-vpn/prelogin.esp",
                "/global-protect/prelogin.esp",
            ]

    asyncio.run(run_isolated_clients())


def test_winning_probe_transfers_redirect_host_cookies_and_discards_loser() -> None:
    import base64

    import httpx

    from fake_sso import GP_APP_PATH, SAML_RESPONSE

    regional_host = "regional.vpn.example.edu"
    fake = fake_sso(FakeOptions(now=now, gp_saml=["portal"], gp_binding="POST"))

    def override(request: RecordedRequest) -> httpx.Response | None:
        if request.url.host == GP and request.url.path == "/ssl-vpn/prelogin.esp":
            return httpx.Response(
                404,
                headers={"set-cookie": "gp_loser=bad; Path=/; Secure"},
                text="not found",
            )
        if request.url.host == GP and request.url.path == "/global-protect/prelogin.esp":
            return httpx.Response(
                302,
                headers={
                    "location": f"https://{regional_host}/global-protect/prelogin.esp",
                    "set-cookie": "gp_portal=p1; Path=/; Secure",
                },
            )
        if request.url.host == regional_host and request.url.path == "/global-protect/prelogin.esp":
            saml_post = (
                f'<form method="POST" action="https://{OKTA}{GP_APP_PATH}">'
                '<input name="SAMLRequest" value="gprequest">'
                "</form>"
            )
            encoded = base64.b64encode(saml_post.encode()).decode()
            xml = (
                "<prelogin-response><status>Success</status>"
                "<saml-auth-method>POST</saml-auth-method>"
                f"<saml-request>{encoded}</saml-request></prelogin-response>"
            )
            return httpx.Response(
                200,
                headers={
                    "content-type": "application/xml",
                    "set-cookie": "gp_region=r1; Path=/; Secure",
                },
                text=xml,
            )
        if (
            request.url.host == OKTA
            and request.url.path == GP_APP_PATH
            and request.cookies.get("sid") == "okta-session"
        ):
            form = (
                f'<form method="POST" action="https://{regional_host}/SAML20/SP/ACS">'
                f'<input name="SAMLResponse" value="{SAML_RESPONSE}">'
                "</form>"
            )
            return httpx.Response(200, headers={"content-type": "text/html"}, text=form)
        if request.url.host == regional_host and request.url.path == "/SAML20/SP/ACS":
            assert request.cookies.get("gp_region") == "r1"
            assert "gp_loser" not in request.cookies
            return httpx.Response(
                200,
                headers={
                    "saml-auth-status": "1",
                    "saml-username": USERNAME,
                    "prelogin-cookie": "gp-cookie-from-regional",
                },
                text="ok",
            )
        return None

    fake.set_override(override)
    result = asyncio.run(
        sign_in_globalprotect(
            server=GP,
            username=USERNAME,
            password=PASSWORD,
            totp_secret=TOTP_SECRET,
            transport=fake.transport,
            now=now,
        )
    )
    assert result.interface == "portal"
    assert result.cookie == "gp-cookie-from-regional"
    assert all("gp_loser" not in r.cookies for r in fake.requests)
