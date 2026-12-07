from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import httpx

# Codes, as in the TypeScript reference:
#   credentials_rejected  Okta refused the username or password. Never retry
#                         automatically: each attempt counts towards Okta's lockout limit.
#   passcode_rejected     Okta refused the one-time code (wrong secret, clock skew, or a reused code).
#   mfa_unsupported       Okta wants an authenticator this package can't answer (push, SMS, email...).
#   unexpected_step       Okta asked for something this package doesn't know how to answer.
#   handoff_failed        Okta signed in, but the target site is still not signed in afterwards.
#   network               The request timed out or never got an answer.
#   http_<n>              A server answered with HTTP status <n>.


class OktaSignInError(Exception):
    """A sign-in failure with a stable `code`.

    Messages name hosts, paths, IDX form names and Okta i18n keys only. They never
    carry passwords, one-time codes, the TOTP secret, state tokens or cookie values.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        # Okta's DT cookie when the failed sign-in got that far, so the next attempt
        # still looks like the same device. str() and repr() leave it out.
        self.device_token: str | None = None
        # The Okta IdP host reached before failure, for keying device tokens.
        self.idp_host: str | None = None
        # True when Okta definitively rejected a seeded `okta_session` before IDX
        # credentials were submitted (e.g. HTTP 401/403), signaling callers to
        # evict that cached IdP session so the next attempt can recover cleanly.
        self.okta_session_rejected: bool = False


def where(url: httpx.URL) -> str:
    """Host and path only: query strings carry SAMLRequest, state tokens and the like."""
    return f"{url.host}{url.path}"
