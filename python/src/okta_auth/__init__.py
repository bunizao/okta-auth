"""okta-auth: sign in to SAML apps behind Okta Identity Engine over plain HTTP."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from okta_auth.core import (
        Cookie,
        GlobalProtectInterface,
        GlobalProtectResult,
        OktaSignInError,
        SignInResult,
        sign_in,
        sign_in_globalprotect,
        totp,
    )

__all__ = [
    "Cookie",
    "GlobalProtectInterface",
    "GlobalProtectResult",
    "OktaSignInError",
    "SignInResult",
    "sign_in",
    "sign_in_globalprotect",
    "totp",
]

_EXPORTS: dict[str, tuple[str, str]] = {
    "Cookie": ("okta_auth.core.cookies", "Cookie"),
    "OktaSignInError": ("okta_auth.core.errors", "OktaSignInError"),
    "GlobalProtectInterface": ("okta_auth.core.globalprotect", "GlobalProtectInterface"),
    "GlobalProtectResult": ("okta_auth.core.globalprotect", "GlobalProtectResult"),
    "sign_in_globalprotect": ("okta_auth.core.globalprotect", "sign_in_globalprotect"),
    "SignInResult": ("okta_auth.core.sign_in", "SignInResult"),
    "sign_in": ("okta_auth.core.sign_in", "sign_in"),
    "totp": ("okta_auth.core.totp", "totp"),
}


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value
