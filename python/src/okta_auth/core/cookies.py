from __future__ import annotations

import builtins
import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import httpx

_MAX_AGE_RE = re.compile(r"-?[0-9]+")


@dataclass
class Cookie:
    name: str
    value: str
    # Always the exact host that set the cookie. See CookieJar.
    domain: str
    path: str = "/"
    # Seconds since the epoch. None for session cookies.
    expires: int | None = None
    secure: bool = False
    http_only: bool = False


class CookieJar:
    """A cookie jar that is stricter than a browser on purpose: every cookie belongs
    to the exact host that set it, and the Domain attribute is ignored. A sign-in
    hops between the target site and Okta, and neither should ever see the
    other's cookies."""

    def __init__(self, now: Callable[[], float]) -> None:
        self._now = now
        self._hosts: dict[str, dict[tuple[str, str], Cookie]] = {}

    def store(self, url: httpx.URL, headers: httpx.Headers) -> builtins.list[Cookie]:
        lines = headers.get_list("set-cookie")
        if not lines:
            return []
        now = self._now()
        stored: builtins.list[Cookie] = []
        for line in lines:
            cookie = parse_set_cookie(line, url, now)
            if cookie:
                self.set(cookie, now)
                stored.append(cookie)
        return stored

    def clear_host(self, host: str) -> None:
        self._hosts.pop(host, None)

    def set(self, cookie: Cookie, now: float | None = None) -> None:
        key = (cookie.name, cookie.path)
        current = self._now() if now is None else now
        if cookie.expires is not None and cookie.expires <= current:
            cookies = self._hosts.get(cookie.domain)
            if cookies is not None:
                cookies.pop(key, None)
            return
        cookies = self._hosts.setdefault(cookie.domain, {})
        cookies[key] = cookie

    def get(self, host: str, name: str, path: str = "/") -> Cookie | None:
        host_cookies = self._hosts.get(host)
        if not host_cookies:
            return None
        cookie = host_cookies.get((name, path))
        if cookie is None:
            return None
        if cookie.expires is not None and cookie.expires <= self._now():
            return None
        return cookie

    def list(self, host: str) -> builtins.list[Cookie]:
        host_cookies = self._hosts.get(host)
        if not host_cookies:
            return []
        now = self._now()
        return [c for c in host_cookies.values() if c.expires is None or c.expires > now]

    def all(self) -> builtins.list[Cookie]:
        now = self._now()
        return [
            c
            for host_cookies in self._hosts.values()
            for c in host_cookies.values()
            if c.expires is None or c.expires > now
        ]

    def header(self, url: httpx.URL) -> str | None:
        host_cookies = self._hosts.get(url.host)
        if not host_cookies:
            return None
        now = self._now()
        path = url.raw_path.partition(b"?")[0].decode("ascii")
        cookies = [
            cookie
            for cookie in host_cookies.values()
            if (cookie.expires is None or cookie.expires > now)
            and (
                path == cookie.path
                or (
                    path.startswith(cookie.path)
                    and (cookie.path.endswith("/") or path[len(cookie.path)] == "/")
                )
            )
        ]
        if not cookies:
            return None
        if len(cookies) == 1:
            c = cookies[0]
            return f"{c.name}={c.value}"
        cookies.sort(key=lambda cookie: len(cookie.path), reverse=True)
        return "; ".join(f"{cookie.name}={cookie.value}" for cookie in cookies)


def parse_set_cookie(line: str, url: httpx.URL, now: float) -> Cookie | None:
    pair, *attributes = line.split(";")
    equals = pair.find("=")
    if equals <= 0:
        return None

    path = url.raw_path.partition(b"?")[0].decode("ascii")
    cookie = Cookie(
        name=pair[:equals].strip(),
        value=pair[equals + 1 :].strip(),
        domain=url.host,
        path=path.rsplit("/", 1)[0] or "/",
    )
    max_age: int | None = None
    for attribute in attributes:
        raw_key, _, value = attribute.partition("=")
        key = raw_key.strip().lower()
        value = value.strip()
        if key == "path" and value.startswith("/"):
            cookie.path = value
        elif key == "secure":
            cookie.secure = True
        elif key == "httponly":
            cookie.http_only = True
        elif key == "max-age" and _MAX_AGE_RE.fullmatch(value):
            max_age = int(value)
        elif key == "expires":
            from email.utils import parsedate_to_datetime

            try:
                cookie.expires = math.floor(parsedate_to_datetime(value).timestamp())
            except (TypeError, ValueError):
                pass
    # Max-Age wins over Expires (RFC 6265 §5.3).
    if max_age is not None:
        cookie.expires = math.floor(now) + max_age
    return cookie
