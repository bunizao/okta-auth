export interface Cookie {
  name: string;
  value: string;
  // Always the exact host that set the cookie. See CookieJar.
  domain: string;
  path: string;
  // Seconds since the epoch. Absent for session cookies.
  expires?: number;
  secure: boolean;
  httpOnly: boolean;
}

const MAX_AGE_RE = /^-?\d+$/;

// A cookie jar that is stricter than a browser on purpose: every cookie belongs
// to the exact host that set it, and the Domain attribute is ignored. A sign-in
// hops between the target site and Okta, and neither should ever see the
// other's cookies.
export class CookieJar {
  private readonly hosts = new Map<string, Map<string, Cookie>>();

  constructor(private readonly now: () => number) {}

  store(url: URL, headers: Headers): Cookie[] {
    const lines = headers.getSetCookie();
    if (!lines.length) return [];
    const now = this.now();
    const stored: Cookie[] = [];
    for (const line of lines) {
      const cookie = parseSetCookie(line, url, now);
      if (cookie) {
        this.set(cookie, now);
        if (!isExpired(cookie, now)) stored.push(cookie);
      }
    }
    return stored;
  }

  set(cookie: Cookie, now = this.now()): void {
    let cookies = this.hosts.get(cookie.domain);
    const key = `${cookie.name}\0${cookie.path}`;
    if (isExpired(cookie, now)) {
      cookies?.delete(key);
      return;
    }
    if (!cookies) {
      cookies = new Map<string, Cookie>();
      this.hosts.set(cookie.domain, cookies);
    }
    cookies.set(key, cookie);
  }

  get(host: string, name: string, path = "/"): Cookie | undefined {
    const cookie = this.hosts.get(host)?.get(`${name}\0${path}`);
    return cookie && !isExpired(cookie, this.now()) ? cookie : undefined;
  }

  list(host: string): Cookie[] {
    const cookies = this.hosts.get(host);
    if (!cookies || !cookies.size) return [];
    const now = this.now();
    const live: Cookie[] = [];
    for (const cookie of cookies.values()) {
      if (!isExpired(cookie, now)) live.push(cookie);
    }
    return live;
  }

  all(): Cookie[] {
    const now = this.now();
    const live: Cookie[] = [];
    for (const cookies of this.hosts.values()) {
      for (const cookie of cookies.values()) {
        if (!isExpired(cookie, now)) live.push(cookie);
      }
    }
    return live;
  }

  header(url: URL): string | undefined {
    const cookies = this.hosts.get(url.hostname);
    if (!cookies || !cookies.size) return undefined;
    const now = this.now();
    const pathname = url.pathname;
    const matched: Cookie[] = [];
    for (const cookie of cookies.values()) {
      if (isExpired(cookie, now)) continue;
      const p = cookie.path;
      if (pathname === p || (pathname.startsWith(p) && (p.charCodeAt(p.length - 1) === 47 || pathname.charCodeAt(p.length) === 47))) {
        matched.push(cookie);
      }
    }
    if (!matched.length) return undefined;
    if (matched.length === 1) return `${matched[0]!.name}=${matched[0]!.value}`;
    matched.sort((a, b) => b.path.length - a.path.length);
    let out = `${matched[0]!.name}=${matched[0]!.value}`;
    for (let i = 1; i < matched.length; i++) out += `; ${matched[i]!.name}=${matched[i]!.value}`;
    return out;
  }
}

function isExpired(cookie: Cookie, now: number): boolean {
  return cookie.expires !== undefined && cookie.expires * 1000 <= now;
}

export function parseSetCookie(line: string, url: URL, now: number): Cookie | undefined {
  const parts = line.split(";");
  const pair = parts[0] ?? "";
  const equals = pair.indexOf("=");
  if (equals <= 0) return undefined;

  const slash = url.pathname.lastIndexOf("/");
  const cookie: Cookie = {
    name: pair.slice(0, equals).trim(),
    value: pair.slice(equals + 1).trim(),
    domain: url.hostname,
    path: slash > 0 ? url.pathname.slice(0, slash) : "/",
    secure: false,
    httpOnly: false,
  };
  let maxAge: number | undefined;
  for (let i = 1; i < parts.length; i++) {
    const attribute = parts[i]!;
    const eq = attribute.indexOf("=");
    const key = (eq < 0 ? attribute : attribute.slice(0, eq)).trim().toLowerCase();
    const value = eq < 0 ? "" : attribute.slice(eq + 1).trim();
    if (key === "path" && value.startsWith("/")) cookie.path = value;
    else if (key === "secure") cookie.secure = true;
    else if (key === "httponly") cookie.httpOnly = true;
    else if (key === "max-age" && MAX_AGE_RE.test(value)) maxAge = Number(value);
    else if (key === "expires") {
      const time = Date.parse(value);
      if (!Number.isNaN(time)) cookie.expires = Math.floor(time / 1000);
    }
  }
  // Max-Age wins over Expires (RFC 6265 §5.3).
  if (maxAge !== undefined) cookie.expires = Math.floor(now / 1000) + maxAge;
  return cookie;
}
