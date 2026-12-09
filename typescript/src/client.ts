import { CookieJar, type Cookie } from "./cookies.js";
import { OktaSignInError, where } from "./errors.js";

export type Fetch = (input: string, init: RequestInit) => Promise<Response>;

export interface ViaHop {
  host: string;
  hasOktaHeader: boolean;
  setOktaCookie: boolean;
  setAnyCookie: boolean;
  isAuthEndpoint: boolean;
}

export interface Page {
  url: URL;
  status: number;
  headers: Headers;
  body: string;
  // Hosts the redirects passed through before this page, in order.
  via?: string[];
  // Per-hop signals captured during follow(), aligned with `via`.
  viaHops?: ViaHop[];
  // True if the request that produced this page actually sent at least one
  // seeded non-DT Okta session cookie matching both host and RFC 6265 path.
  sentSeededOktaCookie?: boolean;
}

const MAX_REDIRECTS = 10;
const TIMEOUT_MS = 15_000;
const USER_AGENT = "okta-auth-cli (+https://github.com/bunizao/okta-auth)";
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const OKTA_HOST_RE = /(^|\.)okta(preview|-emea)?\.com$/i;
const AUTH_ENDPOINT_RE = /\/(oauth2|sso)\//i;
const OKTA_COOKIE_NAMES = new Set(["sid", "idx", "DT"]);

// One sign-in's worth of HTTP: a host-scoped cookie jar, manual redirects, a
// timeout per request, and HTTPS only.
export class Client {
  readonly jar: CookieJar;
  // The Okta host, once known. It is the only host that gets the device token.
  idpHost: string | undefined;
  private idpConfirmed = false;
  private readonly confirmedIdpHosts = new Set<string>();
  // When a scalar `deviceToken` is passed (single-token API or pre-upgrade unmapped
  // app-host fallback), bind it strictly to the first confirmed IdP host so IdP
  // migration never sends it cross-host (even if the first IdP had its own scoped DT).
  private scalarDeviceTokenHost: string | undefined;
  private readonly dtSeededHosts = new Set<string>();
  private readonly seededOktaCookies: Cookie[] = [];
  private lastHop: ViaHop | undefined;
  // Last IdP host to which a seeded non-DT Okta session cookie was actually sent.
  seededIdpHost: string | undefined;

  get hasConfirmedIdp(): boolean {
    return this.idpConfirmed;
  }

  hasConfirmedIdpHost(host: string): boolean {
    return this.confirmedIdpHosts.has(host.toLowerCase());
  }

  ownsScalarDeviceToken(host: string): boolean {
    return this.scalarDeviceTokenHost === host.toLowerCase();
  }

  recordSeededOktaCookie(cookie: Cookie): void {
    this.jar.set(cookie);
    if (cookie.name !== "DT") {
      this.seededOktaCookies.push(cookie);
    }
  }

  private willSendSeededOktaCookie(url: URL): boolean {
    if (!this.seededOktaCookies.length) return false;
    const host = url.hostname;
    const pathname = url.pathname;
    for (const sc of this.seededOktaCookies) {
      if (sc.domain !== host) continue;
      const p = sc.path;
      if (pathname === p || (pathname.startsWith(p) && (p.charCodeAt(p.length - 1) === 47 || pathname.charCodeAt(p.length) === 47))) {
        const live = this.jar.get(host, sc.name, p);
        if (live && live.value === sc.value) return true;
      }
    }
    return false;
  }

  constructor(
    private readonly fetch: Fetch,
    now: () => number,
    private readonly deviceToken?: string,
    private readonly deviceTokens?: Record<string, string>,
    private readonly oktaHosts?: ReadonlySet<string>,
  ) {
    this.jar = new CookieJar(now);
  }

  useIdp(host: string, confirmed = true): void {
    const normalized = host.toLowerCase();
    if (!confirmed && this.idpHost) return;
    this.idpHost = host;
    if (confirmed) {
      this.idpConfirmed = true;
      this.confirmedIdpHosts.add(normalized);
      // Always consume/bind the scalar fallback on the VERY FIRST confirmed IdP
      // host — even when that host already has its own scoped `deviceTokens[A]` —
      // so an `A -> B` redirect where `B` has no scoped token NEVER leaks the
      // legacy app-host device token onto `B`.
      if (this.scalarDeviceTokenHost === undefined) {
        this.scalarDeviceTokenHost = normalized;
      }
    }
    if (this.dtSeededHosts.has(normalized)) return;

    // Prefer exact host-keyed token from `deviceTokens`. Fall back to scalar
    // `deviceToken` ONLY on the first confirmed IdP host (`scalarDeviceTokenHost`).
    let token: string | undefined = this.deviceTokens?.[normalized];
    if (token === undefined && this.deviceToken && confirmed && this.scalarDeviceTokenHost === normalized) {
      token = this.deviceToken;
    }
    if (token !== undefined || confirmed) {
      this.dtSeededHosts.add(normalized);
    }
    if (token && !this.jar.list(host).some((c) => c.name === "DT")) {
      this.jar.set({
        name: "DT",
        value: token,
        domain: host,
        path: "/",
        secure: true,
        httpOnly: true,
      });
    }
  }

  async send(url: URL, init: RequestInit = {}, skipRedirectBody = false): Promise<Page> {
    if (url.protocol !== "https:") {
      throw new OktaSignInError("unexpected_step", `refusing a plain-HTTP request to ${where(url)}`);
    }
    // The service provider hands its AuthnRequest to the identity provider, so
    // the host that receives SAMLRequest (or matches a saved Okta session / Okta
    // domain) is Okta. Knowing that before the first request lets Okta see DT
    // from the start and tracks cross-IdP hops cleanly without ever treating a
    // pre-upgrade app hostname in `deviceTokens` as an IdP.
    if (
      url.searchParams.has("SAMLRequest") ||
      this.oktaHosts?.has(url.hostname) ||
      this.confirmedIdpHosts.has(url.hostname.toLowerCase()) ||
      OKTA_HOST_RE.test(url.hostname)
    ) {
      this.useIdp(url.hostname, true);
    }

    const headers = new Headers(init.headers);
    if (!headers.has("user-agent")) headers.set("user-agent", USER_AGENT);
    const sentSeededOktaCookie = this.willSendSeededOktaCookie(url);
    if (sentSeededOktaCookie) this.seededIdpHost = url.hostname;
    const cookie = this.jar.header(url);
    if (cookie) headers.set("cookie", cookie);

    try {
      const timeout = AbortSignal.timeout(TIMEOUT_MS);
      const signal = init.signal ? AbortSignal.any([init.signal, timeout]) : timeout;
      const response = await this.fetch(url.href, {
        ...init,
        headers,
        redirect: "manual",
        signal,
      });
      const stored = this.jar.store(url, response.headers);
      const hasOktaHeader = Boolean(response.headers.get("x-okta-request-id"));
      if (hasOktaHeader) this.useIdp(url.hostname, true);
      const nonEmpty = stored.filter((c) => c.value.length > 0);
      this.lastHop = {
        host: url.hostname,
        hasOktaHeader,
        setOktaCookie: nonEmpty.some((c) => OKTA_COOKIE_NAMES.has(c.name)),
        setAnyCookie: nonEmpty.length > 0,
        isAuthEndpoint: url.searchParams.has("SAMLRequest") || AUTH_ENDPOINT_RE.test(url.pathname),
      };
      let body = "";
      if (skipRedirectBody && REDIRECT_STATUSES.has(response.status) && Boolean(response.headers.get("location"))) {
        // Redirect bodies are never read; cancel without awaiting so cloned/teed streams never deadlock.
        void response.body?.cancel().catch(() => {});
      } else {
        // fetch resolves at the headers; the body can still time out or disconnect.
        body = await response.text();
      }
      return { url, status: response.status, headers: response.headers, body, sentSeededOktaCookie };
    } catch (error) {
      if (init.signal?.aborted) throw error;
      const reason = error instanceof Error && error.name === "TimeoutError" ? "timed out" : "failed";
      throw new OktaSignInError("network", `request to ${where(url)} ${reason}`);
    }
  }

  // Preserve POSTs on same-origin 307/308 redirects, but never replay a SAML
  // response to a different origin. Ordinary form redirects switch to GET.
  async follow(url: URL, init?: RequestInit): Promise<Page> {
    const via: string[] = [];
    const viaHops: ViaHop[] = [];
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const response = await this.send(url, init, true);
      const hopInfo = this.lastHop ?? {
        host: url.hostname,
        hasOktaHeader: Boolean(response.headers.get("x-okta-request-id")),
        setOktaCookie: false,
        setAnyCookie: false,
        isAuthEndpoint: url.searchParams.has("SAMLRequest") || AUTH_ENDPOINT_RE.test(url.pathname),
      };
      const location = response.headers.get("location");
      if (REDIRECT_STATUSES.has(response.status) && location) {
        const next = new URL(location, url);
        const preserve = response.status === 307 || response.status === 308;
        const method = (init?.method ?? "GET").toUpperCase();
        if (preserve && next.origin !== url.origin && method !== "GET" && method !== "HEAD") {
          throw new OktaSignInError("unexpected_step", `refusing to replay a form to another origin (${where(next)})`);
        }
        via.push(url.hostname);
        viaHops.push(hopInfo);
        url = next;
        if (!preserve) init = init?.signal ? { signal: init.signal } : undefined;
        continue;
      }
      return { ...response, via, viaHops };
    }
    throw new OktaSignInError("unexpected_step", `more than ${MAX_REDIRECTS} redirects, last at ${where(url)}`);
  }
}
