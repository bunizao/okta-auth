import { Client, type Fetch, type Page, type ViaHop } from "./client.js";
import type { Cookie } from "./cookies.js";
import { OktaSignInError, where } from "./errors.js";
import { isLoginPage, readSamlForm, readStateToken } from "./html.js";
import { errorKeys, nextStep, type Credentials, type IdxState, type IdxStep, type Sends } from "./idx.js";
import { base32Decode } from "./totp.js";

export type CredentialsProvider = Credentials | (() => Promise<Credentials>);

export interface SignInOptions {
  // A page on the target site that sends signed-out visitors to Okta,
  // e.g. https://learning.monash.edu/login/index.php. Or an Okta app link,
  // e.g. https://example.okta.com/app/example/exk1/sso/saml, for an app whose
  // sign-in starts at Okta (IdP-initiated SAML).
  url: string;
  username?: string;
  password?: string;
  // Base32 secret of a Google Authenticator (or Okta Verify TOTP) enrollment.
  totpSecret?: string;
  // Returns the current TOTP code, called only when Okta asks for one. Use it
  // instead of totpSecret when a password manager holds the secret and hands
  // out codes (1Password: `op read "op://…?attribute=otp"`). Wins over totpSecret.
  totpCode?: () => Promise<string>;
  // Lazily resolves credentials only if Okta asks for IDX authentication (skipped
  // completely when `oktaSession` already signs in).
  credentials?: () => Promise<Credentials>;
  // The `deviceToken` from an earlier sign-in. Okta keys "new device" checks
  // and sign-on emails to it.
  deviceToken?: string;
  // Additional device tokens keyed by Okta IdP host, so an app redirecting to
  // a known Okta org still sends that org's DT cookie on the first request.
  deviceTokens?: Record<string, string>;
  // `oktaSession` from an earlier result. While that session lasts, Okta skips
  // the password and one-time code. Each cookie only goes to its own host.
  oktaSession?: Cookie[];
  fetch?: Fetch;
  // Milliseconds since the epoch. Drives TOTP codes and cookie expiry.
  now?: () => number;
  // Called with a short message before each step.
  onProgress?: Progress;
}

// Reports what sign-in is doing, for people watching a terminal. Messages name
// hosts and steps, never credentials, tokens or URLs with query strings.
export type Progress = (message: string) => void;

export interface SignInResult {
  // Cookies the target site set, and only those. For an Okta app link, the
  // cookies of the site the SAML post landed on.
  cookies: Cookie[];
  // Okta's DT cookie. Store it and pass it back next time.
  deviceToken: string | undefined;
  // Where the SAML post landed, redirects followed. It can carry one-time
  // tokens (OnTrack's authToken): read it, never log it.
  landingUrl: string;
  // Okta's session cookies, without DT. Pass them back as `oktaSession` to sign
  // in to another app without answering MFA again.
  oktaSession: Cookie[];
  // The Okta IdP host used for sign-in, even if `oktaSession` is empty.
  idpHost?: string;
  // The IdP host that actually received a seeded Okta session cookie (non-enumerable),
  // used to preserve account attribution across `app -> A -> B -> app` bounces.
  readonly sourceIdpHost?: string;
}

const MAX_IDX_STEPS = 8;
const IDX_CONTENT_TYPE = "application/ion+json; okta-version=1.0.0";

// Signs in to a SAML service provider through Okta Identity Engine with plain
// HTTP: no browser. Throws OktaSignInError; see its codes for what's retryable.
export async function signIn(options: SignInOptions): Promise<SignInResult> {
  const target = new URL(options.url);
  if (target.protocol !== "https:") throw new TypeError("url must be https");
  // Fail on a malformed secret before anything reaches Okta.
  if (options.totpSecret !== undefined) base32Decode(options.totpSecret);

  const now = options.now ?? Date.now;
  const oktaHosts = new Set<string>();
  for (const cookie of options.oktaSession ?? []) oktaHosts.add(cookie.domain);
  const client = new Client(
    options.fetch ?? ((input, init) => fetch(input, init)),
    now,
    options.deviceToken,
    options.deviceTokens,
    oktaHosts.size ? oktaHosts : undefined,
  );
  seedOktaSession(client, options.oktaSession, oktaHosts, target.hostname);
  return keepingDeviceToken(
    client,
    options.deviceToken,
    () => signInWith(client, target, options, oktaHosts, now),
    options.deviceTokens,
  );
}

export function seedOktaSession(
  client: Client,
  oktaSession: Cookie[] | undefined,
  oktaHosts: ReadonlySet<string>,
  targetHost?: string,
): void {
  if (!oktaSession?.length) return;
  for (const cookie of oktaSession) {
    // Normalize Playwright/Python session cookie sentinel (`expires: -1` / `<= 0`).
    const expires = cookie.expires !== undefined && cookie.expires > 0 ? cookie.expires : undefined;
    client.recordSeededOktaCookie({ ...cookie, expires });
  }
  // Pre-set Okta's host tentatively so DT goes on the first request and OIDC
  // bounces know the IdP host; confirmed later if an actual IdP is reached.
  if (targetHost && oktaHosts.has(targetHost)) client.useIdp(targetHost, false);
  else if (oktaHosts.size === 1) client.useIdp(oktaSession[0]!.domain, false);
}

export function credentialsProviderOf(options: {
  username?: string;
  password?: string;
  totpSecret?: string;
  totpCode?: () => Promise<string>;
  credentials?: () => Promise<Credentials>;
}): CredentialsProvider {
  if (options.credentials) {
    const load = options.credentials;
    return async () => {
      const creds = await load();
      if (creds.totpSecret !== undefined) base32Decode(creds.totpSecret);
      return creds;
    };
  }
  return {
    username: options.username ?? "",
    password: options.password ?? "",
    totpSecret: options.totpSecret,
    totpCode: options.totpCode,
  };
}

async function signInWith(
  client: Client,
  target: URL,
  options: SignInOptions,
  oktaHosts: ReadonlySet<string>,
  now: () => number,
): Promise<SignInResult> {
  const progress = options.onProgress ?? (() => {});
  progress(`Opening ${target.hostname}`);
  const first = await submitSamlRequest(client, await client.follow(target));
  // Okta already had a session and sent us straight back to the app (OIDC apps
  // do this; SAML apps answer with the SAML form instead). Pick the LAST Okta
  // IdP host in the redirect chain — including a previously unseen custom Okta
  // domain reached after a known Okta host — while rejecting plain CDN bounces.
  const viaIdp = selectBounceIdp(first, target.hostname, client, oktaHosts);
  const bounced = first.url.origin === target.origin && viaIdp !== undefined;
  const bouncedSignedIn = bounced && isSignedIn(first);
  if (bouncedSignedIn && viaIdp) {
    client.useIdp(viaIdp, true);
  }
  const acs = bouncedSignedIn
    ? first
    : await handOff(client, first, credentialsProviderOf(options), now, progress, oktaHosts);

  const buildResult = (cookies: Cookie[]): SignInResult => {
    const out: SignInResult = {
      cookies,
      deviceToken: deviceTokenOf(client, options.deviceToken, options.deviceTokens),
      landingUrl: acs.url.href,
      // Read surviving live non-DT IdP cookies at completion (after final target
      // verification) so cookies that expired during verification are never saved.
      oktaSession: client.idpHost ? client.jar.list(client.idpHost).filter((cookie) => cookie.name !== "DT") : [],
      idpHost: client.idpHost,
    };
    if (client.seededIdpHost) {
      Object.defineProperty(out, "sourceIdpHost", { value: client.seededIdpHost });
    }
    return out;
  };

  // An Okta app link: the app has no page of its own to ask again, so where the
  // SAML post landed is the only evidence.
  if (client.idpHost === target.hostname) {
    if (!landedInApp(acs, target.hostname)) {
      throw new OktaSignInError(
        "handoff_failed",
        `${where(target)} led to ${where(acs.url)} (${acs.status}) instead of the app after the SAML post`,
      );
    }
    return buildResult(client.jar.list(acs.url.hostname));
  }

  progress(`Checking that ${target.hostname} is signed in`);
  // Always verify the original target URL after ACS/OIDC handoff so callbacks
  // returning 200 with callback-scoped or unusable cookies cannot false-positive.
  const check = await client.follow(target);
  if (check.url.hostname !== target.hostname || !isSignedIn(check)) {
    throw new OktaSignInError(
      "handoff_failed",
      `${where(target)} is still not signed in after the SAML post ` +
        `(${where(acs.url)} answered ${acs.status}; ${where(target)} now leads to ${where(check.url)}, ${check.status})`,
    );
  }
  const checkViaIdp = selectBounceIdp(check, target.hostname, client, oktaHosts);
  if (checkViaIdp) {
    client.useIdp(checkViaIdp, true);
  }

  return buildResult(client.jar.list(target.hostname));
}

function isKnownOktaHost(host: string, client: Client, oktaHosts: ReadonlySet<string>): boolean {
  return (
    (client.hasConfirmedIdp && host === client.idpHost) ||
    client.hasConfirmedIdpHost(host) ||
    oktaHosts.has(host) ||
    /(^|\.)okta(preview|-emea)?\.com$/i.test(host)
  );
}

function selectBounceIdp(
  page: Page,
  targetHost: string,
  client: Client,
  oktaHosts: ReadonlySet<string>,
): string | undefined {
  const hops: ViaHop[] =
    page.viaHops ??
    (page.via ?? []).map((host) => ({
      host,
      hasOktaHeader: false,
      setOktaCookie: false,
      setAnyCookie: false,
      isAuthEndpoint: false,
    }));
  const isAnchorHop = (hop: ViaHop): boolean =>
    hop.host !== targetHost &&
    (isKnownOktaHost(hop.host, client, oktaHosts) ||
      hop.hasOktaHeader ||
      (hop.isAuthEndpoint && (hop.setOktaCookie || hop.setAnyCookie)));
  const firstAnchorIdx = hops.findIndex(isAnchorHop);
  if (firstAnchorIdx < 0) return undefined;
  for (let i = hops.length - 1; i >= firstAnchorIdx; i--) {
    const hop = hops[i]!;
    if (hop.host === targetHost) continue;
    if (isAnchorHop(hop) || (i > firstAnchorIdx && hop.setOktaCookie)) {
      return hop.host;
    }
  }
  return undefined;
}

// Runs a sign-in and, if it fails, puts the device token Okta issued on the error.
export async function keepingDeviceToken<T>(
  client: Client,
  previous: string | undefined,
  run: () => Promise<T>,
  deviceTokens?: Record<string, string>,
): Promise<T> {
  try {
    return await run();
  } catch (error) {
    if (error instanceof OktaSignInError) {
      const idpHost = error.idpHost ?? client.idpHost;
      if (idpHost && !error.idpHost) {
        Object.defineProperty(error, "idpHost", { value: idpHost });
      }
      const token = idpHost
        ? (client.jar.get(idpHost, "DT")?.value ??
          deviceTokens?.[idpHost.toLowerCase()] ??
          (client.ownsScalarDeviceToken(idpHost) ? previous : undefined))
        : undefined;
      if (token) Object.defineProperty(error, "deviceToken", { value: token });
    }
    throw error;
  }
}

// Whether an IdP-initiated sign-in reached the app, judged only by the page the
// SAML post ended on (redirects already followed). `oktaHost` is the Okta host
// the sign-in started at.
function landedInApp(landing: Page, oktaHost: string): boolean {
  // Back at Okta means the app refused the response and sent us round again.
  if (landing.url.hostname === oktaHost) return false;
  // Same bar as the SP-initiated check: a 2xx page that is not a login form.
  return isSignedIn(landing);
}

function isSignedIn(page: Page): boolean {
  return page.status >= 200 && page.status < 300 && !isLoginPage(page.body);
}

// Some service providers hand their SAML request to Okta in an auto-submitting
// form (the HTTP-POST binding) instead of a redirect. Submit it as a browser would.
async function submitSamlRequest(client: Client, page: Page): Promise<Page> {
  const form = readSamlForm(page.body, "SAMLRequest");
  if (!form) return page;
  const url = new URL(form.action, page.url);
  // The SAMLRequest travels in the body, so Client.send can't spot Okta itself.
  client.useIdp(url.hostname, true);
  return client.follow(url, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(form.fields),
  });
}

// Takes Okta's first page through sign-in (unless Okta already has a session and
// answers with the SAML form) and posts the SAMLResponse to the service
// provider's ACS. Returns the ACS's answer, redirects followed.
export async function handOff(
  client: Client,
  page: Page,
  credentials: CredentialsProvider,
  now: () => number,
  progress: Progress = () => {},
  oktaHosts?: ReadonlySet<string>,
): Promise<Page> {
  if (page.status >= 400) {
    const error = httpError(page.status, page.url);
    // Definitive pre-IDX auth rejection (HTTP 401/403 only — never 404 on a
    // retired app link) when a persisted non-DT Okta session cookie was
    // ACTUALLY transmitted on this request (matching host AND RFC 6265 path):
    // record the exact rejecting host on `error.idpHost` so callers evict only
    // the slot that was actually rejected.
    if ((page.status === 401 || page.status === 403) && page.sentSeededOktaCookie && oktaHosts?.has(page.url.hostname)) {
      client.useIdp(page.url.hostname, true);
      Object.defineProperty(error, "idpHost", { value: page.url.hostname });
      Object.defineProperty(error, "oktaSessionRejected", { value: true });
    }
    throw error;
  }

  let form = readSamlForm(page.body);
  if (!form) {
    const stateToken = readStateToken(page.body, page.url);
    client.useIdp(page.url.hostname, true);
    const resolved = typeof credentials === "function" ? await credentials() : credentials;
    progress(`Signing in at ${page.url.hostname}`);
    page = await authenticate(client, page.url.origin, stateToken, resolved, now, progress);
    form = readSamlForm(page.body);
  } else {
    // Okta already had a session and answered with the SAML form straight away.
    client.useIdp(page.url.hostname, true);
    progress(`${page.url.hostname} already has a session`);
  }

  // OIDC and other redirect-based apps: Okta's success link already led back to
  // the app, which is where the hand-off ends.
  if (!form && client.idpHost && page.url.hostname !== client.idpHost) return page;
  if (!form) {
    throw new OktaSignInError("unexpected_step", `Okta finished without a SAML form at ${where(page.url)}`);
  }
  const acs = new URL(form.action, page.url);
  progress(`Posting the SAML response to ${acs.hostname}`);
  return client.follow(acs, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(form.fields),
  });
}

// Okta's DT cookie after this sign-in, or the caller's token for the exact IdP host.
export function deviceTokenOf(
  client: Client,
  previous: string | undefined,
  deviceTokens?: Record<string, string>,
): string | undefined {
  const current = client.idpHost ? client.jar.get(client.idpHost, "DT")?.value : undefined;
  if (current) return current;
  if (client.idpHost && deviceTokens?.[client.idpHost.toLowerCase()]) {
    return deviceTokens[client.idpHost.toLowerCase()];
  }
  return client.idpHost && client.ownsScalarDeviceToken(client.idpHost) ? previous : undefined;
}

// Walks the IDX remediations until Okta reports success, then follows Okta's
// success link to the page carrying the SAML form.
async function authenticate(
  client: Client,
  origin: string,
  stateToken: string,
  credentials: Credentials,
  now: () => number,
  progress: Progress,
): Promise<Page> {
  let state = await post(client, new URL("/idp/idx/introspect", origin), { stateToken }, undefined);
  for (let steps = 0; ; steps++) {
    if (state.success?.href) return client.follow(oktaUrl(state.success.href, origin));
    if (steps === MAX_IDX_STEPS) {
      throw new OktaSignInError("unexpected_step", `Okta still wants more after ${MAX_IDX_STEPS} steps`);
    }
    const step = await nextStep(state, credentials, now());
    progress(describe(step));
    state = await post(client, oktaUrl(step.href, origin), step.body, step.sends);
  }
}

async function post(client: Client, url: URL, body: object, sends: Sends): Promise<IdxState> {
  const response = await client.send(url, {
    method: "POST",
    headers: { accept: IDX_CONTENT_TYPE, "content-type": IDX_CONTENT_TYPE },
    body: JSON.stringify(body),
  });
  let state: IdxState | undefined;
  try {
    const parsed: unknown = JSON.parse(response.body);
    state = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as IdxState : undefined;
  } catch {
    state = undefined;
  }

  const keys = state ? errorKeys(state) : [];
  const ok = response.status >= 200 && response.status < 300;
  if (ok && state && !keys.length) return state;
  if (!state) {
    if (!ok) throw httpError(response.status, url);
    throw new OktaSignInError("unexpected_step", `${where(url)} returned an invalid IDX response`);
  }
  if (response.status === 429 || response.status >= 500) throw httpError(response.status, url);

  const reason = keys.length ? ` (${keys.join(", ")})` : "";
  if (sends === "identifier" || sends === "password") {
    throw new OktaSignInError(
      "credentials_rejected",
      `Okta rejected the ${sends === "password" ? "username or password" : "username"}${reason}. ` +
        "Not retried: repeated attempts can lock the account.",
    );
  }
  if (sends === "passcode") {
    throw new OktaSignInError("passcode_rejected", `Okta rejected the one-time code${reason}`);
  }
  if (!ok) throw httpError(response.status, url, reason);
  throw new OktaSignInError("unexpected_step", `Okta reported an error at ${where(url)}${reason}`);
}

function describe(step: IdxStep): string {
  if (step.form === "identify") return step.sends === "password" ? "Sending the username and password" : "Sending the username";
  if (step.sends === "password") return "Sending the password";
  if (step.sends === "passcode") return "Sending a TOTP code";
  if (step.form === "select-authenticator-authenticate") return "Choosing the TOTP authenticator";
  if (step.form === "authenticator-verification-data") return "Asking Okta Verify for a TOTP code";
  return "Skipping an optional step";
}

// Credentials only ever go to the Okta host that served the sign-in page.
function oktaUrl(href: string, origin: string): URL {
  const url = new URL(href, origin);
  if (url.origin !== origin) {
    throw new OktaSignInError("unexpected_step", `Okta pointed a form at another host (${url.hostname})`);
  }
  return url;
}

export function httpError(status: number, url: URL, detail = ""): OktaSignInError {
  return new OktaSignInError(`http_${status}`, `${where(url)} answered HTTP ${status}${detail}`);
}
