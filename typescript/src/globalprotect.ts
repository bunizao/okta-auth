import { Client, type Fetch, type Page } from "./client.js";
import type { Cookie } from "./cookies.js";
import { OktaSignInError, where } from "./errors.js";
import { decodeEntities, readSamlForm } from "./html.js";
import type { Credentials } from "./idx.js";
import {
  credentialsProviderOf,
  deviceTokenOf,
  handOff,
  httpError,
  keepingDeviceToken,
  seedOktaSession,
  type Progress,
} from "./sign-in.js";
import { base32Decode } from "./totp.js";

export type GlobalProtectInterface = "gateway" | "portal";

export interface GlobalProtectOptions {
  // The portal or gateway host, e.g. vpn.gp.monash.edu
  server: string;
  // Whose prelogin to ask. Default: the gateway's, then the portal's if the
  // gateway doesn't offer SAML.
  interface?: GlobalProtectInterface;
  // Cached winning interface from an earlier sign-in: tried first, still falls
  // back to the other interface if the server changed.
  preferredInterface?: GlobalProtectInterface;
  // Milliseconds to wait before hedging the secondary interface in parallel
  // when neither interface is forced or cached. Default: 1500ms (0 races both
  // immediately, preferring gateway if both resolve with SAML).
  hedgeDelayMs?: number;
  username?: string;
  password?: string;
  totpSecret?: string;
  // As for signIn: the current TOTP code, from a password manager.
  totpCode?: () => Promise<string>;
  // Lazily resolves credentials only if Okta asks for IDX authentication.
  credentials?: () => Promise<Credentials>;
  deviceToken?: string;
  deviceTokens?: Record<string, string>;
  // Okta session cookies from an earlier sign-in. While valid, skips IDX & MFA.
  oktaSession?: Cookie[];
  fetch?: Fetch;
  now?: () => number;
  // Called with a short message before each step; see SignInOptions.
  onProgress?: Progress;
}

export interface GlobalProtectResult {
  // The interface whose prelogin started the sign-in. With `cookieName` it makes
  // OpenConnect's --usergroup, e.g. gateway:prelogin-cookie.
  interface: GlobalProtectInterface;
  // The user name the ACS reported; OpenConnect's --user.
  user: string;
  cookieName: "prelogin-cookie" | "portal-userauthcookie";
  // One-time: OpenConnect reads it as the password (--passwd-on-stdin).
  cookie: string;
  deviceToken: string | undefined;
  // Okta's session cookies, without DT. Non-enumerable so JSON.stringify / OpenConnect
  // wrappers never print Okta session cookies to stdout.
  readonly oktaSession?: Cookie[];
  // The Okta IdP host used for sign-in (non-enumerable).
  readonly idpHost?: string;
  // The IdP host that received a seeded Okta session cookie (non-enumerable).
  readonly sourceIdpHost?: string;
  // True when the primary interface actually failed/lacked SAML and the fallback
  // interface succeeded, so callers should persist `interface` as preferred (non-enumerable).
  readonly persistInterface?: boolean;
}

const PRELOGIN_PATHS: Record<GlobalProtectInterface, string> = {
  gateway: "/ssl-vpn/prelogin.esp",
  portal: "/global-protect/prelogin.esp",
};

// Cache the winning interface per fetch implementation + server so repeated
// sign-ins skip the failed gateway probe on portal-only servers. Keyed by
// WeakMap on `fetch` so isolated test mocks never leak across tests.
const DEFAULT_FETCH_KEY: Fetch = (input, init) => fetch(input, init);
const INTERFACE_CACHE = new WeakMap<Fetch, Map<string, GlobalProtectInterface>>();
const DEFAULT_HEDGE_DELAY_MS = 1500;
const GATEWAY_PREFER_GRACE_MS = 50;

// What the GlobalProtect client sends; some portals answer other clients differently.
const PRELOGIN_FIELDS = {
  tmp: "tmp",
  "kerberos-support": "yes",
  "ipv6-support": "yes",
  clientVer: "4100",
  clientos: "Mac",
};

const COOKIE_NAMES = ["prelogin-cookie", "portal-userauthcookie"] as const;
const RESULT_FIELDS = ["saml-auth-status", "saml-username", ...COOKIE_NAMES] as const;

interface SamlStart {
  interface: GlobalProtectInterface;
  method: string;
  // A URL for the REDIRECT binding, an auto-submitting HTML form for POST.
  request: string;
}

// Signs in to a GlobalProtect portal or gateway that uses Okta SAML, with plain
// HTTP, and returns the cookie OpenConnect connects with:
//
//   openconnect --protocol=gp --user=<user> --usergroup=<interface>:<cookieName> \
//     --passwd-on-stdin <server>   # and <cookie> on stdin
//
// Throws OktaSignInError like signIn does; `handoff_failed` here means the ACS
// answered without a cookie.
export async function signInGlobalProtect(options: GlobalProtectOptions): Promise<GlobalProtectResult> {
  const base = new URL(`https://${options.server}/`);
  if (base.host !== options.server.toLowerCase()) {
    throw new TypeError("server must be a host name such as vpn.example.edu");
  }
  if (options.totpSecret !== undefined) base32Decode(options.totpSecret);

  const now = options.now ?? Date.now;
  const fetchFn = options.fetch ?? DEFAULT_FETCH_KEY;
  const oktaHosts = new Set<string>();
  for (const cookie of options.oktaSession ?? []) oktaHosts.add(cookie.domain);
  const client = new Client(
    fetchFn,
    now,
    options.deviceToken,
    options.deviceTokens,
    oktaHosts.size ? oktaHosts : undefined,
  );
  seedOktaSession(client, options.oktaSession, oktaHosts);

  const progress = options.onProgress ?? (() => {});
  const cached = options.preferredInterface ?? INTERFACE_CACHE.get(fetchFn)?.get(base.host);
  const interfaces: GlobalProtectInterface[] = options.interface
    ? [options.interface]
    : cached === "portal"
      ? ["portal", "gateway"]
      : ["gateway", "portal"];
  const hedgeDelayMs = options.hedgeDelayMs ?? DEFAULT_HEDGE_DELAY_MS;
  return keepingDeviceToken(
    client,
    options.deviceToken,
    async () => {
      const { start, primaryFailed } = await prelogin(client, fetchFn, now, base, interfaces, progress, hedgeDelayMs);
      if (!options.interface && primaryFailed) rememberInterface(fetchFn, base.host, start.interface);
      const acs = await handOff(client, await openOkta(client, start), credentialsProviderOf(options), now, progress, oktaHosts);
      const result = readResult(acs);
      const oktaSession = client.idpHost ? client.jar.list(client.idpHost).filter((cookie) => cookie.name !== "DT") : [];
      const output: GlobalProtectResult = {
        interface: start.interface,
        ...result,
        deviceToken: deviceTokenOf(client, options.deviceToken, options.deviceTokens),
      };
      Object.defineProperty(output, "oktaSession", { value: oktaSession });
      Object.defineProperty(output, "idpHost", { value: client.idpHost });
      if (client.seededIdpHost) {
        Object.defineProperty(output, "sourceIdpHost", { value: client.seededIdpHost });
      }
      Object.defineProperty(output, "persistInterface", { value: !options.interface && primaryFailed });
      return output;
    },
    options.deviceTokens,
  );
}

function rememberInterface(fetchFn: Fetch, host: string, iface: GlobalProtectInterface): void {
  let byHost = INTERFACE_CACHE.get(fetchFn);
  if (!byHost) {
    byHost = new Map();
    INTERFACE_CACHE.set(fetchFn, byHost);
  }
  byHost.set(host, iface);
}

interface ProbeOutcome {
  start?: SamlStart;
  error?: unknown;
  cookies: Cookie[];
}

async function probeInterface(
  fetchFn: Fetch,
  now: () => number,
  base: URL,
  name: GlobalProtectInterface,
  progress: Progress,
  signal?: AbortSignal,
): Promise<ProbeOutcome> {
  const url = new URL(PRELOGIN_PATHS[name], base);
  progress(`Asking the ${name} at ${base.hostname} for SAML sign-in`);
  const probeClient = new Client(fetchFn, now);
  try {
    const page = await probeClient.follow(url, {
      method: "POST",
      headers: { "user-agent": "PAN GlobalProtect", "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(PRELOGIN_FIELDS),
      signal,
    });
    if (page.status === 429 || page.status >= 500) {
      return { error: httpError(page.status, page.url), cookies: [] };
    }
    const method = xmlText(page.body, "saml-auth-method");
    const request = xmlText(page.body, "saml-request");
    if (xmlText(page.body, "status") === "Success" && method && request) {
      return {
        start: { interface: name, method, request: decodeBase64(request, url) },
        cookies: probeClient.jar.all(),
      };
    }
    return { cookies: [] };
  } catch (error) {
    return { error, cookies: [] };
  }
}

// Probes prelogin interfaces. When two interfaces are eligible, runs a hedged
// concurrent race (RFC 8305 style): starts the primary immediately, starts the
// secondary in parallel if the primary hasn't answered within `hedgeDelayMs` (or
// immediately if the primary fails/lacks SAML), prefers `gateway` if both
// succeed, aborts the losing request once a winner resolves, and merges only
// the winner's cookies into `client.jar`.
async function prelogin(
  client: Client,
  fetchFn: Fetch,
  now: () => number,
  base: URL,
  interfaces: GlobalProtectInterface[],
  progress: Progress,
  hedgeDelayMs: number,
): Promise<{ start: SamlStart; primaryFailed: boolean }> {
  if (interfaces.length === 1) {
    const name = interfaces[0]!;
    const outcome = await probeInterface(fetchFn, now, base, name, progress);
    if (outcome.start) {
      for (const cookie of outcome.cookies) client.jar.set(cookie);
      return { start: outcome.start, primaryFailed: false };
    }
    if (outcome.error) throw outcome.error;
    throw new OktaSignInError("unexpected_step", `${where(new URL(PRELOGIN_PATHS[name], base))} did not offer SAML sign-in`);
  }

  const [first, second] = interfaces as [GlobalProtectInterface, GlobalProtectInterface];
  const ac1 = new AbortController();
  const ac2 = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let graceTimer: ReturnType<typeof setTimeout> | undefined;
  let secondStarted = false;
  let secondPromise: Promise<ProbeOutcome> | undefined;

  const startSecond = (): Promise<ProbeOutcome> => {
    if (!secondStarted) {
      secondStarted = true;
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      secondPromise = probeInterface(fetchFn, now, base, second, progress, ac2.signal);
    }
    return secondPromise!;
  };

  try {
    const firstPromise = probeInterface(fetchFn, now, base, first, progress, ac1.signal);
    const result = await new Promise<{ outcome: ProbeOutcome; primaryFailed: boolean } | undefined>((resolve, reject) => {
      let settled = false;
      let pending = 1;
      let firstDone = false;
      let firstOutcome: ProbeOutcome | undefined;
      let secondOutcome: ProbeOutcome | undefined;

      const clearTimers = () => {
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        if (graceTimer !== undefined) {
          clearTimeout(graceTimer);
          graceTimer = undefined;
        }
      };

      const finish = (value: { outcome: ProbeOutcome; primaryFailed: boolean } | undefined) => {
        if (settled) return;
        settled = true;
        clearTimers();
        resolve(value);
      };

      const fail = (error: unknown) => {
        if (settled) return;
        settled = true;
        clearTimers();
        ac1.abort();
        ac2.abort();
        reject(error);
      };

      const onSecondDone = (outcome: ProbeOutcome) => {
        secondOutcome = outcome;
        pending--;
        if (outcome.start) {
          if (firstOutcome?.start) {
            // Both returned SAML: prefer gateway.
            const chosen = first === "gateway" ? firstOutcome : outcome;
            return finish({ outcome: chosen, primaryFailed: false });
          }
          if (firstDone) {
            // Primary actually failed / lacked SAML; secondary wins immediately.
            return finish({ outcome, primaryFailed: true });
          }
          // Primary is still pending. If primary is gateway, give it a brief grace
          // window so dual-SAML servers still prefer gateway when both answer nearly
          // together, while blackholed gateways still abort promptly.
          if (first === "gateway") {
            graceTimer = setTimeout(() => {
              ac1.abort();
              finish({ outcome, primaryFailed: false });
            }, GATEWAY_PREFER_GRACE_MS);
            return;
          }
          ac1.abort();
          return finish({ outcome, primaryFailed: false });
        }
        if (pending === 0) finish(undefined);
      };

      const launchSecond = () => {
        if (settled || secondStarted) return;
        pending++;
        try {
          void startSecond().then(onSecondDone, fail);
        } catch (error) {
          fail(error);
        }
      };

      void firstPromise.then((outcome) => {
        firstDone = true;
        firstOutcome = outcome;
        pending--;
        if (outcome.start) {
          ac2.abort();
          return finish({ outcome, primaryFailed: false });
        }
        if (secondOutcome?.start) {
          // Secondary already returned SAML while waiting in grace window; now
          // we know primary genuinely failed, so persist the fallback interface.
          return finish({ outcome: secondOutcome, primaryFailed: true });
        }
        if (!secondStarted) {
          launchSecond();
        } else if (pending === 0) {
          finish(undefined);
        }
      }, fail);

      if (hedgeDelayMs <= 0) {
        launchSecond();
      } else {
        timer = setTimeout(launchSecond, hedgeDelayMs);
      }
    });

    if (result?.outcome.start) {
      for (const cookie of result.outcome.cookies) client.jar.set(cookie);
      return { start: result.outcome.start, primaryFailed: result.primaryFailed };
    }

    const firstRes = await firstPromise;
    const secondRes = secondPromise ? await secondPromise : undefined;
    if (firstRes.error && !ac1.signal.aborted) throw firstRes.error;
    if (secondRes?.error && !ac2.signal.aborted) throw secondRes.error;
    const asked = [new URL(PRELOGIN_PATHS[first], base), new URL(PRELOGIN_PATHS[second], base)];
    throw new OktaSignInError("unexpected_step", `${asked.map(where).join(" and ")} did not offer SAML sign-in`);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (graceTimer !== undefined) clearTimeout(graceTimer);
    ac1.abort();
    ac2.abort();
  }
}

// Delivers the SAML request to Okta and returns Okta's first page.
async function openOkta(client: Client, start: SamlStart): Promise<Page> {
  if (start.method === "REDIRECT") return client.follow(absoluteUrl(start.request));
  if (start.method !== "POST") {
    throw new OktaSignInError("unexpected_step", `GlobalProtect asked for an unknown SAML binding`);
  }

  const form = readSamlForm(start.request, "SAMLRequest");
  if (!form) throw new OktaSignInError("unexpected_step", "GlobalProtect's SAML request has no SAMLRequest form");
  const url = absoluteUrl(form.action);
  // The SAMLRequest travels in the body, so Client.send can't spot Okta itself.
  client.useIdp(url.hostname);
  return client.follow(url, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(form.fields),
  });
}

// The ACS reports in response headers, or in an HTML comment of <tag>value</tag>
// pairs on older versions. An unused cookie field holds the literal "empty".
function readResult(acs: Page): Pick<GlobalProtectResult, "user" | "cookieName" | "cookie"> {
  const comments = [...acs.body.matchAll(/<!--([\s\S]*?)-->/g)].map((match) => match[1]!).join("");
  const values: Partial<Record<(typeof RESULT_FIELDS)[number], string>> = {};
  for (const name of RESULT_FIELDS) {
    const value = acs.headers.get(name) ?? xmlText(comments, name);
    if (value && value !== "empty") values[name] = value;
  }

  const status = values["saml-auth-status"];
  const cookieName = COOKIE_NAMES.find((name) => values[name]);
  const user = values["saml-username"];
  if ((status === undefined || status === "1") && cookieName && user) {
    return { user, cookieName, cookie: values[cookieName]! };
  }
  throw new OktaSignInError(
    "handoff_failed",
    `${where(acs.url)} returned no GlobalProtect cookie after the SAML post ` +
      `(HTTP ${acs.status}, saml-auth-status ${/^-?\d+$/.test(status ?? "") ? status : "missing"})`,
  );
}

function xmlText(xml: string, tag: string): string | undefined {
  const match = new RegExp(`<${tag}>([^<]*)</${tag}>`, "i").exec(xml);
  return match ? decodeEntities(match[1]!.trim()) : undefined;
}

function decodeBase64(text: string, source: URL): string {
  try {
    const bytes = Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new OktaSignInError("unexpected_step", `${where(source)} sent a SAML request that is not base64 text`);
  }
}

function absoluteUrl(text: string): URL {
  if (!URL.canParse(text)) {
    throw new OktaSignInError("unexpected_step", "GlobalProtect's SAML request points at no absolute URL");
  }
  return new URL(text);
}
