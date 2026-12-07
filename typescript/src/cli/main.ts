#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { Cookie } from "../cookies.js";
import type { GlobalProtectInterface } from "../globalprotect.js";
import type { LoginCredentials } from "./login.js";

// Stamped from package.json by `npm run build` so `--version` has zero extra module or disk I/O.
const VERSION = "0.3.1";
const EXPORT_FLAG = "dangerously-print-password-and-totp-secret";

const USAGE = `Usage: okta-auth <command> [--json]

Commands:
  setup           Open a page in your browser that sets up credentials
                  (1Password or the Keychain) and tries a sign-in
  login <url>     Sign in through Okta and save the cookies <url>'s site sets
  status          List saved sessions
  cookies <url>   Print the saved cookies as a Cookie header (--json: full list)
  logout [url]    Delete the saved session for <url>, or every session
  globalprotect <server> [--interface gateway|portal]
                  Sign in to a GlobalProtect portal or gateway and print the
                  one-time cookie for OpenConnect as JSON
  export --dangerously-print-password-and-totp-secret
                  Print OKTA_USERNAME, OKTA_PASSWORD and OKTA_TOTP_SECRET as
                  JSON for a program that signs in by itself, e.g.
                  | npx wrangler secret bulk. Refuses to print to a terminal.

Credentials come from OKTA_USERNAME, OKTA_PASSWORD and OKTA_TOTP_SECRET, or else
from where \`okta-auth setup\` (or the Python \`okta setup\`) put them: 1Password
references in ~/.okta-auth/op.env, or the macOS Keychain under service
"okta-auth". Any value may be an op:// reference. With 1Password, sign-in asks
it for the current TOTP code and the secret stays there. With
--credentials-stdin they come only from stdin instead, as
{"username": ..., "password": ..., "totp_secret": ...}.

Exits 77 when Okta rejects the username or password: don't retry, the account
locks after a few attempts. Any other failure exits 1.

Sessions live in ~/.okta-auth/sessions (mode 0600).`;

class MissingCredentialsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MissingCredentialsError";
  }
}

export function formatJson(value: unknown, alwaysCompact = false): string {
  return alwaysCompact || process.stdout.isTTY !== true ? JSON.stringify(value) : JSON.stringify(value, null, 2);
}

const quietProgress = (): void => {};

export function progressReporter(json: boolean): (message: string) => void {
  return json || process.stderr.isTTY !== true ? quietProgress : showProgress;
}

async function fastDataDir(): Promise<string> {
  if (process.env.OKTA_AUTH_HOME !== undefined) return process.env.OKTA_AUTH_HOME;
  const { join } = await import("node:path");
  const home = process.env.HOME || (await import("node:os")).homedir();
  return join(home, ".okta-auth");
}

function isValidCookie(c: unknown): c is Cookie {
  return (
    typeof c === "object" &&
    c !== null &&
    typeof (c as Cookie).name === "string" &&
    typeof (c as Cookie).value === "string" &&
    typeof (c as Cookie).domain === "string" &&
    ((c as Cookie).path === undefined || typeof (c as Cookie).path === "string")
  );
}

// Inline zero-dependency fast path for `status` and `cookies`: reads session JSON
// directly via `node:fs` without loading `node:util`, `store.js`, or `cookies.js`.
async function fastStatus(json: boolean): Promise<number> {
  const { readdirSync, readFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const dir = join(await fastDataDir(), "sessions");
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    names = [];
  }
  const now = Date.now();
  const sessions: Array<{ url: string; savedAt?: string; cookies: Cookie[]; file: string }> = [];
  for (const name of names) {
    if (!name.endsWith(".json") || name.endsWith(".meta.json")) continue;
    const file = join(dir, name);
    try {
      const data = JSON.parse(readFileSync(file, "utf8")) as { url?: string; savedAt?: string; cookies?: Cookie[] };
      if (!data || !Array.isArray(data.cookies)) continue;
      const host = name.slice(0, -5).replace(/_/g, ":");
      const cookieHost = host.replace(/:\d+$/, "");
      const cookies = data.cookies.filter((c): c is Cookie => {
        if (!isValidCookie(c)) return false;
        const expires = typeof c.expires === "number" ? c.expires : 0;
        return c.domain.replace(/^\./, "") === cookieHost && (expires <= 0 || expires * 1000 > now);
      });
      sessions.push({ url: data.url ?? `https://${host}/`, savedAt: data.savedAt, cookies, file });
    } catch {
      continue;
    }
  }
  if (json) {
    console.log(formatJson(sessions.map(({ url, savedAt, cookies, file }) => ({ url, savedAt, cookies: cookies.length, file }))));
  } else if (!sessions.length) {
    console.log("No saved sessions.");
  } else {
    for (const session of sessions) {
      const saved = session.savedAt ? `saved ${session.savedAt}` : "saved by an older version";
      console.log(`${new URL(session.url).host}  ${saved}  ${session.cookies.length} cookies`);
    }
  }
  return 0;
}

async function fastCookies(url: string, json: boolean): Promise<number> {
  const parsed = new URL(checkUrl(url));
  const { readFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const file = join(await fastDataDir(), "sessions", `${parsed.host.replace(/:/g, "_")}.json`);
  let rawCookies: Cookie[] | undefined;
  try {
    const data = JSON.parse(readFileSync(file, "utf8")) as { cookies?: Cookie[] };
    if (data && Array.isArray(data.cookies)) rawCookies = data.cookies;
  } catch {
    rawCookies = undefined;
  }
  const now = Date.now();
  const cookieHost = parsed.hostname;
  const live = (rawCookies ?? []).filter((c): c is Cookie => {
    if (!isValidCookie(c)) return false;
    const expires = typeof c.expires === "number" ? c.expires : 0;
    return c.domain.replace(/^\./, "") === cookieHost && (expires <= 0 || expires * 1000 > now);
  });

  // Deduplicate by (name, path) and match URL path identically to CookieJar.header().
  const byKey = new Map<string, { name: string; value: string; path: string }>();
  for (const c of live) {
    const path = c.path || "/";
    byKey.set(`${c.name}\0${path}`, { name: c.name, value: c.value, path });
  }
  const pathname = parsed.pathname;
  const matched: Array<{ name: string; value: string; path: string }> = [];
  for (const c of byKey.values()) {
    const p = c.path;
    if (pathname === p || (pathname.startsWith(p) && (p.charCodeAt(p.length - 1) === 47 || pathname.charCodeAt(p.length) === 47))) {
      matched.push(c);
    }
  }
  if (matched.length > 1) matched.sort((a, b) => b.path.length - a.path.length);
  const header = matched.length ? matched.map((c) => `${c.name}=${c.value}`).join("; ") : undefined;

  if (!live.length || (!json && !header)) {
    console.error(`okta-auth: no saved cookies for ${parsed.host}. Run: okta-auth login ${url}`);
    return 1;
  }
  if (json) console.log(formatJson(live));
  else console.log(header);
  return 0;
}

export async function main(argv: string[]): Promise<number> {
  // Zero-import fast paths for --version, --help, status, and cookies.
  if (argv.length === 0) {
    console.log(USAGE);
    return 1;
  }
  const first = argv[0];
  if (argv.length === 1) {
    if (first === "-v" || first === "--version") {
      console.log(VERSION);
      return 0;
    }
    if (first === "-h" || first === "--help") {
      console.log(USAGE);
      return 0;
    }
    if (first === "status") return fastStatus(false);
  }
  if (first === "status" && argv.length === 2 && argv[1] === "--json") {
    return fastStatus(true);
  }
  if (first === "cookies") {
    if (argv.length === 2 && !argv[1]!.startsWith("-")) return fastCookies(argv[1]!, false);
    if (argv.length === 3) {
      if (argv[1] === "--json" && !argv[2]!.startsWith("-")) return fastCookies(argv[2]!, true);
      if (argv[2] === "--json" && !argv[1]!.startsWith("-")) return fastCookies(argv[1]!, true);
    }
  }

  const { parseArgs } = await import("node:util");
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      json: { type: "boolean", default: false },
      interface: { type: "string" },
      "credentials-stdin": { type: "boolean", default: false },
      [EXPORT_FLAG]: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
      version: { type: "boolean", short: "v", default: false },
    },
  });
  const [command, url] = positionals;
  const json = values.json;
  const fromStdin = values["credentials-stdin"];

  if (values.version) {
    console.log(VERSION);
    return 0;
  }
  if (values.help || !command) {
    console.log(USAGE);
    return values.help ? 0 : 1;
  }

  switch (command) {
    case "login":
      return login(requireUrl(url), json, fromStdin);
    case "status":
      return status(json);
    case "cookies":
      return cookies(requireUrl(url), json);
    case "logout":
      return logout(url, json);
    case "globalprotect":
      return globalProtect(url, values.interface, fromStdin);
    case "setup":
      return setup();
    case "export":
      return exportCredentials(values[EXPORT_FLAG] === true);
    default:
      console.error(`okta-auth: unknown command "${command}". Run 'okta-auth --help'.`);
      return 1;
  }
}

async function login(url: string, json: boolean, fromStdin: boolean): Promise<number> {
  const onProgress = progressReporter(json);
  const [{ signInAndSave }, credentials] = await Promise.all([
    import("./login.js"),
    fromStdin ? resolveCredentials(true, onProgress) : Promise.resolve(() => resolveCredentials(false, onProgress)),
  ]);

  const { host, cookies, file } = await signInAndSave(url, credentials, onProgress);
  if (json) console.log(formatJson({ host, cookies, file }));
  else console.log(`Signed in to ${host}; saved ${cookies} cookies to ${file}`);
  return 0;
}

// Always JSON: the output is for a script that hands `cookie` to OpenConnect on
// stdin. Only the device token, Okta SSO session, and winning interface are saved.
async function globalProtect(server: string | undefined, iface: string | undefined, fromStdin: boolean): Promise<number> {
  if (!server) throw new TypeError("this command needs a server, e.g. vpn.gp.monash.edu");
  if (iface !== undefined && iface !== "gateway" && iface !== "portal") {
    throw new TypeError('--interface must be "gateway" or "portal"');
  }
  const onProgress = progressReporter(false);
  const [gp, store, { OktaSignInError }, { oktaSessionReadOptions }, stdinCreds] = await Promise.all([
    import("../globalprotect.js"),
    import("./store.js"),
    import("../errors.js"),
    import("./login.js"),
    fromStdin ? resolveCredentials(true, onProgress) : Promise.resolve(undefined),
  ]);

  let resolvedUsername: string | undefined = stdinCreds?.username;
  const lazyCreds = async () => {
    const loaded = await resolveCredentials(false, onProgress);
    resolvedUsername = loaded.username;
    return loaded;
  };
  const credsInput = stdinCreds ?? lazyCreds;
  const sessionOpts = await oktaSessionReadOptions(credsInput);
  const isDefaultAccount = !sessionOpts.explicitCredentials && !stdinCreds;

  const tokenKey = `https://${server}/`;
  const [oktaInfo, legacyDeviceToken, deviceTokens, preferredInterface] = await Promise.all([
    store.readOktaSessionInfo(tokenKey, sessionOpts),
    store.readLegacyAppDeviceToken(tokenKey),
    store.readAllDeviceTokens(),
    iface ? Promise.resolve(undefined) : store.readGpInterface(server),
  ]);

  let result;
  try {
    result = await gp.signInGlobalProtect({
      server,
      interface: iface as GlobalProtectInterface | undefined,
      preferredInterface,
      ...(stdinCreds ? stdinCreds : { credentials: lazyCreds }),
      deviceToken: legacyDeviceToken,
      deviceTokens,
      oktaSession: oktaInfo.cookies.length ? oktaInfo.cookies : undefined,
      onProgress,
    });
  } catch (error) {
    if (error instanceof OktaSignInError) {
      const sideEffects: Array<Promise<void>> = [];
      if (error.deviceToken) {
        // Best-effort: an unwritable store must never mask credentials_rejected (exit 77).
        sideEffects.push(store.saveDeviceToken(tokenKey, error.deviceToken, error.idpHost).catch(() => {}));
      }
      if (error.oktaSessionRejected && oktaInfo.cookies.length) {
        const evictHost = error.idpHost ?? oktaInfo.cookies[0]!.domain;
        const evictKey = evictHost.toLowerCase();
        sideEffects.push(
          store
            .deleteOktaSessionAccount(
              evictHost,
              sessionOpts.username ?? oktaInfo.usernames.get(evictKey),
              oktaInfo.revisions.get(evictKey),
            )
            .catch(() => {}),
        );
      }
      if (sideEffects.length) await Promise.all(sideEffects);
    }
    throw error;
  }

  const idpHost = result.idpHost ?? result.oktaSession?.[0]?.domain;
  const idpKey = idpHost?.toLowerCase();
  const sourceIdpKey = result.sourceIdpHost?.toLowerCase();
  const sessionUser =
    resolvedUsername ??
    sessionOpts.username ??
    (idpKey ? oktaInfo.usernames.get(idpKey) : undefined) ??
    (sourceIdpKey ? oktaInfo.usernames.get(sourceIdpKey) : undefined) ??
    oktaInfo.usernames.values().next().value ??
    result.user;
  const writes: Array<Promise<void>> = [
    store.saveDeviceToken(tokenKey, result.deviceToken, idpHost),
    store.saveOktaSession(result.oktaSession ?? [], tokenKey, sessionUser, idpHost, { isDefaultAccount }),
    !iface && result.persistInterface ? store.saveGpInterface(server, result.interface) : Promise.resolve(),
  ];
  if (!(result.oktaSession?.length) && idpHost && idpKey && oktaInfo.usernames.has(idpKey) && sessionUser) {
    writes.push(store.deleteOktaSessionAccount(idpHost, sessionUser, oktaInfo.revisions.get(idpKey)));
  }
  await Promise.all(writes);

  const { deviceToken: _, ...output } = result;
  console.log(formatJson({ server, ...output }, true));
  return 0;
}

async function setup(): Promise<number> {
  const { openBrowser, startSetup } = await import("./setup.js");
  const server = await startSetup();
  console.error(`okta-auth: setup is open in your browser. If it isn't, visit:\n  ${server.url}`);
  openBrowser(server.url);
  await server.done;
  server.close();
  console.error("okta-auth: setup finished");
  return 0;
}

async function exportCredentials(confirmed: boolean): Promise<number> {
  const { exportJson, exportRefusal } = await import("./export.js");
  const refusal = exportRefusal(confirmed, process.stdout.isTTY === true);
  if (refusal) {
    console.error(`okta-auth: ${refusal}`);
    return 1;
  }
  const { readCredentials } = await import("./credentials.js");
  const onProgress = progressReporter(false);
  const creds = await readCredentials({ onProgress, totpSecret: true });
  if (creds.providerError && onProgress === quietProgress) {
    console.error(`okta-auth: ${creds.providerError}`);
  }
  const output = exportJson(creds);
  if (!output) {
    console.error("okta-auth: no username or password to export. Run `okta-auth setup` first.");
    return 1;
  }
  console.log(output);
  return 0;
}

// Sign-in takes a few round trips to Okta; say which one we're on. stderr, so
// JSON output on stdout stays clean.
function showProgress(message: string): void {
  console.error(`okta-auth: ${message}...`);
}

async function resolveCredentials(fromStdin: boolean, onProgress: (message: string) => void): Promise<LoginCredentials> {
  const { readCredentials, readCredentialsFromStdin, totpFrom1Password } = await import("./credentials.js");
  const { username, password, totpSecret, totpRef, providerError } = await (fromStdin
    ? readCredentialsFromStdin()
    : readCredentials({ onProgress }));
  if (username && password) {
    if (providerError && onProgress === quietProgress) {
      console.error(`okta-auth: ${providerError}`);
    }
    return { username, password, totpSecret, ...(totpRef && { totpCode: totpFrom1Password(totpRef, onProgress) }) };
  }
  if (fromStdin) {
    throw new MissingCredentialsError("the JSON on stdin has no username or password");
  }
  const detail = providerError ? `${providerError}. ` : "";
  throw new MissingCredentialsError(
    `${detail}no credentials. Run \`okta-auth setup\`, or set OKTA_USERNAME and OKTA_PASSWORD ` +
      "(and OKTA_TOTP_SECRET); see `okta-auth --help`.",
  );
}

async function status(json: boolean): Promise<number> {
  const { listSessions } = await import("./store.js");
  const sessions = await listSessions();
  if (json) {
    const rows = sessions.map(({ url, savedAt, cookies, file }) => ({ url, savedAt, cookies: cookies.length, file }));
    console.log(formatJson(rows));
  } else if (!sessions.length) {
    console.log("No saved sessions.");
  } else {
    for (const session of sessions) {
      const saved = session.savedAt ? `saved ${session.savedAt}` : "saved by an older version";
      console.log(`${new URL(session.url).host}  ${saved}  ${session.cookies.length} cookies`);
    }
  }
  return 0;
}

async function cookies(url: string, json: boolean): Promise<number> {
  const { cookieHeader, readSession } = await import("./store.js");
  const session = await readSession(url);
  const header = session ? cookieHeader(url, session.cookies) : undefined;
  if (!session?.cookies.length || (!json && !header)) {
    console.error(`okta-auth: no saved cookies for ${new URL(url).host}. Run: okta-auth login ${url}`);
    return 1;
  }
  if (json) console.log(formatJson(session.cookies));
  else console.log(header);
  return 0;
}

async function logout(url: string | undefined, json: boolean): Promise<number> {
  const { deleteSessions } = await import("./store.js");
  const removed = await deleteSessions(url === undefined ? undefined : checkUrl(url));
  const hosts = removed.map((session) => new URL(session.url).host);
  if (json) console.log(formatJson({ removed: hosts }));
  else if (!hosts.length) console.log(url ? `No saved session for ${new URL(url).host}.` : "No saved sessions.");
  else console.log(`Removed ${hosts.length === 1 ? "the session" : `${hosts.length} sessions`}: ${hosts.join(", ")}`);
  return 0;
}

function requireUrl(url: string | undefined): string {
  if (!url) throw new TypeError("this command needs a URL, e.g. https://learning.monash.edu/login/index.php");
  return checkUrl(url);
}

function checkUrl(url: string): string {
  if (!URL.canParse(url)) throw new TypeError(`not a URL: ${url}`);
  return url;
}

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return (
      pathToFileURL(realpathSync(entry)).href ===
      pathToFileURL(realpathSync(fileURLToPath(import.meta.url))).href
    );
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (error: unknown) => {
      if (error instanceof Error && error.name === "OktaSignInError" && "code" in error) {
        console.error(`okta-auth: ${(error as { code: string }).code}: ${error.message}`);
        // 77 (EX_NOPERM) tells a supervising script to stop: a retry can lock the account.
        process.exitCode = (error as { code: string }).code === "credentials_rejected" ? 77 : 1;
        return;
      }
      console.error(`okta-auth: ${error instanceof Error ? error.message : String(error)}`);
      process.exitCode = 1;
    },
  );
}
