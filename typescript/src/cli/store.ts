import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { Stats } from "node:fs";
import { chmod, link, mkdir, open, readdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { CookieJar } from "../cookies.js";
import type { Cookie, GlobalProtectInterface } from "../index.js";

// Session files are JSON cookie jars, one per target host, readable only by the
// user. Device tokens live apart so `logout` doesn't make Okta see a new device.

export interface Session {
  url: string;
  savedAt?: string;
  cookies: Cookie[];
}

export interface SavedSession extends Session {
  file: string;
}

interface OktaAccountSession {
  savedAt: string;
  revision?: string;
  cookies: Cookie[];
}

interface OktaSessionFile {
  host: string;
  defaultAccount?: string;
  accounts?: Record<string, OktaAccountSession>;
  // Legacy single-account fields (read-only backwards-compatibility fallback).
  username?: string;
  savedAt?: string;
  revision?: string;
  cookies?: Cookie[];
}

export interface SaveOktaSessionOptions {
  // True only when saving the configured default account (never for one-off
  // --credentials-stdin / OKTA_USERNAME / explicit-credential overrides).
  isDefaultAccount?: boolean;
}

export interface ReadOktaSessionOptions {
  username?: string;
  explicitCredentials?: boolean;
}

export interface OktaSessionInfo {
  cookies: Cookie[];
  usernames: Map<string, string>;
  revisions: Map<string, string>;
}

export function normalizeUsername(username?: string): string | undefined {
  const trimmed = username?.trim().toLowerCase();
  return trimmed || undefined;
}

export function dataDir(): string {
  return process.env.OKTA_AUTH_HOME ?? join(homedir(), ".okta-auth");
}

function sessionsDir(): string {
  return join(dataDir(), "sessions");
}

function oktaSessionsDir(): string {
  return join(dataDir(), "okta-sessions");
}

// The file name the Python version used too, so its sessions still read.
function sessionFile(url: string): string {
  return join(sessionsDir(), `${new URL(url).host.replace(/:/g, "_")}.json`);
}

function oktaSessionFile(idpHost: string): string {
  return join(oktaSessionsDir(), `${idpHost.replace(/:/g, "_")}.json`);
}

export async function saveSession(url: string, cookies: Cookie[]): Promise<string> {
  const file = sessionFile(url);
  const session: Session = { url, savedAt: new Date().toISOString(), cookies };
  await withFileLock(file, () => writeSecret(file, session));
  return file;
}

function normalizeStoredExpires(expires: unknown): number | undefined {
  return typeof expires === "number" && Number.isFinite(expires) && expires > 0 ? expires : undefined;
}

// Persists Okta's session cookies (excluding DT) keyed by (idpHost, normalizedUsername)
// inside okta-sessions/{idpHost}.json with 0600 perms, serialized via an atomic lockfile
// so concurrent logins never clobber another account's slot or `defaultAccount`.
export async function saveOktaSession(
  cookies: Cookie[],
  appUrls?: string | string[],
  username?: string,
  idpHost?: string,
  options?: SaveOktaSessionOptions,
): Promise<void> {
  const now = Date.now();
  const live = cookies.filter(
    (cookie) => cookie.name !== "DT" && (cookie.expires === undefined || cookie.expires <= 0 || cookie.expires * 1000 > now),
  );
  const host = (idpHost ?? live[0]?.domain)?.toLowerCase();
  if (!host) return;
  const scoped: Cookie[] = live
    .filter((cookie) => cookie.domain.replace(/^\./, "").toLowerCase() === host)
    .map((cookie) => ({
      ...cookie,
      domain: host,
      path: cookie.path || "/",
      expires: normalizeStoredExpires(cookie.expires),
      secure: Boolean(cookie.secure),
      httpOnly: Boolean(cookie.httpOnly),
    }));
  const normalizedUser = normalizeUsername(username);

  const writes: Array<Promise<void>> = [];
  if (scoped.length && normalizedUser) {
    const file = oktaSessionFile(host);
    writes.push(
      withFileLock(file, async () => {
        const existing = await readJsonForWrite<Partial<OktaSessionFile>>(file);
        const accounts: Record<string, OktaAccountSession> = {};
        let legacyDefault: string | undefined;
        if (existing?.accounts && typeof existing.accounts === "object" && !Array.isArray(existing.accounts)) {
          for (const [acct, entry] of Object.entries(existing.accounts)) {
            const key = normalizeUsername(acct);
            if (key && entry && Array.isArray(entry.cookies)) {
              accounts[key] = {
                savedAt: entry.savedAt ?? new Date().toISOString(),
                ...(typeof entry.revision === "string" ? { revision: entry.revision } : {}),
                cookies: entry.cookies,
              };
            }
          }
        } else if (existing?.username && Array.isArray(existing.cookies)) {
          const legacyKey = normalizeUsername(existing.username);
          if (legacyKey) {
            accounts[legacyKey] = {
              savedAt: existing.savedAt ?? new Date().toISOString(),
              ...(typeof existing.revision === "string" ? { revision: existing.revision } : {}),
              cookies: existing.cookies,
            };
            legacyDefault = legacyKey;
          }
        }
        accounts[normalizedUser] = {
          savedAt: new Date().toISOString(),
          revision: randomUUID(),
          cookies: scoped,
        };
        const defaultAccount = options?.isDefaultAccount
          ? normalizedUser
          : (normalizeUsername(existing?.defaultAccount) ?? legacyDefault);
        await writeSecret(file, {
          host,
          ...(defaultAccount !== undefined ? { defaultAccount } : {}),
          accounts,
        } satisfies OktaSessionFile);
      }),
    );
  }
  const urls = Array.isArray(appUrls) ? appUrls : appUrls ? [appUrls] : [];
  const hostUpdates: Array<[string, string]> = [];
  for (const appUrl of urls) {
    const appHost = new URL(appUrl).host;
    if (appHost !== host) hostUpdates.push([appHost, host]);
  }
  if (hostUpdates.length) writes.push(saveIdpHosts(hostUpdates));
  await Promise.all(writes);
}

// Evicts a single account's cached Okta IdP session slot (e.g. after Okta
// definitively rejects that cached session before IDX). Preserves other accounts.
// When `expectedRevision` is given, performs a CAS check inside the lock so a
// delayed failure never deletes a fresher session written by a concurrent login.
export async function deleteOktaSessionAccount(
  idpHost: string,
  username?: string,
  expectedRevision?: string,
): Promise<void> {
  const host = idpHost.toLowerCase();
  const dirExists = await stat(oktaSessionsDir()).then(
    () => true,
    () => false,
  );
  if (!dirExists) return;
  const file = oktaSessionFile(host);
  await withFileLock(file, async () => {
    const existing = await readJsonForWrite<Partial<OktaSessionFile>>(file);
    if (!existing) return;

    const targetUser = normalizeUsername(username) ?? normalizeUsername(existing.defaultAccount);
    if (existing.accounts && typeof existing.accounts === "object" && !Array.isArray(existing.accounts)) {
      if (!targetUser) return;
      const currentSlot = existing.accounts[targetUser];
      if (!currentSlot) return;
      const currentRevision = currentSlot.revision ?? currentSlot.savedAt;
      if (expectedRevision !== undefined && currentRevision !== expectedRevision) return;
      const remaining: Record<string, OktaAccountSession> = {};
      for (const [acct, entry] of Object.entries(existing.accounts)) {
        const key = normalizeUsername(acct);
        if (key && key !== targetUser && entry && Array.isArray(entry.cookies)) {
          remaining[key] = entry;
        }
      }
      if (!Object.keys(remaining).length) {
        await rm(file, { force: true });
        return;
      }
      const nextDefault =
        normalizeUsername(existing.defaultAccount) === targetUser
          ? undefined
          : normalizeUsername(existing.defaultAccount);
      await writeSecret(file, {
        host: existing.host ?? host,
        ...(nextDefault !== undefined ? { defaultAccount: nextDefault } : {}),
        accounts: remaining,
      } satisfies OktaSessionFile);
      return;
    }

    // Legacy single-account file: remove if user matches (or no specific user given).
    if (!targetUser || normalizeUsername(existing.username) === targetUser) {
      const currentRevision = existing.revision ?? existing.savedAt;
      if (expectedRevision !== undefined && currentRevision !== expectedRevision) return;
      await rm(file, { force: true });
    }
  });
}

// Loads live persisted Okta session cookies along with their stored usernames and CAS revisions.
// When `url` maps to a known IdP host (or is itself an Okta app link), reads
// only that IdP; otherwise loads all live matching Okta sessions (every cookie
// stays strictly host-scoped in CookieJar).
export async function readOktaSessionInfo(url?: string, options?: ReadOktaSessionOptions): Promise<OktaSessionInfo> {
  const usernames = new Map<string, string>();
  const revisions = new Map<string, string>();
  const collect = (
    entries: Array<{ host: string; username?: string; revision?: string; cookies: Cookie[] }>,
  ): OktaSessionInfo => {
    const cookies: Cookie[] = [];
    for (const entry of entries) {
      if (!entry.cookies.length) continue;
      cookies.push(...entry.cookies);
      if (entry.username) usernames.set(entry.host, entry.username);
      if (entry.revision) revisions.set(entry.host, entry.revision);
    }
    return { cookies, usernames, revisions };
  };

  if (url) {
    const parsed = new URL(url);
    const direct = await readOktaSessionFile(oktaSessionFile(parsed.hostname), parsed.hostname, options);
    if (direct.cookies.length) return collect([direct]);
    const mapped = (await readIdpHosts())[parsed.host];
    if (mapped) return collect([await readOktaSessionFile(oktaSessionFile(mapped), mapped, options)]);
  }
  const dir = oktaSessionsDir();
  const names = await readdir(dir).catch(() => [] as string[]);
  if (!names.length) return { cookies: [], usernames, revisions };
  const entries = await Promise.all(
    names
      .filter((name) => name.endsWith(".json"))
      .map((name) => readOktaSessionFile(join(dir, name), name.slice(0, -".json".length).replace(/_/g, ":"), options)),
  );
  return collect(entries);
}

export async function readOktaSession(url?: string, options?: ReadOktaSessionOptions): Promise<Cookie[]> {
  return (await readOktaSessionInfo(url, options)).cookies;
}

export async function readDefaultOktaAccount(idpHost: string): Promise<string | undefined> {
  const data = await readJson<Partial<OktaSessionFile>>(oktaSessionFile(idpHost.toLowerCase()));
  if (!data) return undefined;
  return normalizeUsername(data.defaultAccount) ?? normalizeUsername(data.username);
}

function filterLiveOktaCookies(rawCookies: Cookie[], host: string, now: number): Cookie[] {
  const live: Cookie[] = [];
  for (const cookie of rawCookies) {
    if (!cookie || typeof cookie.name !== "string" || typeof cookie.value !== "string" || typeof cookie.domain !== "string") {
      continue;
    }
    if (!cookie.name || cookie.name === "DT") continue;
    if (cookie.domain.replace(/^\./, "").toLowerCase() !== host) continue;
    // Python / Playwright store session cookies with `expires: -1` (or <= 0);
    // normalize non-positive values to `undefined` so CookieJar keeps them live.
    const expires = normalizeStoredExpires(cookie.expires);
    if (expires !== undefined && expires * 1000 <= now) continue;
    live.push({
      name: cookie.name,
      value: cookie.value,
      domain: host,
      path: cookie.path || "/",
      ...(expires !== undefined ? { expires } : {}),
      secure: Boolean(cookie.secure),
      httpOnly: Boolean(cookie.httpOnly),
    });
  }
  return live;
}

async function readOktaSessionFile(
  file: string,
  expectedHost: string,
  options?: ReadOktaSessionOptions,
): Promise<{ host: string; username?: string; revision?: string; cookies: Cookie[] }> {
  const data = await readJson<Partial<OktaSessionFile>>(file);
  const fallbackHost = expectedHost.replace(/:\d+$/, "").toLowerCase();
  if (!data) return { host: fallbackHost, cookies: [] };
  const host = (data.host ?? expectedHost).replace(/:\d+$/, "").toLowerCase();
  const reqUser = normalizeUsername(options?.username);
  const now = Date.now();

  if (data.accounts && typeof data.accounts === "object" && !Array.isArray(data.accounts)) {
    let selectedUser: string | undefined;
    if (reqUser !== undefined) {
      selectedUser = reqUser;
    } else if (options?.explicitCredentials) {
      return { host, cookies: [] };
    } else {
      selectedUser = normalizeUsername(data.defaultAccount);
    }
    if (!selectedUser) return { host, cookies: [] };
    const slot = data.accounts[selectedUser];
    if (!slot || !Array.isArray(slot.cookies)) return { host, cookies: [] };
    const revision =
      typeof slot.revision === "string"
        ? slot.revision
        : typeof slot.savedAt === "string"
          ? slot.savedAt
          : undefined;
    return {
      host,
      username: selectedUser,
      revision,
      cookies: filterLiveOktaCookies(slot.cookies, host, now),
    };
  }

  // Legacy single-account file fallback: require exact username match when a
  // username is specified, and refuse reuse on explicit credentials without username.
  if (!Array.isArray(data.cookies)) return { host: fallbackHost, cookies: [] };
  const storedUser = normalizeUsername(data.username);
  if (reqUser !== undefined) {
    if (storedUser !== reqUser) return { host, cookies: [] };
  } else if (options?.explicitCredentials) {
    return { host, cookies: [] };
  } else if (!storedUser) {
    return { host, cookies: [] };
  }
  const revision =
    typeof data.revision === "string"
      ? data.revision
      : typeof data.savedAt === "string"
        ? data.savedAt
        : undefined;
  return {
    host,
    username: storedUser,
    revision,
    cookies: filterLiveOktaCookies(data.cookies, host, now),
  };
}

export async function clearOktaSessions(): Promise<void> {
  const dir = oktaSessionsDir();
  const names = await readdir(dir).catch(() => [] as string[]);
  await Promise.all(
    names
      .filter((name) => name.endsWith(".json"))
      .map((name) => {
        const file = join(dir, name);
        return withFileLock(file, () => rm(file, { force: true }));
      }),
  );
}

// The URL a signed-in session is saved under. An Okta app link signs in to the
// site the SAML post landed on, so the cookies belong to that site, not to Okta.
// The landing URL supplies the site's port, which cookie domains don't carry.
export function sessionUrl(url: string, cookies: Cookie[], landingUrl: string): string {
  const site = cookies[0]?.domain;
  if (!site || site === new URL(url).hostname) return url;
  const landing = new URL(landingUrl);
  return landing.hostname === site ? `${landing.origin}/` : `https://${site}/`;
}

export async function readSession(url: string): Promise<SavedSession | undefined> {
  return readSessionFile(sessionFile(url), new URL(url).host);
}

export function cookieHeader(url: string, cookies: Cookie[]): string | undefined {
  const jar = new CookieJar(Date.now);
  for (const cookie of cookies) {
    jar.set({
      ...cookie,
      domain: cookie.domain.replace(/^\./, ""),
      path: cookie.path || "/",
      // Legacy Playwright files use -1 for session cookies.
      expires: cookie.expires !== undefined && cookie.expires > 0 ? cookie.expires : undefined,
    });
  }
  return jar.header(new URL(url));
}

export async function listSessions(): Promise<SavedSession[]> {
  const names = await readdir(sessionsDir()).catch(() => [] as string[]);
  const sessions = await Promise.all(
    names
      .filter((name) => name.endsWith(".json") && !name.endsWith(".meta.json"))
      .map((name) => readSessionFile(join(sessionsDir(), name), name.slice(0, -".json".length).replace(/_/g, ":"))),
  );
  return sessions.filter((session) => session !== undefined);
}

// Removes the session for `url` (and its associated Okta IdP session), or every
// session and cached Okta IdP session when `url` is undefined.
export async function deleteSessions(url?: string): Promise<SavedSession[]> {
  const sessions = url ? [await readSession(url)].filter((session) => session !== undefined) : await listSessions();
  const removals: Array<Promise<void>> = sessions.map(({ file }) =>
    withFileLock(file, async () => {
      await Promise.all([rm(file, { force: true }), rm(file.replace(/\.json$/, ".meta.json"), { force: true })]);
    }),
  );
  if (url === undefined) {
    removals.push(clearOktaSessions());
  } else {
    const parsed = new URL(url);
    const idpHosts = await readIdpHosts();
    const idpTargets = new Set<string>([parsed.hostname]);
    const mapped = idpHosts[parsed.host];
    if (mapped) idpTargets.add(mapped);
    const dirExists = await stat(oktaSessionsDir()).then(
      () => true,
      () => false,
    );
    if (dirExists) {
      for (const host of idpTargets) {
        const file = oktaSessionFile(host);
        removals.push(withFileLock(file, () => rm(file, { force: true })));
      }
    }
  }
  await Promise.all(removals);
  return sessions;
}

export async function readDeviceToken(url: string, idpHost?: string): Promise<string | undefined> {
  const host = new URL(url).host.toLowerCase();
  const [tokens, idpHosts] = await Promise.all([readAllDeviceTokens(), idpHost ? Promise.resolve(undefined) : readIdpHosts()]);
  const key = (idpHost ?? idpHosts?.[host])?.toLowerCase();
  return (key ? tokens[key] : undefined) ?? tokens[host];
}

// Returns a pre-upgrade device token stored under the target app/VPN host ONLY
// when the app has no `app -> idpHost` mapping yet. Post-upgrade apps (already
// mapped to an IdP) return undefined so IdP migrations never leak DT cross-host.
export async function readLegacyAppDeviceToken(url: string): Promise<string | undefined> {
  const parsed = new URL(url);
  const hostKey = parsed.host.toLowerCase();
  const hostnameKey = parsed.hostname.toLowerCase();
  const [tokens, idpHosts] = await Promise.all([readAllDeviceTokens(), readIdpHosts()]);
  if (idpHosts[hostKey] || idpHosts[hostnameKey]) return undefined;
  return tokens[hostKey] ?? tokens[hostnameKey];
}

export async function readAllDeviceTokens(): Promise<Record<string, string>> {
  const raw = await readJson<Record<string, string>>(join(dataDir(), "device-tokens.json"));
  if (!raw) return {};
  const normalized: Record<string, string> = {};
  for (const [host, token] of Object.entries(raw)) {
    if (typeof token === "string") normalized[host.toLowerCase()] = token;
  }
  return normalized;
}

export async function saveDeviceToken(url: string, token: string | undefined, idpHost?: string): Promise<void> {
  if (!token) return;
  const key = (idpHost ?? new URL(url).host).toLowerCase();
  const file = join(dataDir(), "device-tokens.json");
  await withFileLock(file, async () => {
    const raw = await readJsonForWrite<Record<string, string>>(file);
    const tokens: Record<string, string> = {};
    if (raw) {
      for (const [host, val] of Object.entries(raw)) {
        if (typeof val === "string") tokens[host.toLowerCase()] = val;
      }
    }
    if (tokens[key] === token) return;
    await writeSecret(file, { ...tokens, [key]: token });
  });
}

export async function readGpInterface(server: string): Promise<GlobalProtectInterface | undefined> {
  const map = await readJson<Record<string, string>>(join(dataDir(), "gp-interfaces.json"));
  const value = map?.[server.toLowerCase()];
  return value === "gateway" || value === "portal" ? value : undefined;
}

export async function saveGpInterface(server: string, iface: GlobalProtectInterface): Promise<void> {
  const key = server.toLowerCase();
  const file = join(dataDir(), "gp-interfaces.json");
  await withFileLock(file, async () => {
    const map = (await readJsonForWrite<Record<string, string>>(file)) ?? {};
    if (map[key] === iface) return;
    await writeSecret(file, { ...map, [key]: iface });
  });
}

async function readIdpHosts(): Promise<Record<string, string>> {
  return readJson<Record<string, string>>(join(dataDir(), "idp-hosts.json")).then((hosts) => hosts ?? {});
}

async function saveIdpHosts(entries: Array<[string, string]>): Promise<void> {
  const file = join(dataDir(), "idp-hosts.json");
  await withFileLock(file, async () => {
    const hosts = (await readJsonForWrite<Record<string, string>>(file)) ?? {};
    let changed = false;
    const next = { ...hosts };
    for (const [appHost, idpHost] of entries) {
      if (next[appHost] !== idpHost) {
        next[appHost] = idpHost;
        changed = true;
      }
    }
    if (!changed) return;
    await writeSecret(file, next);
  });
}

// `host` is URL.host, port included, as encoded in the file name.
async function readSessionFile(file: string, host: string): Promise<SavedSession | undefined> {
  const data = await readJson<Partial<Session>>(file);
  if (!data || !Array.isArray(data.cookies)) return undefined;
  const url = data.url ?? `https://${host}/`;
  const cookieHost = host.replace(/:\d+$/, "");
  const now = Date.now();
  // Old Playwright / Python files hold every host's cookies and use `-1` for
  // session cookies; keep the target's and normalize non-positive expires.
  const cookies: Cookie[] = [];
  for (const cookie of data.cookies) {
    if (!cookie || typeof cookie.name !== "string" || typeof cookie.value !== "string" || typeof cookie.domain !== "string") {
      continue;
    }
    if (cookie.domain.replace(/^\./, "") !== cookieHost) continue;
    const expires = normalizeStoredExpires(cookie.expires);
    if (expires !== undefined && expires * 1000 <= now) continue;
    cookies.push({
      ...cookie,
      domain: cookieHost,
      path: cookie.path || "/",
      expires,
      secure: Boolean(cookie.secure),
      httpOnly: Boolean(cookie.httpOnly),
    });
  }
  return { url, savedAt: data.savedAt, cookies, file };
}

async function readJson<T>(file: string): Promise<T | undefined> {
  try {
    return JSON.parse(await readFile(file, "utf8")) as T;
  } catch {
    return undefined;
  }
}

// Strict JSON reader for read-modify-write / CAS paths: returns `undefined` ONLY
// when the file does not exist (ENOENT) or holds unparseable JSON; rethrows any
// permission / I/O error (EACCES, EIO, EMFILE, ...) so a failed read NEVER wipes
// existing accounts or device tokens.
async function readJsonForWrite<T>(file: string): Promise<T | undefined> {
  let raw: string;
  try {
    raw = await readFile(file, "utf8");
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === "ENOENT") return undefined;
    throw error;
  }
  try {
    return JSON.parse(raw) as T;
  } catch {
    return undefined;
  }
}

const LOCK_TIMEOUT_MS = 10_000;
const CORRUPT_LOCK_GRACE_MS = 60_000;
const STORE_LOCKS_SYMBOL = Symbol.for("okta-auth.storeLocks");

function getInProcessLocks(): Map<string, Promise<void>> {
  const g = globalThis as Record<symbol, Map<string, Promise<void>> | undefined>;
  let map = g[STORE_LOCKS_SYMBOL];
  if (!map) {
    map = new Map();
    g[STORE_LOCKS_SYMBOL] = map;
  }
  return map;
}

interface LockPayload {
  pid: number;
  token: string;
  createdAt: number;
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    // EPERM means the process exists (owned by another user); ESRCH means dead.
    return code === "EPERM";
  }
}

type LockReadResult =
  | { status: "ok"; payload: LockPayload }
  | { status: "corrupt" }
  | { status: "unreadable" };

async function readLockPayload(lockFile: string): Promise<LockReadResult> {
  let rawText: string;
  try {
    rawText = await readFile(lockFile, "utf8");
  } catch {
    return { status: "unreadable" };
  }
  try {
    const raw = JSON.parse(rawText) as Partial<LockPayload>;
    if (
      raw &&
      typeof raw === "object" &&
      typeof raw.pid === "number" &&
      Number.isInteger(raw.pid) &&
      raw.pid > 0 &&
      typeof raw.token === "string" &&
      raw.token.length > 0
    ) {
      return {
        status: "ok",
        payload: {
          pid: raw.pid,
          token: raw.token,
          createdAt: typeof raw.createdAt === "number" ? raw.createdAt : 0,
        },
      };
    }
  } catch {
    return { status: "corrupt" };
  }
  return { status: "corrupt" };
}

const LINK_FALLBACK_CODES = new Set(["EPERM", "ENOTSUP", "EOPNOTSUPP", "EXDEV", "ENOSYS"]);
const NON_NEG_INT_RE = /^(0|[1-9][0-9]*)$/;

async function writeExclusiveLock(lockFile: string, payload: LockPayload): Promise<void> {
  const encoded = JSON.stringify(payload);
  const tmp = `${lockFile}.${process.pid}.${randomBytes(6).toString("hex")}.locktmp`;
  // Atomically publish a complete JSON lockfile via write-temp + link + unlink so
  // concurrent readers never observe an empty/half-written lockfile. Fall back to
  // O_CREAT|O_EXCL only on filesystems that disallow hardlinks.
  try {
    await writeFile(tmp, encoded, { mode: 0o600 });
    await chmod(tmp, 0o600);
    await link(tmp, lockFile);
    return;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (!code || !LINK_FALLBACK_CODES.has(code)) throw error;
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }

  const handle = await open(lockFile, "wx", 0o600);
  try {
    await handle.writeFile(encoded, "utf8");
  } catch (error) {
    await handle.close().catch(() => {});
    await rm(lockFile, { force: true }).catch(() => {});
    throw error;
  }
  await handle.close();
}

interface AbandonedLockState {
  tokens: Set<string>;
  inodesByPath: Map<string, Set<number>>;
  pending: Map<string, { lockFile: string; expectedIno?: number }>;
}

const ABANDONED_LOCK_SYMBOL = Symbol.for("okta-auth.abandonedLocks");

function getAbandonedLocks(): AbandonedLockState {
  const g = globalThis as Record<symbol, AbandonedLockState | undefined>;
  let state = g[ABANDONED_LOCK_SYMBOL];
  if (!state) {
    state = { tokens: new Set(), inodesByPath: new Map(), pending: new Map() };
    g[ABANDONED_LOCK_SYMBOL] = state;
  }
  return state;
}

function clearAbandonedLock(lockFile: string, token: string, ino?: number): void {
  const state = getAbandonedLocks();
  state.tokens.delete(token);
  const entry = state.pending.get(token);
  state.pending.delete(token);
  const targetIno = ino ?? entry?.expectedIno;
  if (targetIno !== undefined) {
    const key = resolve(lockFile);
    const inos = state.inodesByPath.get(key);
    if (inos) {
      inos.delete(targetIno);
      if (inos.size === 0) state.inodesByPath.delete(key);
    }
  }
}

function recordAbandonedLock(lockFile: string, token: string, expectedIno?: number): void {
  const state = getAbandonedLocks();
  state.tokens.add(token);
  state.pending.set(token, { lockFile, expectedIno });
  if (expectedIno !== undefined) {
    const key = resolve(lockFile);
    let inos = state.inodesByPath.get(key);
    if (!inos) {
      inos = new Set();
      state.inodesByPath.set(key, inos);
    }
    inos.add(expectedIno);
  }
}

async function unlinkOwnLockWithRetry(lockFile: string, expectedIno?: number): Promise<boolean> {
  const backoffMs = [5, 10, 20, 40, 80];
  for (let attempt = 0; attempt <= backoffMs.length; attempt++) {
    try {
      await rm(lockFile, { force: true });
      return true;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | undefined)?.code;
      if (code === "ENOENT") return true;
      if (attempt === backoffMs.length) return false;
      await new Promise((res) => setTimeout(res, backoffMs[attempt]));
      // Re-verify inode before retrying so we never unlink a replacement lock.
      if (expectedIno !== undefined) {
        try {
          const st = await stat(lockFile);
          if (st.ino !== expectedIno) return true;
        } catch (statError) {
          if ((statError as NodeJS.ErrnoException | undefined)?.code === "ENOENT") return true;
        }
      }
    }
  }
  return false;
}

async function removeOwnLock(lockFile: string, pid: number, token: string, expectedIno?: number): Promise<boolean> {
  let removed = true;
  for (let attempt = 0; attempt < 3; attempt++) {
    const current = await readLockPayload(lockFile);
    if (current.status === "ok") {
      if (current.payload.pid === pid && current.payload.token === token) {
        removed = await unlinkOwnLockWithRetry(lockFile, expectedIno);
        if (!removed) recordAbandonedLock(lockFile, token, expectedIno);
      }
      return removed;
    }
    if (current.status === "corrupt") {
      const st = await stat(lockFile).catch(() => undefined);
      if (st && expectedIno !== undefined && st.ino === expectedIno) {
        removed = await unlinkOwnLockWithRetry(lockFile, expectedIno);
        if (!removed) recordAbandonedLock(lockFile, token, expectedIno);
      }
      return removed;
    }
    // Transient I/O read failure during unlock: retry briefly.
    if (attempt < 2) {
      await new Promise((res) => setTimeout(res, 5));
    }
  }
  // Still unreadable after retries: while our live PID holds this lock, no other
  // writer can legally reclaim it. Unlink unless stat() confirms ENOENT or a
  // different inode so we NEVER strand our own live-PID lock!
  try {
    const st = await stat(lockFile);
    if (expectedIno === undefined || st.ino === expectedIno) {
      const ino = expectedIno ?? st.ino;
      removed = await unlinkOwnLockWithRetry(lockFile, ino);
      if (!removed) recordAbandonedLock(lockFile, token, ino);
    }
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code !== "ENOENT") {
      removed = await unlinkOwnLockWithRetry(lockFile, expectedIno);
      if (!removed) recordAbandonedLock(lockFile, token, expectedIno);
    }
  }
  return removed;
}

function reclaimTagFor(observedIno: number, observedPayload: LockPayload | undefined): string {
  if (!observedPayload) return `${observedIno}.corrupt`;
  const digest = createHash("sha256").update(observedPayload.token, "utf8").digest("hex").slice(0, 16);
  return `${observedIno}.${digest}`;
}

async function sweepReclaimGuards(dir: string, guardPrefix: string, maxSeq: number): Promise<void> {
  const names = await readdir(dir).catch(() => [] as string[]);
  await Promise.all(
    names.map((name) => {
      if (!name.startsWith(guardPrefix)) return Promise.resolve();
      const suffix = name.slice(guardPrefix.length);
      if (!NON_NEG_INT_RE.test(suffix)) return Promise.resolve();
      if (Number(suffix) <= maxSeq) {
        return rm(join(dir, name), { force: true }).catch(() => {});
      }
      return Promise.resolve();
    }),
  );
}

async function tryReclaimDeadLock(
  lockFile: string,
  observedPayload: LockPayload | undefined,
  observedIno: number,
): Promise<boolean> {
  // Never reclaim a lock whose owner PID is still alive!
  if (observedPayload && isPidAlive(observedPayload.pid)) return false;

  // Monotonic write-once guard chain: `<lock>.reclaim.<deadIno>.<deadHash>.<seq>`.
  // CRITICAL INVARIANT: never unlink any dead guard `.k` while `.lock` still holds
  // `(deadIno, deadHash)`. Instead, once `.k`'s owner PID is confirmed dead (or
  // corrupt > 60s), waiters race atomically (`link`) for `.{k+1}` — guaranteeing
  // at most ONE live process ever reaches `unlink(.lock)` for `(deadIno, deadHash)`.
  const dir = dirname(lockFile);
  const guardPrefix = `${basename(lockFile)}.reclaim.${reclaimTagFor(observedIno, observedPayload)}.`;
  const names = await readdir(dir).catch(() => [] as string[]);
  let maxSeq = -1;
  for (const name of names) {
    if (!name.startsWith(guardPrefix)) continue;
    const suffix = name.slice(guardPrefix.length);
    if (!NON_NEG_INT_RE.test(suffix)) continue;
    const seq = Number(suffix);
    if (seq > maxSeq) maxSeq = seq;
  }

  let nextSeq = 0;
  if (maxSeq >= 0) {
    const highestGuard = join(dir, `${guardPrefix}${maxSeq}`);
    const highestSt = await stat(highestGuard).catch(() => undefined);
    if (!highestSt) return false;
    const highestRead = await readLockPayload(highestGuard);
    // Never treat an unreadable guard (transient EACCES/EMFILE/ENOENT) as corrupt!
    if (highestRead.status === "unreadable") return false;
    if (highestRead.status === "ok") {
      const highestAbandoned =
        highestRead.payload.pid === process.pid && getAbandonedLocks().tokens.has(highestRead.payload.token);
      if (!highestAbandoned && isPidAlive(highestRead.payload.pid)) return false;
    } else if (Date.now() - highestSt.mtimeMs <= CORRUPT_LOCK_GRACE_MS) {
      return false;
    }
    nextSeq = maxSeq + 1;
  }

  const myGuard = join(dir, `${guardPrefix}${nextSeq}`);
  const reclaimToken = randomUUID();
  try {
    await writeExclusiveLock(myGuard, { pid: process.pid, token: reclaimToken, createdAt: Date.now() });
  } catch {
    return false;
  }
  const myGuardIno = await stat(myGuard).then(
    (s) => s.ino,
    () => undefined,
  );

  let lockStillMatches = false;
  let lockConfirmedGoneOrChanged = false;
  let unlinkedLock = false;
  try {
    let currentSt: Stats | undefined;
    try {
      currentSt = await stat(lockFile);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | undefined)?.code;
      if (code === "ENOENT") lockConfirmedGoneOrChanged = true;
    }
    if (currentSt) {
      if (currentSt.ino !== observedIno) {
        lockConfirmedGoneOrChanged = true;
      } else {
        const currentRead = await readLockPayload(lockFile);
        if (observedPayload) {
          if (currentRead.status === "ok") {
            if (
              currentRead.payload.pid === observedPayload.pid &&
              currentRead.payload.token === observedPayload.token &&
              !isPidAlive(currentRead.payload.pid)
            ) {
              lockStillMatches = true;
            } else {
              lockConfirmedGoneOrChanged = true;
            }
          } else if (currentRead.status === "corrupt") {
            lockConfirmedGoneOrChanged = true;
          }
        } else if (currentRead.status === "corrupt") {
          if (Date.now() - currentSt.mtimeMs > CORRUPT_LOCK_GRACE_MS) {
            lockStillMatches = true;
          }
        } else if (currentRead.status === "ok") {
          lockConfirmedGoneOrChanged = true;
        }
      }
    }
    if (lockStillMatches) {
      await rm(lockFile, { force: true });
      unlinkedLock = true;
    }
    return unlinkedLock;
  } catch {
    return false;
  } finally {
    // Only sweep guard chain `.0..nextSeq` AFTER `.lock` is unlinked or confirmed
    // gone/changed (never sweep earlier dead guards on a transient I/O read error)!
    if (unlinkedLock || lockConfirmedGoneOrChanged) {
      await sweepReclaimGuards(dir, guardPrefix, nextSeq);
    } else {
      await removeOwnLock(myGuard, process.pid, reclaimToken, myGuardIno);
    }
  }
}

// Unified cross-process + in-process lock protocol shared with Python (`session_store.py`):
// atomic write-tmp + link `.lock` JSON `{ pid, token, createdAt }`, removed in `finally`,
// with PID-liveness monotonic-guard reclaim (never reclaiming live or unreadable locks).
async function withFileLock<T>(targetFile: string, fn: () => Promise<T>): Promise<T> {
  const lockFile = `${targetFile}.lock`;
  const key = resolve(lockFile);
  const inProcessLocks = getInProcessLocks();
  const previous = inProcessLocks.get(key) ?? Promise.resolve();
  let releaseInProcess!: () => void;
  const currentInProcess = new Promise<void>((res) => {
    releaseInProcess = res;
  });
  const chained = previous.then(() => currentInProcess);
  inProcessLocks.set(key, chained);

  await previous;
  try {
    await mkdir(join(targetFile, ".."), { recursive: true, mode: 0o700 });
    const myToken = randomUUID();
    const deadline = Date.now() + LOCK_TIMEOUT_MS;
    while (true) {
      try {
        await writeExclusiveLock(lockFile, { pid: process.pid, token: myToken, createdAt: Date.now() });
        break;
      } catch (error) {
        const code = (error as NodeJS.ErrnoException | undefined)?.code;
        if (code !== "EEXIST") throw error;
        const st = await stat(lockFile).catch(() => undefined);
        const read = await readLockPayload(lockFile);
        const abandoned = getAbandonedLocks();
        let reclaimed = false;
        if (read.status === "ok") {
          if (read.payload.pid === process.pid && abandoned.tokens.has(read.payload.token)) {
            // Our own process previously failed to unlink this released lock (e.g.
            // persistent transient EIO during unlock): reclaim it strictly inside
            // this per-file in-process mutex!
            const targetIno = st?.ino ?? abandoned.pending.get(read.payload.token)?.expectedIno;
            reclaimed = await unlinkOwnLockWithRetry(lockFile, targetIno);
            if (reclaimed) clearAbandonedLock(lockFile, read.payload.token, targetIno);
          } else if (!isPidAlive(read.payload.pid) && st) {
            reclaimed = await tryReclaimDeadLock(lockFile, read.payload, st.ino);
          }
        } else if (st && abandoned.inodesByPath.get(key)?.has(st.ino)) {
          reclaimed = await unlinkOwnLockWithRetry(lockFile, st.ino);
          if (reclaimed) {
            abandoned.inodesByPath.get(key)?.delete(st.ino);
            for (const [tok, entry] of [...abandoned.pending.entries()]) {
              if (resolve(entry.lockFile) === key && entry.expectedIno === st.ino) {
                clearAbandonedLock(lockFile, tok, st.ino);
              }
            }
          }
        } else if (read.status === "corrupt" && st && Date.now() - st.mtimeMs > CORRUPT_LOCK_GRACE_MS) {
          reclaimed = await tryReclaimDeadLock(lockFile, undefined, st.ino);
        }
        // Note: read.status === "unreadable" -> transient I/O error; NEVER reclaim!
        if (Date.now() >= deadline) {
          throw new Error(`timed out waiting for lock ${lockFile}`);
        }
        if (reclaimed) continue;
        await new Promise((res) => setTimeout(res, 5 + Math.floor(Math.random() * 15)));
      }
    }
    const myIno = await stat(lockFile).then(
      (s) => s.ino,
      () => undefined,
    );
    try {
      return await fn();
    } finally {
      await removeOwnLock(lockFile, process.pid, myToken, myIno);
    }
  } finally {
    releaseInProcess();
    if (inProcessLocks.get(key) === chained) {
      inProcessLocks.delete(key);
    }
  }
}

async function writeSecret(file: string, data: unknown): Promise<void> {
  await mkdir(join(file, ".."), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    await writeFile(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
    // writeFile's mode only applies to new files.
    await chmod(tmp, 0o600);
    await rename(tmp, file);
  } catch (error) {
    await rm(tmp, { force: true }).catch(() => {});
    throw error;
  }
}
