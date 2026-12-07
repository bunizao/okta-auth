import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, stat, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeEach, describe, expect, it } from "vitest";
import {
  cookieHeader,
  deleteOktaSessionAccount,
  deleteSessions,
  listSessions,
  readDeviceToken,
  readLegacyAppDeviceToken,
  readOktaSession,
  readOktaSessionInfo,
  readSession,
  saveDeviceToken,
  saveOktaSession,
  saveSession,
  sessionUrl,
} from "../src/cli/store.js";
import { signInAndSave } from "../src/cli/login.js";
import { OktaSignInError, signIn, type Cookie } from "../src/index.js";
import { fakeSso, OKTA, ONTRACK, ONTRACK_APP, ONTRACK_LANDING, PASSWORD, TARGET, TOTP_SECRET, USERNAME } from "./fake-sso.js";

const URL_A = "https://learning.example.edu/login/index.php";
const cookie = (name: string, domain = "learning.example.edu", expires?: number): Cookie => ({
  name,
  value: `${name}-value`,
  domain,
  path: "/",
  expires,
  secure: true,
  httpOnly: true,
});

let home: string;
beforeEach(async () => {
  home = await mkdtemp(join(tmpdir(), "okta-auth-"));
  process.env.OKTA_AUTH_HOME = home;
});

describe("session store", () => {
  it("exports only path-matching cookies from legacy sessions", async () => {
    const url = "https://learning.example.edu/app/page";
    await saveSession(url, [
      { ...cookie("session", ".learning.example.edu", -1), value: "root" },
      { ...cookie("session"), value: "app", path: "/app" },
      { ...cookie("other"), path: "/other" },
    ]);
    const session = (await readSession(url))!;

    expect(cookieHeader(url, session.cookies)).toBe("session=app; session=root");
    expect(cookieHeader("https://learning.example.edu/", session.cookies)).toBe("session=root");
    // JSON export retains the complete live cookie list for cookie-aware clients.
    expect(session.cookies).toHaveLength(3);
  });

  it("saves sessions readable only by the user", async () => {
    const file = await saveSession(URL_A, [cookie("MoodleSession")]);

    expect(file).toBe(join(home, "sessions", "learning.example.edu.json"));
    expect((await stat(file)).mode & 0o777).toBe(0o600);
    expect((await stat(join(home, "sessions"))).mode & 0o777).toBe(0o700);
    expect((await readSession(URL_A))?.cookies.map((c) => c.name)).toEqual(["MoodleSession"]);
  });

  it("reads the Python version's Playwright files, keeping only live target cookies", async () => {
    await saveSession(URL_A, []);
    const legacy = {
      cookies: [
        cookie("MoodleSession", "learning.example.edu", -1),
        cookie("old", "learning.example.edu", 1),
        cookie("DT", "example.okta.com"),
      ],
      origins: [],
    };
    await writeFile(join(home, "sessions", "learning.example.edu.json"), JSON.stringify(legacy));

    const [session] = await listSessions();
    expect(session?.url).toBe("https://learning.example.edu/");
    expect(session?.cookies.map((c) => c.name)).toEqual(["MoodleSession"]);
  });

  it("logs out without forgetting the device", async () => {
    await saveSession(URL_A, [cookie("MoodleSession")]);
    await saveDeviceToken(URL_A, "dt-1");

    expect((await deleteSessions(URL_A)).map((session) => session.url)).toEqual([URL_A]);
    expect(await readSession(URL_A)).toBeUndefined();
    expect(await readDeviceToken(URL_A)).toBe("dt-1");
    expect(JSON.parse(await readFile(join(home, "device-tokens.json"), "utf8"))).toEqual({ "learning.example.edu": "dt-1" });
  });

  it("saves an Okta app link's session under the site it landed on", () => {
    const appLink = "https://example.okta.com/app/example_ontrack/exk3/sso/saml";
    const landing = "https://ontrack.example.edu/sign_in";
    expect(sessionUrl(appLink, [cookie("doubtfire", "ontrack.example.edu")], landing)).toBe("https://ontrack.example.edu/");
    expect(sessionUrl(URL_A, [cookie("MoodleSession")], URL_A)).toBe(URL_A);
    expect(sessionUrl(appLink, [], appLink)).toBe(appLink);
  });

  it("keeps the port of an Okta app link's landing site in the session key", async () => {
    const appLink = "https://example.okta.com/app/example_ontrack/exk3/sso/saml";
    const url = sessionUrl(appLink, [cookie("doubtfire", "ontrack.example.edu")], "https://ontrack.example.edu:8443/sign_in");
    expect(url).toBe("https://ontrack.example.edu:8443/");

    await saveSession(url, [cookie("doubtfire", "ontrack.example.edu")]);
    expect((await readSession("https://ontrack.example.edu:8443/api"))?.cookies.map((c) => c.name)).toEqual(["doubtfire"]);
  });

  it("saves no session for an app that sets no cookies, but keeps the device token", async () => {
    // Like the real OnTrack: a one-time token in the landing URL, no cookies.
    const fake = fakeSso({ now: Date.now, oktaSession: true });
    fake.setOverride(({ method, url }) =>
      method === "POST" && url.hostname === ONTRACK && url.pathname === "/api/auth/jwt"
        ? new Response(null, { status: 302, headers: { location: ONTRACK_LANDING } })
        : undefined,
    );
    const error = await signInAndSave(ONTRACK_APP, { username: USERNAME, password: PASSWORD }, () => {}, fake.fetch).then(
      () => undefined,
      (failure: unknown) => failure,
    );

    expect(error).toBeInstanceOf(OktaSignInError);
    expect((error as OktaSignInError).code).toBe("handoff_failed");
    expect((error as OktaSignInError).message).not.toContain("authToken");
    expect(await listSessions()).toEqual([]);
    expect(await readDeviceToken(ONTRACK_APP)).toBe("dt-1");
  });

  it("persists oktaSession per (idpHost, account) and reuses default account across apps without credentials or MFA", async () => {
    const fake = fakeSso({ now: Date.now });
    await signInAndSave(
      TARGET,
      async () => ({ username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET }),
      () => {},
      fake.fetch,
    );

    const oktaCookies = await readOktaSession(ONTRACK_APP);
    expect(oktaCookies.map((c) => c.name)).toEqual(["JSESSIONID", "sid"]);
    expect((await stat(join(home, "okta-sessions", `${OKTA}.json`))).mode & 0o777).toBe(0o600);
    // Device token is keyed by idpHost and shared across apps.
    expect(JSON.parse(await readFile(join(home, "device-tokens.json"), "utf8"))).toEqual({ [OKTA]: "dt-1" });

    fake.requests.length = 0;
    let credLoads = 0;
    await signInAndSave(
      ONTRACK_APP,
      async () => {
        credLoads++;
        return { username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET };
      },
      () => {},
      fake.fetch,
    );
    expect(credLoads).toBe(0);
    expect(fake.requests.filter((r) => r.url.pathname.startsWith("/idp/idx/"))).toEqual([]);
    expect(fake.requests.filter((r) => r.url.hostname === OKTA).every((r) => r.cookies.get("DT") === "dt-1")).toBe(true);
  });

  it("reads legacy app-host keys from device-tokens.json as fallback", async () => {
    await writeFile(join(home, "device-tokens.json"), JSON.stringify({ "learning.example.edu": "dt-legacy" }));
    expect(await readDeviceToken(URL_A)).toBe("dt-legacy");
  });

  it("persists error.deviceToken keyed by idpHost when sign-in fails", async () => {
    const fake = fakeSso({ now: Date.now });
    const error = await signInAndSave(
      TARGET,
      { username: USERNAME, password: "wrong password" },
      () => {},
      fake.fetch,
    ).then(
      () => undefined,
      (failure: unknown) => failure,
    );
    expect(error).toBeInstanceOf(OktaSignInError);
    expect(JSON.parse(await readFile(join(home, "device-tokens.json"), "utf8"))).toEqual({ [OKTA]: "dt-1" });
  });

  it("isolates persisted oktaSession by (idpHost, account) so one-off Bob never replaces default Alice", async () => {
    const fake = fakeSso({ now: Date.now });
    // 1. Alice signs in via the default account flow.
    await signInAndSave(
      TARGET,
      async () => ({ username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET }),
      () => {},
      fake.fetch,
    );

    const savedOkta = JSON.parse(await readFile(join(home, "okta-sessions", `${OKTA}.json`), "utf8")) as {
      defaultAccount?: string;
      accounts?: Record<string, { cookies: Cookie[] }>;
    };
    expect(savedOkta.defaultAccount).toBe(USERNAME.toLowerCase());
    expect(Object.keys(savedOkta.accounts ?? {})).toEqual([USERNAME.toLowerCase()]);

    // 2. One-off login as Bob succeeds with Bob's own sid and must NOT overwrite Alice's slot or defaultAccount.
    const bobFake = fakeSso({ now: Date.now, oktaSession: true });
    const baseBobFetch = bobFake.fetch;
    const bobSidFetch: typeof bobFake.fetch = async (input, init) => {
      const res = await baseBobFetch(input, init);
      if (new URL(input).hostname !== OKTA) return res;
      const headers = new Headers(res.headers);
      headers.append("set-cookie", "sid=bob-session; Path=/; Secure; HttpOnly");
      return new Response(res.body, { status: res.status, headers });
    };
    await signInAndSave(
      TARGET,
      { username: "bob@example.edu", password: PASSWORD, totpSecret: TOTP_SECRET },
      () => {},
      bobSidFetch,
    );
    // Bob did not receive Alice's sid cookie.
    expect(bobFake.requests.filter((r) => r.url.hostname === OKTA).every((r) => r.cookies.get("sid") !== "okta-session")).toBe(true);

    // Both slots coexist, and defaultAccount is STILL Alice!
    const afterBob = JSON.parse(await readFile(join(home, "okta-sessions", `${OKTA}.json`), "utf8")) as {
      defaultAccount?: string;
      accounts?: Record<string, { cookies: Cookie[] }>;
    };
    expect(afterBob.defaultAccount).toBe(USERNAME.toLowerCase());
    expect(Object.keys(afterBob.accounts ?? {}).sort()).toEqual(["bob@example.edu", USERNAME.toLowerCase()].sort());

    // 3. Next default login reuses Alice's sid, NEVER Bob's!
    const defaultCookies = await readOktaSession(ONTRACK_APP);
    expect(defaultCookies.find((c) => c.name === "sid")?.value).toBe("okta-session");

    // 4. Explicit Bob lookup gets Bob's sid, and explicit Alice (case-insensitive) gets Alice's sid.
    const bobCookies = await readOktaSession(ONTRACK_APP, { username: "BOB@example.edu", explicitCredentials: true });
    expect(bobCookies.find((c) => c.name === "sid")?.value).toBe("bob-session");
    const aliceCookies = await readOktaSession(ONTRACK_APP, { username: USERNAME.toUpperCase(), explicitCredentials: true });
    expect(aliceCookies.find((c) => c.name === "sid")?.value).toBe("okta-session");

    // 5. Same applies when OKTA_USERNAME env var selects an unknown user Carol with a lazy resolver.
    fake.requests.length = 0;
    const prevEnvUser = process.env.OKTA_USERNAME;
    process.env.OKTA_USERNAME = "carol@example.edu";
    let lazyLoads = 0;
    try {
      await signInAndSave(
        ONTRACK_APP,
        async () => {
          lazyLoads++;
          return { username: "carol@example.edu", password: PASSWORD, totpSecret: TOTP_SECRET };
        },
        () => {},
        fake.fetch,
      ).catch(() => {});
    } finally {
      if (prevEnvUser === undefined) delete process.env.OKTA_USERNAME;
      else process.env.OKTA_USERNAME = prevEnvUser;
    }
    expect(lazyLoads).toBe(1);
    expect(fake.requests.filter((r) => r.url.hostname === OKTA).every((r) => !r.cookies.has("sid"))).toBe(true);
  });

  it("never loads a one-off account's oktaSession on a subsequent default login when no default was saved", async () => {
    const fake = fakeSso({ now: Date.now });
    await signInAndSave(
      TARGET,
      { username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET },
      () => {},
      fake.fetch,
    );
    // One-off login did not set defaultAccount, so default lookup returns empty.
    expect(await readOktaSession(TARGET)).toEqual([]);
  });

  it("evicts a rejected cached IdP session on pre-IDX 401 so the next login recovers cleanly", async () => {
    const fake = fakeSso({ now: Date.now });
    // Seed default Alice session + one-off Bob session.
    await signInAndSave(
      TARGET,
      async () => ({ username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET }),
      () => {},
      fake.fetch,
    );
    const bobFake = fakeSso({ now: Date.now, oktaSession: true });
    await signInAndSave(
      TARGET,
      { username: "bob@example.edu", password: PASSWORD, totpSecret: TOTP_SECRET },
      () => {},
      bobFake.fetch,
    );

    // Okta rejects Alice's cached sid with HTTP 401 before IDX (e.g. session revoked server-side).
    let rejectedOnce = false;
    fake.setOverride((req) => {
      if (!rejectedOnce && req.url.hostname === OKTA && req.cookies.get("sid") === "okta-session") {
        rejectedOnce = true;
        return new Response("session revoked", { status: 401 });
      }
      return undefined;
    });
    const err = await signInAndSave(
      TARGET,
      async () => ({ username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET }),
      () => {},
      fake.fetch,
    ).then(
      () => undefined,
      (failure: unknown) => failure,
    );
    expect(err).toBeInstanceOf(OktaSignInError);
    expect((err as OktaSignInError).code).toBe("http_401");
    expect((err as OktaSignInError).oktaSessionRejected).toBe(true);

    // Alice's slot was evicted, Bob's slot & deviceToken were preserved.
    expect(await readOktaSession(TARGET)).toEqual([]);
    expect(await readOktaSession(TARGET, { username: "bob@example.edu", explicitCredentials: true })).toHaveLength(1);
    expect(await readDeviceToken(TARGET)).toBe("dt-1");

    // Next attempt runs clean IDX (initial request to Okta sends NO sid) and recovers!
    fake.requests.length = 0;
    const recovered = await signInAndSave(
      TARGET,
      async () => ({ username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET }),
      () => {},
      fake.fetch,
    );
    expect(recovered.cookies).toBe(2);
    const firstOktaReq = fake.requests.find((r) => r.url.hostname === OKTA)!;
    expect(firstOktaReq.cookies.has("sid")).toBe(false);
  });

  it("refuses to reuse a legacy okta-session file without username when explicit credentials are provided", async () => {
    const fake = fakeSso({ now: Date.now });
    await signInAndSave(
      TARGET,
      async () => ({ username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET }),
      () => {},
      fake.fetch,
    );
    const oktaFile = join(home, "okta-sessions", `${OKTA}.json`);
    await writeFile(
      oktaFile,
      JSON.stringify({ host: OKTA, savedAt: new Date().toISOString(), cookies: [cookie("sid", OKTA)] }),
    );

    expect(await readOktaSession(TARGET, { username: USERNAME, explicitCredentials: true })).toEqual([]);
    expect(await readOktaSession(TARGET, { explicitCredentials: true })).toEqual([]);
    expect(await readOktaSession(TARGET)).toEqual([]);
  });

  it("clears all account slots in the associated okta-session on targeted logout while preserving deviceToken", async () => {
    const fake = fakeSso({ now: Date.now });
    await signInAndSave(
      TARGET,
      async () => ({ username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET }),
      () => {},
      fake.fetch,
    );
    expect(await readOktaSession(TARGET)).toHaveLength(2);

    await deleteSessions(TARGET);
    expect(await readSession(TARGET)).toBeUndefined();
    expect(await readOktaSession(TARGET)).toEqual([]);
    expect(await readOktaSession(TARGET, { username: USERNAME, explicitCredentials: true })).toEqual([]);
    expect(await readDeviceToken(TARGET)).toBe("dt-1");
  });

  it("keys deviceToken under idpHost even when Okta returns an empty oktaSession", async () => {
    const fake = fakeSso({ now: Date.now, oktaSession: true });
    const baseFetch = fake.fetch;
    const stripSessionCookies: typeof fake.fetch = async (input, init) => {
      const res = await baseFetch(input, init);
      if (new URL(input).hostname !== OKTA) return res;
      const headers = new Headers();
      for (const [k, v] of res.headers.entries()) {
        if (k.toLowerCase() !== "set-cookie") headers.append(k, v);
      }
      for (const sc of res.headers.getSetCookie()) {
        if (sc.startsWith("DT=")) headers.append("set-cookie", sc);
      }
      return new Response(res.body, { status: res.status, headers });
    };
    await signInAndSave(
      TARGET,
      { username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET },
      () => {},
      stripSessionCookies,
    );
    expect(JSON.parse(await readFile(join(home, "device-tokens.json"), "utf8"))).toEqual({ [OKTA]: "dt-1" });
    expect(await readOktaSession(TARGET)).toEqual([]);
  });

  it("serializes concurrent saveOktaSession writes on the same IdP without losing slots or defaultAccount", async () => {
    const users = Array.from({ length: 8 }, (_, i) => `user${i}@example.edu`);
    await Promise.all([
      saveOktaSession(
        [{ ...cookie("sid", OKTA), value: "alice-sid" }],
        TARGET,
        USERNAME,
        OKTA,
        { isDefaultAccount: true },
      ),
      ...users.map((user, idx) =>
        saveOktaSession(
          [{ ...cookie("sid", OKTA), value: `sid-${idx}` }],
          TARGET,
          user,
          OKTA,
          { isDefaultAccount: false },
        ),
      ),
    ]);

    const saved = JSON.parse(await readFile(join(home, "okta-sessions", `${OKTA}.json`), "utf8")) as {
      defaultAccount?: string;
      accounts: Record<string, { cookies: Cookie[] }>;
    };
    expect(saved.defaultAccount).toBe(USERNAME.toLowerCase());
    expect(Object.keys(saved.accounts).sort()).toEqual([USERNAME.toLowerCase(), ...users].sort());
    expect(saved.accounts[USERNAME.toLowerCase()]?.cookies[0]?.value).toBe("alice-sid");
  });

  it("evicts only the rejecting IdP host when a redirect hops from IdP A to IdP B and B returns 403", async () => {
    const idpB = "idp-b.okta.com";
    await saveDeviceToken(TARGET, "dt-a", OKTA);
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "sid-a" }], undefined, USERNAME, OKTA, {
      isDefaultAccount: true,
    });
    await saveOktaSession([{ ...cookie("sid", idpB), value: "sid-b" }], undefined, USERNAME, idpB, {
      isDefaultAccount: true,
    });

    const fake = fakeSso({ now: Date.now });
    const baseFetch = fake.fetch;
    const hopFetch: typeof fake.fetch = async (input, init) => {
      const url = new URL(input);
      if (url.hostname === OKTA && url.pathname.includes("/sso/saml")) {
        return new Response(null, {
          status: 302,
          headers: {
            location: `https://${idpB}/app/migrated/sso/saml`,
            "set-cookie": "DT=dt-a-fresh; Path=/; Secure; HttpOnly",
          },
        });
      }
      if (url.hostname === idpB) {
        return new Response("Forbidden", { status: 403 });
      }
      return baseFetch(input, init);
    };

    const err = await signInAndSave(
      TARGET,
      async () => ({ username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET }),
      () => {},
      hopFetch,
    ).then(
      () => undefined,
      (failure: unknown) => failure,
    );

    expect(err).toBeInstanceOf(OktaSignInError);
    expect((err as OktaSignInError).idpHost).toBe(idpB);
    expect((err as OktaSignInError).oktaSessionRejected).toBe(true);
    // IdP B's slot was evicted, while IdP A's slot and device token stayed intact (never saved under B).
    await expect(stat(join(home, "okta-sessions", `${idpB}.json`))).rejects.toMatchObject({ code: "ENOENT" });
    expect((await readOktaSession()).map((c) => `${c.domain}:${c.value}`)).toEqual([`${OKTA}:sid-a`]);
    const tokens = JSON.parse(await readFile(join(home, "device-tokens.json"), "utf8")) as Record<string, string>;
    expect(tokens[OKTA]).toBe("dt-a");
    expect(tokens[idpB]).toBeUndefined();
  });

  it("does not send a previous IdP host's device token after an app migrates to a new IdP", async () => {
    const idpB = "idp-b.okta.com";
    await saveDeviceToken(TARGET, "dt-from-a", OKTA);
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "sid-a" }], TARGET, USERNAME, OKTA, {
      isDefaultAccount: true,
    });

    const fake = fakeSso({ now: Date.now });
    const baseFetch = fake.fetch;
    const seenAtB: string[] = [];
    const migratedFetch: typeof fake.fetch = async (input, init) => {
      const url = new URL(input);
      const cookieHdr = new Headers(init?.headers).get("cookie") ?? "";
      if (url.hostname === new URL(TARGET).hostname && url.pathname === "/login/index.php") {
        const res = await baseFetch(input, init);
        const loc = res.headers.get("location");
        if (loc && loc.includes(OKTA)) {
          const headers = new Headers(res.headers);
          headers.set("location", loc.replace(OKTA, idpB));
          return new Response(res.body, { status: res.status, headers });
        }
        return res;
      }
      if (url.hostname === idpB) {
        seenAtB.push(cookieHdr);
        const proxied = await baseFetch(input.replace(idpB, OKTA), init);
        const headers = new Headers(proxied.headers);
        const loc = headers.get("location");
        if (loc) headers.set("location", loc.replaceAll(OKTA, idpB));
        const body = (await proxied.text()).replaceAll(OKTA, idpB);
        return new Response(body, { status: proxied.status, headers });
      }
      return baseFetch(input, init);
    };

    const res = await signInAndSave(
      TARGET,
      { username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET },
      () => {},
      migratedFetch,
    );
    expect(res.cookies).toBeGreaterThan(0);
    // IdP B must NEVER receive IdP A's `dt-from-a` device token!
    expect(seenAtB.length).toBeGreaterThan(0);
    expect(seenAtB.every((hdr) => !hdr.includes("dt-from-a"))).toBe(true);
    const tokens = JSON.parse(await readFile(join(home, "device-tokens.json"), "utf8")) as Record<string, string>;
    expect(tokens[OKTA]).toBe("dt-from-a");
    expect(tokens[idpB]).toBe("dt-1");
  });

  it("loads and reuses Python-saved Okta session cookies with Playwright expires: -1 sentinel", async () => {
    // Write a Python-format okta-sessions/{OKTA}.json where session cookies have `expires: -1`.
    const oktaDir = join(home, "okta-sessions");
    await saveOktaSession([cookie("placeholder", OKTA)], TARGET, USERNAME, OKTA, { isDefaultAccount: true });
    await writeFile(
      join(oktaDir, `${OKTA}.json`),
      JSON.stringify({
        host: OKTA,
        defaultAccount: USERNAME.toLowerCase(),
        accounts: {
          [USERNAME.toLowerCase()]: {
            savedAt: "2026-12-07T00:00:00Z",
            cookies: [
              {
                name: "sid",
                value: "okta-session",
                domain: OKTA,
                path: "/",
                expires: -1,
                httpOnly: true,
                secure: true,
              },
            ],
          },
        },
      }),
    );

    const loaded = await readOktaSession(TARGET);
    expect(loaded).toHaveLength(1);
    expect(loaded[0]?.expires).toBeUndefined();

    // Sign in using the Python-saved session cookie without touching IDX or credentials!
    const fake = fakeSso({ now: Date.now });
    let credLoads = 0;
    const saved = await signInAndSave(
      ONTRACK_APP,
      async () => {
        credLoads++;
        return { username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET };
      },
      () => {},
      fake.fetch,
    );
    expect(saved.cookies).toBeGreaterThan(0);
    expect(credLoads).toBe(0);
    expect(fake.requests.filter((r) => r.url.pathname.startsWith("/idp/idx/"))).toHaveLength(0);
  });

  it("switches confirmed idpHost from IdP A to IdP B during cross-IdP redirect and persists IdP B's session and DT", async () => {
    const idpB = "idp-b.okta.com";
    await saveDeviceToken(TARGET, "dt-a", OKTA);
    await saveDeviceToken(`https://${idpB}/`, "dt-b", idpB);

    const fake = fakeSso({ now: Date.now });
    const baseFetch = fake.fetch;
    const seenAtB: string[] = [];
    const crossIdpFetch: typeof fake.fetch = async (input, init) => {
      const url = new URL(input);
      const cookieHdr = new Headers(init?.headers).get("cookie") ?? "";
      if (url.hostname === OKTA && url.pathname.includes("/sso/saml")) {
        return new Response(null, {
          status: 302,
          headers: { location: `https://${idpB}/app/example_moodle/exk1/sso/saml?SAMLRequest=migrated` },
        });
      }
      if (url.hostname === idpB) {
        seenAtB.push(cookieHdr);
        const proxied = await baseFetch(input.replace(idpB, OKTA), init);
        const headers = new Headers(proxied.headers);
        const loc = headers.get("location");
        if (loc) headers.set("location", loc.replaceAll(OKTA, idpB));
        const body = (await proxied.text()).replaceAll(OKTA, idpB);
        return new Response(body, { status: proxied.status, headers });
      }
      return baseFetch(input, init);
    };

    const res = await signInAndSave(
      TARGET,
      { username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET },
      () => {},
      crossIdpFetch,
    );
    expect(res.cookies).toBeGreaterThan(0);
    // IdP B received its own dt-b (NEVER dt-a) and its Okta session was saved under idp-b.okta.com!
    expect(seenAtB.length).toBeGreaterThan(0);
    expect(seenAtB.every((hdr) => hdr.includes("DT=dt-b") && !hdr.includes("dt-a"))).toBe(true);
    const idpBSaved = await readOktaSession(`https://${idpB}/`, { username: USERNAME, explicitCredentials: true });
    expect(idpBSaved.length).toBeGreaterThan(0);
    expect(idpBSaved.every((c) => c.domain === idpB)).toBe(true);
  });

  it("reclaims a dead-PID lockfile safely under concurrent writers without losing slots", async () => {
    const oktaDir = join(home, "okta-sessions");
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "seed" }], TARGET, "seed@example.edu", OKTA);
    const lockFile = join(oktaDir, `${OKTA}.json.lock`);
    await writeFile(lockFile, JSON.stringify({ pid: 999_999_99, token: "dead-owner", createdAt: Date.now() - 1000 }));

    await Promise.all([
      saveOktaSession([{ ...cookie("sid", OKTA), value: "alice-sid" }], TARGET, USERNAME, OKTA, {
        isDefaultAccount: true,
      }),
      saveOktaSession([{ ...cookie("sid", OKTA), value: "bob-sid" }], TARGET, "bob@example.edu", OKTA, {
        isDefaultAccount: false,
      }),
    ]);

    const saved = JSON.parse(await readFile(join(oktaDir, `${OKTA}.json`), "utf8")) as {
      defaultAccount?: string;
      accounts: Record<string, { cookies: Cookie[] }>;
    };
    expect(saved.defaultAccount).toBe(USERNAME.toLowerCase());
    expect(Object.keys(saved.accounts).sort()).toEqual(["bob@example.edu", "seed@example.edu", USERNAME.toLowerCase()].sort());
    await expect(stat(lockFile)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("never reclaims a live-PID lockfile even when old, and reclaims corrupt locks only after 60s", async () => {
    const oktaDir = join(home, "okta-sessions");
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "seed" }], TARGET, "seed@example.edu", OKTA);
    const lockFile = join(oktaDir, `${OKTA}.json.lock`);

    // 1. Live PID lock backdated by 2 minutes must NOT be unlinked while owner PID is alive.
    const livePayload = JSON.stringify({ pid: process.pid, token: "live-owner", createdAt: Date.now() - 120_000 });
    await writeFile(lockFile, livePayload);
    const oldDate = new Date(Date.now() - 120_000);
    await utimes(lockFile, oldDate, oldDate);

    let stillOwnedAfterWait = false;
    const writePromise = saveOktaSession([{ ...cookie("sid", OKTA), value: "alice-sid" }], TARGET, USERNAME, OKTA, {
      isDefaultAccount: true,
    });
    await new Promise((res) => setTimeout(res, 60));
    const observed = await readFile(lockFile, "utf8").catch(() => "");
    stillOwnedAfterWait = observed === livePayload;
    await rm(lockFile, { force: true });
    await writePromise;
    expect(stillOwnedAfterWait).toBe(true);
    await expect(stat(lockFile)).rejects.toMatchObject({ code: "ENOENT" });

    // 2. Corrupt/empty lockfile older than 60s IS reclaimed cleanly.
    await writeFile(lockFile, "");
    const corruptOld = new Date(Date.now() - 70_000);
    await utimes(lockFile, corruptOld, corruptOld);
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "bob-sid" }], TARGET, "bob@example.edu", OKTA);
    await expect(stat(lockFile)).rejects.toMatchObject({ code: "ENOENT" });
    expect((await readOktaSession(TARGET, { username: "bob@example.edu", explicitCredentials: true })).map((c) => c.value)).toEqual([
      "bob-sid",
    ]);
  });

  it("records the last IdP host B on an OIDC app -> A -> B -> app bounce", async () => {
    const idpA = "idp-a.okta.com";
    const idpB = "idp-b.okta.com";
    const app = "https://oidc-app.example.edu/dashboard";
    await saveOktaSession([{ ...cookie("sid", idpA), value: "a-sid" }], undefined, USERNAME, idpA, {
      isDefaultAccount: true,
    });
    await saveOktaSession([{ ...cookie("sid", idpB), value: "b-sid" }], undefined, USERNAME, idpB, {
      isDefaultAccount: true,
    });
    await saveDeviceToken(`https://${idpA}/`, "dt-a", idpA);
    await saveDeviceToken(`https://${idpB}/`, "dt-b", idpB);

    let appAuthed = false;
    const oidcFetch: typeof fetch = async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const cookieHdr = new Headers(init?.headers).get("cookie") ?? "";
      if (url.hostname === "oidc-app.example.edu" && url.pathname === "/dashboard") {
        if (appAuthed && cookieHdr.includes("app_sess=ok")) {
          return new Response("<html>Dashboard</html>", { status: 200 });
        }
        return new Response("", {
          status: 302,
          headers: { location: `https://${idpA}/oauth2/v1/authorize?client_id=1` },
        });
      }
      if (url.hostname === idpA) {
        return new Response("", {
          status: 302,
          headers: { location: `https://${idpB}/oauth2/v1/authorize?client_id=2` },
        });
      }
      if (url.hostname === idpB) {
        const headers = new Headers({ location: "https://oidc-app.example.edu/callback?code=abc" });
        headers.append("set-cookie", "sid=b-fresh; Path=/; Secure; HttpOnly");
        headers.append("set-cookie", "DT=dt-b-rotated; Path=/; Secure; HttpOnly");
        return new Response("", { status: 302, headers });
      }
      if (url.hostname === "oidc-app.example.edu" && url.pathname === "/callback") {
        appAuthed = true;
        return new Response("<html>Welcome</html>", {
          status: 200,
          headers: { "set-cookie": "app_sess=ok; Path=/; Secure; HttpOnly" },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const res = await signInAndSave(
      app,
      async () => {
        throw new Error("should not ask for credentials on OIDC bounce");
      },
      () => {},
      oidcFetch as Parameters<typeof signInAndSave>[3],
    );
    expect(res.cookies).toBeGreaterThan(0);
    // Persisted IdP mapping and refreshed cookies/DT must belong to B (the final IdP in the bounce), not A.
    const idpMap = JSON.parse(await readFile(join(home, "idp-hosts.json"), "utf8")) as Record<string, string>;
    expect(idpMap["oidc-app.example.edu"]).toBe(idpB);
    expect((await readOktaSession(`https://${idpB}/`)).map((c) => c.value)).toEqual(["b-fresh"]);
    expect(await readDeviceToken(`https://${idpB}/`, idpB)).toBe("dt-b-rotated");
    expect((await readOktaSession(`https://${idpA}/`)).map((c) => c.value)).toEqual(["a-sid"]);
  });

  it("assigns strictly unique revisions across rapid same-millisecond saves for CAS eviction", async () => {
    const revisions: string[] = [];
    for (let i = 0; i < 3; i++) {
      await saveOktaSession([{ ...cookie("sid", OKTA), value: `sid-${i}` }], TARGET, USERNAME, OKTA, {
        isDefaultAccount: true,
      });
      const info = await readOktaSessionInfo(TARGET);
      revisions.push(info.revisions.get(OKTA)!);
    }
    expect(new Set(revisions).size).toBe(3);
    // CAS delete with an older revision must preserve the latest slot.
    await deleteOktaSessionAccount(OKTA, USERNAME, revisions[0]);
    expect((await readOktaSession(TARGET)).map((c) => c.value)).toEqual(["sid-2"]);
    // CAS delete with the current revision removes it cleanly.
    await deleteOktaSessionAccount(OKTA, USERNAME, revisions[2]);
    expect(await readOktaSession(TARGET)).toEqual([]);
  });

  it("does not mark oktaSessionRejected or evict when a pre-IDX 403 did not send a seeded IdP cookie", async () => {
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "scoped-a", path: "/a" }], TARGET, USERNAME, OKTA, {
      isDefaultAccount: true,
    });

    const seenCookies: string[] = [];
    const fetch403: typeof fetch = async (input, init) => {
      seenCookies.push(new Headers(init?.headers).get("cookie") ?? "");
      return new Response("Forbidden", { status: 403 });
    };

    const err = await signInAndSave(
      `https://${OKTA}/b/app`,
      async () => ({ username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET }),
      () => {},
      fetch403 as Parameters<typeof signInAndSave>[3],
    ).then(
      () => undefined,
      (failure: unknown) => failure,
    );

    expect(seenCookies).toHaveLength(1);
    expect(seenCookies[0]).not.toContain("sid=scoped-a");
    expect(err).toBeInstanceOf(OktaSignInError);
    expect((err as OktaSignInError).code).toBe("http_403");
    expect((err as OktaSignInError).oktaSessionRejected).toBeUndefined();
    expect((await readOktaSession(TARGET)).map((c) => c.value)).toEqual(["scoped-a"]);
  });

  it("preserves credentials_rejected even when device-tokens.json is unwritable", async () => {
    // Turning device-tokens.json into a directory guarantees rename() fails with EISDIR regardless of uid.
    await mkdir(join(home, "device-tokens.json"), { recursive: true });
    const fake = fakeSso({ now: Date.now });

    const err = await signInAndSave(
      TARGET,
      { username: USERNAME, password: "wrong-password", totpSecret: TOTP_SECRET },
      () => {},
      fake.fetch,
    ).then(
      () => undefined,
      (failure: unknown) => failure,
    );

    expect(err).toBeInstanceOf(OktaSignInError);
    expect((err as OktaSignInError).code).toBe("credentials_rejected");
  });

  it("uses a pre-upgrade app-host device token only when unmapped and persists it under idpHost", async () => {
    // Pre-upgrade store: device token stored under target app host with NO idp-hosts.json.
    await writeFile(join(home, "device-tokens.json"), JSON.stringify({ "learning.example.edu": "dt-legacy-app" }));
    expect(await readLegacyAppDeviceToken(TARGET)).toBe("dt-legacy-app");

    const fake = fakeSso({ now: Date.now });
    const baseFetch = fake.fetch;
    const seenAtApp: string[] = [];
    const seenAtOkta: string[] = [];
    const spyFetch: typeof fake.fetch = async (input, init) => {
      const url = new URL(input);
      const cookieHdr = new Headers(init?.headers).get("cookie") ?? "";
      if (url.hostname === "learning.example.edu") seenAtApp.push(cookieHdr);
      if (url.hostname === OKTA) seenAtOkta.push(cookieHdr);
      return baseFetch(input, init);
    };

    const res = await signInAndSave(
      TARGET,
      { username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET },
      () => {},
      spyFetch,
    );
    expect(res.cookies).toBeGreaterThan(0);
    // App host must NEVER receive the Okta device token, while Okta receives dt-legacy-app on its first request.
    expect(seenAtApp.every((hdr) => !hdr.includes("DT="))).toBe(true);
    expect(seenAtOkta[0]).toContain("DT=dt-legacy-app");
    // Once upgraded, idp-hosts.json maps the app -> OKTA, DT is saved under OKTA, and legacy fallback stops firing.
    expect(await readDeviceToken(TARGET, OKTA)).toBeTruthy();
    expect(await readLegacyAppDeviceToken(TARGET)).toBeUndefined();
  });

  it("computes oktaSession after final target verification so cookies expiring during verification are excluded", async () => {
    let clockMs = Date.now();
    const now = () => clockMs;
    const expiresSec = Math.floor(clockMs / 1000) + 5;
    const fake = fakeSso({ now });
    const baseFetch = fake.fetch;
    let targetHits = 0;
    const advancingFetch: typeof fake.fetch = async (input, init) => {
      const url = new URL(input);
      if (url.hostname === "learning.example.edu" && url.pathname === "/login/index.php") {
        targetHits++;
        if (targetHits === 2) {
          // Advance clock past Okta session cookie expiry during final verification GET.
          clockMs += 10_000;
        }
      }
      const res = await baseFetch(input, init);
      if (url.hostname === OKTA && url.pathname.includes("/sso/saml")) {
        const headers = new Headers(res.headers);
        headers.append("set-cookie", `sid=short-lived; Path=/; Expires=${new Date(expiresSec * 1000).toUTCString()}; Secure`);
        headers.append("set-cookie", `JSESSIONID=j-short; Path=/; Expires=${new Date(expiresSec * 1000).toUTCString()}; Secure`);
        return new Response(res.body, { status: res.status, headers });
      }
      return res;
    };

    const result = await signIn({
      url: TARGET,
      username: USERNAME,
      password: PASSWORD,
      totpSecret: TOTP_SECRET,
      oktaSession: [{ ...cookie("sid", OKTA, expiresSec), value: "short-lived" }],
      fetch: advancingFetch,
      now,
    });
    expect(result.cookies.length).toBeGreaterThan(0);
    expect(result.oktaSession).toEqual([]);
  });

  it("preserves a concurrently refreshed IdP session slot via CAS when a delayed pre-IDX 401 fails", async () => {
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "stale-sid" }], TARGET, USERNAME, OKTA, {
      isDefaultAccount: true,
    });

    const fake = fakeSso({ now: Date.now });
    const baseFetch = fake.fetch;
    const raceFetch: typeof fake.fetch = async (input, init) => {
      const url = new URL(input);
      if (url.hostname === OKTA && new Headers(init?.headers).get("cookie")?.includes("sid=stale-sid")) {
        // Simulate a concurrent process refreshing Alice's slot while this request was in flight!
        await saveOktaSession([{ ...cookie("sid", OKTA), value: "fresh-sid" }], TARGET, USERNAME, OKTA, {
          isDefaultAccount: true,
        });
        return new Response("Unauthorized", { status: 401 });
      }
      return baseFetch(input, init);
    };

    const err = await signInAndSave(
      TARGET,
      async () => ({ username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET }),
      () => {},
      raceFetch,
    ).then(
      () => undefined,
      (failure: unknown) => failure,
    );

    expect(err).toBeInstanceOf(OktaSignInError);
    expect((err as OktaSignInError).oktaSessionRejected).toBe(true);
    // CAS prevented the delayed 401 from deleting the newer `fresh-sid` session!
    expect((await readOktaSession(TARGET)).map((c) => c.value)).toEqual(["fresh-sid"]);
  });

  it("does not evict a cached IdP session on HTTP 404 (e.g. retired app link)", async () => {
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "valid-sid" }], TARGET, USERNAME, OKTA, {
      isDefaultAccount: true,
    });

    const fake = fakeSso({ now: Date.now });
    fake.setOverride(({ url }) =>
      url.hostname === OKTA && url.pathname.includes("/retired/sso/saml")
        ? new Response("Not Found", { status: 404 })
        : undefined,
    );

    const err = await signInAndSave(
      `https://${OKTA}/app/retired/sso/saml`,
      async () => ({ username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET }),
      () => {},
      fake.fetch,
    ).then(
      () => undefined,
      (failure: unknown) => failure,
    );

    expect(err).toBeInstanceOf(OktaSignInError);
    expect((err as OktaSignInError).code).toBe("http_404");
    expect((err as OktaSignInError).oktaSessionRejected).toBeUndefined();
    expect((await readOktaSession(TARGET)).map((c) => c.value)).toEqual(["valid-sid"]);
  });

  it("deletes a seeded IdP account slot when handoff expires the last non-DT IdP cookie", async () => {
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "okta-session" }], TARGET, USERNAME, OKTA, {
      isDefaultAccount: true,
    });
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "bob-session" }], TARGET, "bob@example.edu", OKTA, {
      isDefaultAccount: false,
    });

    const fake = fakeSso({ now: Date.now });
    const baseFetch = fake.fetch;
    const expireIdpFetch: typeof fake.fetch = async (input, init) => {
      const res = await baseFetch(input, init);
      const url = new URL(input);
      if (url.hostname === OKTA && url.pathname.includes("/sso/saml")) {
        const headers = new Headers(res.headers);
        headers.append("set-cookie", "sid=; Path=/; Max-Age=0");
        headers.append("set-cookie", "JSESSIONID=; Path=/; Max-Age=0");
        return new Response(res.body, { status: res.status, headers });
      }
      return res;
    };

    const res = await signInAndSave(
      TARGET,
      async () => ({ username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET }),
      () => {},
      expireIdpFetch,
    );
    expect(res.cookies).toBeGreaterThan(0);
    // Alice's expired IdP slot was deleted, while Bob's slot remained intact!
    expect(await readOktaSession(TARGET)).toEqual([]);
    const bob = await readOktaSession(TARGET, { username: "bob@example.edu", explicitCredentials: true });
    expect(bob.map((c) => c.value)).toEqual(["bob-session"]);
  });

  it("consumes legacy app-host device token on first confirmed IdP A even when A uses its own scoped DT, never leaking to IdP B", async () => {
    const spHost = new URL(TARGET).hostname;
    const idpB = "idp-b.okta.com";
    // Pre-upgrade unmapped app: has legacy app-host DT + scoped DT for A (OKTA), NO DT for B, NO idp-hosts.json.
    await writeFile(
      join(home, "device-tokens.json"),
      JSON.stringify({ [spHost]: "dt-legacy-app", [OKTA]: "dt-a" }),
    );
    expect(await readLegacyAppDeviceToken(TARGET)).toBe("dt-legacy-app");

    const fake = fakeSso({ now: Date.now });
    const baseFetch = fake.fetch;
    const seenAtA: string[] = [];
    const seenAtB: string[] = [];
    const hopFetch: typeof fake.fetch = async (input, init) => {
      const url = new URL(input);
      const cookieHdr = new Headers(init?.headers).get("cookie") ?? "";
      if (url.hostname === OKTA && url.pathname.includes("/sso/saml")) {
        seenAtA.push(cookieHdr);
        return new Response("", {
          status: 302,
          headers: { location: url.href.replace(OKTA, idpB) },
        });
      }
      if (url.hostname === idpB) {
        seenAtB.push(cookieHdr);
        const proxied = await baseFetch(input.replace(idpB, OKTA), init);
        const headers = new Headers(proxied.headers);
        const loc = headers.get("location");
        if (loc) headers.set("location", loc.replaceAll(OKTA, idpB));
        const body = (await proxied.text()).replaceAll(OKTA, idpB);
        return new Response(body, { status: proxied.status, headers });
      }
      return baseFetch(input, init);
    };

    const res = await signInAndSave(
      TARGET,
      { username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET },
      () => {},
      hopFetch,
    );
    expect(res.cookies).toBeGreaterThan(0);
    expect(seenAtA[0]).toContain("DT=dt-a");
    // B had no scoped DT and A already consumed the legacy fallback: B must NEVER receive dt-legacy-app or dt-a!
    expect(seenAtB.length).toBeGreaterThan(0);
    expect(seenAtB.every((hdr) => !hdr.includes("dt-legacy-app") && !hdr.includes("dt-a"))).toBe(true);
    const savedTokens = JSON.parse(await readFile(join(home, "device-tokens.json"), "utf8")) as Record<string, string>;
    expect(savedTokens[idpB]).not.toBe("dt-legacy-app");
    expect(savedTokens[idpB]).not.toBe("dt-a");
  });

  it("uses monotonic write-once .reclaim.<ino>.<hash>.<seq> guards: preserves live guards and serializes racing reclaimers after a crashed .0 guard", async () => {
    const oktaDir = join(home, "okta-sessions");
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "seed" }], TARGET, "seed@example.edu", OKTA);
    const lockFile = join(oktaDir, `${OKTA}.json.lock`);

    // 1. Dead lock + crashed reclaimer `.0`: TWO independent concurrent store instances race to reclaim
    //    (each has its own IN_PROCESS_LOCKS map, so they race directly on disk via link() for `.1`).
    const deadToken1 = "dead-lock-token-1";
    await writeFile(lockFile, JSON.stringify({ pid: 999_999_99, token: deadToken1, createdAt: Date.now() - 1000 }));
    const st1 = await stat(lockFile);
    const digest1 = createHash("sha256").update(deadToken1, "utf8").digest("hex").slice(0, 16);
    const deadGuard0 = `${lockFile}.reclaim.${st1.ino}.${digest1}.0`;
    await writeFile(deadGuard0, JSON.stringify({ pid: 999_999_98, token: "crashed-reclaimer-0", createdAt: Date.now() - 1000 }));

    const [storeA, storeB] = await Promise.all([
      import("../src/cli/store.js?race=a" as string) as Promise<typeof import("../src/cli/store.js")>,
      import("../src/cli/store.js?race=b" as string) as Promise<typeof import("../src/cli/store.js")>,
    ]);
    await Promise.all([
      storeA.saveOktaSession([{ ...cookie("sid", OKTA), value: "alice-race" }], TARGET, USERNAME, OKTA, {
        isDefaultAccount: true,
      }),
      storeB.saveOktaSession([{ ...cookie("sid", OKTA), value: "bob-race" }], TARGET, "bob@example.edu", OKTA, {
        isDefaultAccount: false,
      }),
    ]);

    const afterRace = JSON.parse(await readFile(join(oktaDir, `${OKTA}.json`), "utf8")) as {
      defaultAccount?: string;
      accounts: Record<string, { cookies: Cookie[] }>;
    };
    expect(afterRace.defaultAccount).toBe(USERNAME.toLowerCase());
    expect(Object.keys(afterRace.accounts).sort()).toEqual(["bob@example.edu", "seed@example.edu", USERNAME.toLowerCase()].sort());
    expect((await readdir(oktaDir)).filter((name) => name.includes(".lock") || name.includes(".reclaim"))).toEqual([]);

    // 2. Dead lock + LIVE-PID `.reclaim.<ino>.<hash>.0` (backdated 2m):
    //    guard `.0` must NEVER be unlinked and `.1` must NEVER be created while `.0` is alive.
    const deadToken2 = "dead-lock-token-2";
    await writeFile(lockFile, JSON.stringify({ pid: 999_999_99, token: deadToken2, createdAt: Date.now() - 120_000 }));
    const st2 = await stat(lockFile);
    const digest2 = createHash("sha256").update(deadToken2, "utf8").digest("hex").slice(0, 16);
    const liveGuard0 = `${lockFile}.reclaim.${st2.ino}.${digest2}.0`;
    const guard1 = `${lockFile}.reclaim.${st2.ino}.${digest2}.1`;
    const liveGuardPayload = JSON.stringify({ pid: process.pid, token: "live-reclaimer-0", createdAt: Date.now() - 120_000 });
    await writeFile(liveGuard0, liveGuardPayload);
    const oldDate = new Date(Date.now() - 120_000);
    await utimes(liveGuard0, oldDate, oldDate);

    const writePromise = saveOktaSession([{ ...cookie("sid", OKTA), value: "alice-2" }], TARGET, USERNAME, OKTA, {
      isDefaultAccount: true,
    });
    await new Promise((res) => setTimeout(res, 60));
    const observedGuard = await readFile(liveGuard0, "utf8").catch(() => "");
    const guard1CreatedWhileLive = await stat(guard1).then(
      () => true,
      () => false,
    );
    await rm(liveGuard0, { force: true });
    await writePromise;
    expect(observedGuard).toBe(liveGuardPayload);
    expect(guard1CreatedWhileLive).toBe(false);
    expect((await readdir(oktaDir)).filter((name) => name.includes(".lock") || name.includes(".reclaim"))).toEqual([]);
  });

  it("detects a previously unseen custom Okta domain B on app -> A -> login.example.edu -> app and still rejects CDN bounces", async () => {
    const idpA = "idp-a.okta.com";
    const customIdpB = "login.example.edu";
    const customIdpC = "sso.custom-corp.edu";
    const app1 = "https://custom-oidc-1.example.edu/dashboard";
    const app2 = "https://custom-oidc-2.example.edu/dashboard";

    await saveOktaSession([{ ...cookie("sid", idpA), value: "a-sid" }], undefined, USERNAME, idpA, {
      isDefaultAccount: true,
    });

    // Case 1: Custom domain B sets Okta `sid` cookie (NO x-okta-request-id header, NOT *.okta.com, NOT in oktaHosts).
    let app1Authed = false;
    const customCookieFetch: typeof fetch = async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const cookieHdr = new Headers(init?.headers).get("cookie") ?? "";
      if (url.hostname === "custom-oidc-1.example.edu" && url.pathname === "/dashboard") {
        if (app1Authed && cookieHdr.includes("app1_sess=ok")) {
          return new Response("<html>Dashboard 1</html>", { status: 200 });
        }
        return new Response("", {
          status: 302,
          headers: { location: `https://${idpA}/oauth2/v1/authorize?client_id=1` },
        });
      }
      if (url.hostname === idpA) {
        return new Response("", {
          status: 302,
          headers: { location: `https://${customIdpB}/login/step?state=1` },
        });
      }
      if (url.hostname === customIdpB) {
        const headers = new Headers({ location: "https://custom-oidc-1.example.edu/callback?code=c1" });
        headers.append("set-cookie", "sid=b-custom-fresh; Path=/; Secure; HttpOnly");
        return new Response("", { status: 302, headers });
      }
      if (url.hostname === "custom-oidc-1.example.edu" && url.pathname === "/callback") {
        app1Authed = true;
        return new Response("<html>Welcome 1</html>", {
          status: 200,
          headers: { "set-cookie": "app1_sess=ok; Path=/; Secure; HttpOnly" },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const res1 = await signInAndSave(
      app1,
      async () => {
        throw new Error("should not ask for credentials");
      },
      () => {},
      customCookieFetch as Parameters<typeof signInAndSave>[3],
    );
    expect(res1.cookies).toBeGreaterThan(0);
    const idpMap1 = JSON.parse(await readFile(join(home, "idp-hosts.json"), "utf8")) as Record<string, string>;
    expect(idpMap1["custom-oidc-1.example.edu"]).toBe(customIdpB);
    const savedB = JSON.parse(await readFile(join(home, "okta-sessions", `${customIdpB}.json`), "utf8")) as {
      accounts: Record<string, { cookies: Cookie[] }>;
    };
    expect(savedB.accounts[USERNAME.toLowerCase()]!.cookies.map((c) => c.value)).toEqual(["b-custom-fresh"]);

    // Case 2: Custom domain C emits `x-okta-request-id` header and sets a non-standard cookie.
    let app2Authed = false;
    const customHeaderFetch: typeof fetch = async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const cookieHdr = new Headers(init?.headers).get("cookie") ?? "";
      if (url.hostname === "custom-oidc-2.example.edu" && url.pathname === "/dashboard") {
        if (app2Authed && cookieHdr.includes("app2_sess=ok")) {
          return new Response("<html>Dashboard 2</html>", { status: 200 });
        }
        return new Response("", {
          status: 302,
          headers: { location: `https://${idpA}/oauth2/v1/authorize?client_id=2` },
        });
      }
      if (url.hostname === idpA) {
        return new Response("", {
          status: 302,
          headers: { location: `https://${customIdpC}/auth/complete` },
        });
      }
      if (url.hostname === customIdpC) {
        const headers = new Headers({
          location: "https://custom-oidc-2.example.edu/callback?code=c2",
          "x-okta-request-id": "req-custom-123",
        });
        headers.append("set-cookie", "okta_custom=c-fresh; Path=/; Secure; HttpOnly");
        return new Response("", { status: 302, headers });
      }
      if (url.hostname === "custom-oidc-2.example.edu" && url.pathname === "/callback") {
        app2Authed = true;
        return new Response("<html>Welcome 2</html>", {
          status: 200,
          headers: { "set-cookie": "app2_sess=ok; Path=/; Secure; HttpOnly" },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const res2 = await signInAndSave(
      app2,
      async () => {
        throw new Error("should not ask for credentials");
      },
      () => {},
      customHeaderFetch as Parameters<typeof signInAndSave>[3],
    );
    expect(res2.cookies).toBeGreaterThan(0);
    const savedC = JSON.parse(await readFile(join(home, "okta-sessions", `${customIdpC}.json`), "utf8")) as {
      accounts: Record<string, { cookies: Cookie[] }>;
    };
    expect(savedC.accounts[USERNAME.toLowerCase()]!.cookies.map((c) => c.value)).toEqual(["c-fresh"]);

    // Case 3: Plain CDN bounce `app -> cdn.example.edu -> app` (NO known Okta host, NO x-okta-request-id)
    // must STILL be rejected even if cdn sets a `sid` cookie!
    const cdnFetch: typeof fetch = async (input) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      if (url.hostname === "cdn-app.example.edu" && url.pathname === "/") {
        return new Response("", { status: 302, headers: { location: "https://cdn.example.edu/edge" } });
      }
      if (url.hostname === "cdn.example.edu") {
        const headers = new Headers({ location: "https://cdn-app.example.edu/home" });
        headers.append("set-cookie", "sid=cdn-fake; Path=/; Secure");
        return new Response("", { status: 302, headers });
      }
      return new Response("<html>Public Landing</html>", { status: 200 });
    };

    const cdnErr = await signIn({
      url: "https://cdn-app.example.edu/",
      username: USERNAME,
      password: PASSWORD,
      fetch: cdnFetch as Parameters<typeof signIn>[0]["fetch"],
    }).then(
      () => undefined,
      (failure: unknown) => failure,
    );
    expect(cdnErr).toBeInstanceOf(OktaSignInError);
    expect((cdnErr as OktaSignInError).code).toBe("unexpected_step");
  });

  it("persists fresh IdP B cookies on an OIDC app -> A -> B -> app bounce even when B had no prior saved account", async () => {
    const idpA = "idp-a.okta.com";
    const idpB = "idp-b.okta.com";
    const app = "https://oidc-migrate.example.edu/dashboard";
    // Only A has a saved session for Alice; B has NEVER been saved yet.
    await saveOktaSession([{ ...cookie("sid", idpA), value: "a-sid" }], undefined, USERNAME, idpA, {
      isDefaultAccount: true,
    });
    // Add another unrelated IdP with a different default user to prove source-IdP attribution picks Alice, not Carol.
    await saveOktaSession([{ ...cookie("sid", "idp-c.okta.com"), value: "c-sid" }], undefined, "carol@example.edu", "idp-c.okta.com", {
      isDefaultAccount: true,
    });

    let appAuthed = false;
    const bounceFetch: typeof fetch = async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const cookieHdr = new Headers(init?.headers).get("cookie") ?? "";
      if (url.hostname === "oidc-migrate.example.edu" && url.pathname === "/dashboard") {
        if (appAuthed && cookieHdr.includes("app_sess=ok")) {
          return new Response("<html>Dashboard</html>", { status: 200 });
        }
        return new Response("", {
          status: 302,
          headers: { location: `https://${idpA}/oauth2/v1/authorize?client_id=1` },
        });
      }
      if (url.hostname === idpA) {
        return new Response("", {
          status: 302,
          headers: { location: `https://${idpB}/oauth2/v1/authorize?client_id=2` },
        });
      }
      if (url.hostname === idpB) {
        const headers = new Headers({ location: "https://oidc-migrate.example.edu/callback?code=abc" });
        headers.append("set-cookie", "sid=b-brand-new; Path=/; Secure; HttpOnly");
        return new Response("", { status: 302, headers });
      }
      if (url.hostname === "oidc-migrate.example.edu" && url.pathname === "/callback") {
        appAuthed = true;
        return new Response("<html>Welcome</html>", {
          status: 200,
          headers: { "set-cookie": "app_sess=ok; Path=/; Secure; HttpOnly" },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const res = await signInAndSave(
      app,
      async () => {
        throw new Error("should not ask for credentials on OIDC bounce");
      },
      () => {},
      bounceFetch as Parameters<typeof signInAndSave>[3],
    );
    expect(res.cookies).toBeGreaterThan(0);
    // B's brand-new session cookies MUST be persisted under Alice (A's user), NOT dropped and NOT under Carol!
    const bFile = JSON.parse(await readFile(join(home, "okta-sessions", `${idpB}.json`), "utf8")) as {
      defaultAccount?: string;
      accounts: Record<string, { cookies: Cookie[] }>;
    };
    expect(bFile.defaultAccount).toBe(USERNAME.toLowerCase());
    expect(Object.keys(bFile.accounts)).toEqual([USERNAME.toLowerCase()]);
    expect(bFile.accounts[USERNAME.toLowerCase()]!.cookies.map((c) => c.value)).toEqual(["b-brand-new"]);
  });

  it("preserves confirmed custom IdP domain B across repeated OIDC bounce during final check = follow(target)", async () => {
    const idpA = "idp-a.okta.com";
    const customIdpB = "login.example.edu";
    const app = "https://repeat-bounce.example.edu/dashboard";

    let dashboardHits = 0;
    const repeatBounceFetch: typeof fetch = async (input) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      if (url.hostname === "repeat-bounce.example.edu" && url.pathname === "/dashboard") {
        dashboardHits++;
        // BOTH Pass 1 (`first`) AND Pass 2 (`check`) bounce APP -> A -> B -> APP/callback!
        return new Response("", {
          status: 302,
          headers: { location: `https://${idpA}/oauth2/v1/authorize?client_id=1` },
        });
      }
      if (url.hostname === idpA) {
        return new Response("", {
          status: 302,
          headers: { location: `https://${customIdpB}/login/step?state=1` },
        });
      }
      if (url.hostname === customIdpB) {
        const headers = new Headers({ location: "https://repeat-bounce.example.edu/callback?code=ok" });
        headers.append("set-cookie", "sid=b; Path=/; Secure; HttpOnly");
        return new Response("", { status: 302, headers });
      }
      if (url.hostname === "repeat-bounce.example.edu" && url.pathname === "/callback") {
        return new Response("<html>Welcome</html>", {
          status: 200,
          headers: { "set-cookie": "app=ok; Path=/; Secure; HttpOnly" },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const result = await signIn({
      url: app,
      username: USERNAME,
      password: PASSWORD,
      oktaSession: [{ ...cookie("sid", idpA), value: "a" }],
      fetch: repeatBounceFetch as Parameters<typeof signIn>[0]["fetch"],
    });
    expect(dashboardHits).toBe(2);
    expect(result.idpHost).toBe(customIdpB);
    expect(result.oktaSession.map((c) => [c.domain, c.value])).toEqual([[customIdpB, "b"]]);
  });

  it("never treats transient I/O read errors on .lock or .reclaim.<ino>.<hash>.0 as corrupt even when older than 60s", async () => {
    const oktaDir = join(home, "okta-sessions");
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "seed" }], TARGET, "seed@example.edu", OKTA);
    const lockFile = join(oktaDir, `${OKTA}.json.lock`);
    const oldDate = new Date(Date.now() - 120_000);

    // 1. Live `.lock` whose readFile fails with EACCES (0o000, backdated 2m) must NEVER be reclaimed!
    const livePayload = JSON.stringify({ pid: process.pid, token: "live-unreadable", createdAt: Date.now() - 120_000 });
    await writeFile(lockFile, livePayload);
    await utimes(lockFile, oldDate, oldDate);
    await chmod(lockFile, 0o000);

    let lockStillExists = false;
    let anyReclaimCreated = false;
    const write1 = saveOktaSession([{ ...cookie("sid", OKTA), value: "after-lock-io" }], TARGET, USERNAME, OKTA, {
      isDefaultAccount: true,
    });
    try {
      await new Promise((res) => setTimeout(res, 60));
      lockStillExists = await stat(lockFile).then(
        () => true,
        () => false,
      );
      anyReclaimCreated = (await readdir(oktaDir)).some((name) => name.includes(".reclaim."));
    } finally {
      await chmod(lockFile, 0o600).catch(() => {});
      await rm(lockFile, { force: true }).catch(() => {});
    }
    await write1;
    expect(lockStillExists).toBe(true);
    expect(anyReclaimCreated).toBe(false);

    // 2. Dead `.lock` + unreadable `.reclaim.<ino>.<hash>.0` (backdated 2m) must NEVER advance to `.1` or unlink `.lock`!
    const deadToken = "dead-with-unreadable-guard";
    await writeFile(lockFile, JSON.stringify({ pid: 999_999_99, token: deadToken, createdAt: Date.now() - 120_000 }));
    const stLock = await stat(lockFile);
    const digest = createHash("sha256").update(deadToken, "utf8").digest("hex").slice(0, 16);
    const guard0 = `${lockFile}.reclaim.${stLock.ino}.${digest}.0`;
    const guard1 = `${lockFile}.reclaim.${stLock.ino}.${digest}.1`;
    await writeFile(guard0, JSON.stringify({ pid: process.pid, token: "guard0-unreadable", createdAt: Date.now() - 120_000 }));
    await utimes(guard0, oldDate, oldDate);
    await chmod(guard0, 0o000);

    let deadLockStillPresent = false;
    let guard1Created = false;
    const write2 = saveOktaSession([{ ...cookie("sid", OKTA), value: "after-guard-io" }], TARGET, USERNAME, OKTA, {
      isDefaultAccount: true,
    });
    try {
      await new Promise((res) => setTimeout(res, 60));
      deadLockStillPresent = await stat(lockFile).then(
        () => true,
        () => false,
      );
      guard1Created = await stat(guard1).then(
        () => true,
        () => false,
      );
    } finally {
      await chmod(guard0, 0o600).catch(() => {});
      await rm(guard0, { force: true }).catch(() => {});
    }
    await write2;
    expect(deadLockStillPresent).toBe(true);
    expect(guard1Created).toBe(false);
    expect((await readdir(oktaDir)).filter((name) => name.includes(".lock") || name.includes(".reclaim"))).toEqual([]);
  });

  it("never overwrites a fresh rotated DT cookie in useIdp on a custom IdP domain", async () => {
    const idpA = "idp-a.okta.com";
    const customIdpB = "login.example.edu";
    const app = "https://dt-rotate.example.edu/dashboard";

    let visitB = 0;
    const rotateFetch: typeof fetch = async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const cookieHdr = new Headers(init?.headers).get("cookie") ?? "";
      if (url.hostname === "dt-rotate.example.edu" && url.pathname === "/dashboard") {
        return new Response("", {
          status: 302,
          headers: { location: `https://${idpA}/oauth2/v1/authorize?client_id=1` },
        });
      }
      if (url.hostname === idpA) {
        return new Response("", {
          status: 302,
          headers: { location: `https://${customIdpB}/login/step` },
        });
      }
      if (url.hostname === customIdpB) {
        visitB++;
        if (visitB === 1) {
          const headers = new Headers({ location: "https://dt-rotate.example.edu/callback?code=1" });
          headers.append("set-cookie", "sid=b-sid; Path=/; Secure; HttpOnly");
          headers.append("set-cookie", "DT=fresh-dt; Path=/; Secure; HttpOnly");
          return new Response("", { status: 302, headers });
        }
        // Visit 2 (during final `check = follow(target)`) REQUIRES the rotated `DT=fresh-dt`!
        if (!cookieHdr.includes("DT=fresh-dt")) {
          return new Response("stale DT", { status: 401 });
        }
        return new Response("", {
          status: 302,
          headers: { location: "https://dt-rotate.example.edu/callback?code=2" },
        });
      }
      if (url.hostname === "dt-rotate.example.edu" && url.pathname === "/callback") {
        return new Response("<html>Welcome</html>", {
          status: 200,
          headers: { "set-cookie": "app=ok; Path=/; Secure; HttpOnly" },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const result = await signIn({
      url: app,
      username: USERNAME,
      password: PASSWORD,
      deviceTokens: { [customIdpB]: "old-dt" },
      oktaSession: [{ ...cookie("sid", idpA), value: "a-sid" }],
      fetch: rotateFetch as Parameters<typeof signIn>[0]["fetch"],
    });
    expect(visitB).toBe(2);
    expect(result.idpHost).toBe(customIdpB);
    expect(result.deviceToken).toBe("fresh-dt");
  });

  it("rethrows EACCES on store JSON read instead of wiping existing accounts", async () => {
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "alice-secret" }], TARGET, USERNAME, OKTA, {
      isDefaultAccount: true,
    });
    const oktaFile = join(home, "okta-sessions", `${OKTA}.json`);
    await chmod(oktaFile, 0o000);
    let err: unknown;
    try {
      await saveOktaSession([{ ...cookie("sid", OKTA), value: "bob-sid" }], TARGET, "bob@example.edu", OKTA);
    } catch (caught) {
      err = caught;
    } finally {
      await chmod(oktaFile, 0o600);
    }
    expect(err).toBeDefined();
    expect((err as NodeJS.ErrnoException).code).toBe("EACCES");
    // Alice's original session MUST still be completely intact (NOT replaced by Bob!).
    const saved = JSON.parse(await readFile(oktaFile, "utf8")) as {
      accounts: Record<string, { cookies: Cookie[] }>;
    };
    expect(Object.keys(saved.accounts)).toEqual([USERNAME.toLowerCase()]);
    expect(saved.accounts[USERNAME.toLowerCase()]!.cookies.map((c) => c.value)).toEqual(["alice-secret"]);
  });

  it("treats invalid UTF-8 bytes (0xff) in an expired lockfile as corrupt and reclaims it", async () => {
    const oktaDir = join(home, "okta-sessions");
    await saveOktaSession([{ ...cookie("sid", OKTA), value: "seed" }], TARGET, "seed@example.edu", OKTA);
    const lockFile = join(oktaDir, `${OKTA}.json.lock`);
    await writeFile(lockFile, Buffer.from([0xff]));
    const oldDate = new Date(Date.now() - 70_000);
    await utimes(lockFile, oldDate, oldDate);

    await saveOktaSession([{ ...cookie("sid", OKTA), value: "alice-recovered" }], TARGET, USERNAME, OKTA, {
      isDefaultAccount: true,
    });
    expect((await readdir(oktaDir)).filter((name) => name.includes(".lock") || name.includes(".reclaim"))).toEqual([]);
    expect((await readOktaSession(TARGET)).map((c) => c.value)).toEqual(["alice-recovered"]);
  });

  it("reads ./sessions/<host>.json in fast status and fast cookies paths when OKTA_AUTH_HOME is empty string", async () => {
    const cwd = await mkdtemp(join(tmpdir(), "okta-auth-empty-home-"));
    const sessionsDir = join(cwd, "sessions");
    await mkdir(sessionsDir, { recursive: true });
    await writeFile(
      join(sessionsDir, "app.example.json"),
      JSON.stringify({
        url: "https://app.example/",
        savedAt: "2026-12-08T00:00:00.000Z",
        cookies: [{ name: "sid", value: "empty-home-sid", domain: "app.example", path: "/", secure: true }],
      }),
    );

    const mainTs = fileURLToPath(new URL("../src/cli/main.ts", import.meta.url));
    const env = { ...process.env, OKTA_AUTH_HOME: "" };

    const cookiesOut = execFileSync(
      process.execPath,
      ["--experimental-strip-types", "--no-warnings", mainTs, "cookies", "https://app.example/"],
      { cwd, env, encoding: "utf8" },
    ).trim();
    expect(cookiesOut).toBe("sid=empty-home-sid");

    const statusOut = execFileSync(
      process.execPath,
      ["--experimental-strip-types", "--no-warnings", mainTs, "status", "--json"],
      { cwd, env, encoding: "utf8" },
    ).trim();
    const rows = JSON.parse(statusOut) as Array<{ url: string; cookies: number; file: string }>;
    expect(rows).toEqual([
      {
        url: "https://app.example/",
        savedAt: "2026-12-08T00:00:00.000Z",
        cookies: 1,
        file: join("sessions", "app.example.json"),
      },
    ]);
  });

  it("accepts a direct unseen custom OIDC IdP bounce on /oauth2/v1/authorize without a prior *.okta.com hop", async () => {
    const customIdp = "login.example.invalid";
    const appUrl = "https://app.example.invalid/";

    let callbackDone = false;
    const customOidcFetch: typeof fetch = async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const cookieHdr = new Headers(init?.headers).get("cookie") ?? "";
      if (url.hostname === "app.example.invalid" && url.pathname === "/") {
        if (callbackDone && cookieHdr.includes("app=dummy")) {
          return new Response("<html>App Home</html>", { status: 200 });
        }
        return new Response("", {
          status: 302,
          headers: { location: `https://${customIdp}/oauth2/v1/authorize?client_id=test` },
        });
      }
      if (url.hostname === customIdp && url.pathname === "/oauth2/v1/authorize") {
        // No x-okta-request-id header, not *.okta.com, never seen before — sets Okta `sid` cookie!
        const headers = new Headers({ location: "https://app.example.invalid/callback?code=ok" });
        headers.append("set-cookie", "sid=dummy; Path=/; Secure; HttpOnly");
        return new Response("", { status: 302, headers });
      }
      if (url.hostname === "app.example.invalid" && url.pathname === "/callback") {
        callbackDone = true;
        return new Response("", {
          status: 302,
          headers: {
            location: "https://app.example.invalid/",
            "set-cookie": "app=dummy; Path=/; Secure; HttpOnly",
          },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const result = await signIn({
      url: appUrl,
      username: USERNAME,
      password: PASSWORD,
      fetch: customOidcFetch as Parameters<typeof signIn>[0]["fetch"],
    });
    expect(result.idpHost).toBe(customIdp);
    expect(result.cookies.map((c) => `${c.name}=${c.value}`)).toEqual(["app=dummy"]);
    expect(result.oktaSession.map((c) => `${c.domain}:${c.name}=${c.value}`)).toEqual([`${customIdp}:sid=dummy`]);
  });

  it("does not hang on a cloned 302 redirect response whose original body stays unread", async () => {
    const { Client } = await import("../src/client.js");
    const retainedOriginals: Response[] = [];
    const clonedRedirectFetch = async (input: string) => {
      const url = new URL(input);
      if (url.pathname === "/start") {
        const orig = new Response("redirecting...", {
          status: 302,
          headers: { location: "https://sp.example.invalid/done" },
        });
        retainedOriginals.push(orig);
        return orig.clone();
      }
      return new Response("<html>Done</html>", { status: 200 });
    };

    const client = new Client(clonedRedirectFetch, Date.now);
    const page = await client.follow(new URL("https://sp.example.invalid/start"));
    expect(page.status).toBe(200);
    expect(page.url.pathname).toBe("/done");
    expect(retainedOriginals).toHaveLength(1);
    expect(retainedOriginals[0]!.bodyUsed).toBe(false);
  });
});
