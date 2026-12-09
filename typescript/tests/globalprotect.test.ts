import { describe, expect, it } from "vitest";
import { OktaSignInError, signInGlobalProtect, type GlobalProtectOptions } from "../src/index.js";
import {
  fakeSso,
  GP,
  GP_COOKIE,
  OKTA,
  PASSWORD,
  SAML_RESPONSE,
  STATE_TOKEN,
  TOTP_SECRET,
  USERNAME,
  type FakeOptions,
  type RecordedRequest,
} from "./fake-sso.js";

const now = () => Date.UTC(2026, 10, 2, 3, 4, 5);

function setup(fakeOptions: Partial<FakeOptions> = {}) {
  const fake = fakeSso({ now, enrollments: ["google_otp"], ...fakeOptions });
  const run = (extra: Partial<GlobalProtectOptions> = {}) =>
    signInGlobalProtect({
      server: GP,
      username: USERNAME,
      password: PASSWORD,
      totpSecret: TOTP_SECRET,
      fetch: fake.fetch,
      now,
      ...extra,
    });
  return { fake, run };
}

function prelogins(requests: RecordedRequest[]) {
  return requests.filter((request) => request.url.pathname.endsWith("/prelogin.esp")).map((request) => request.url.pathname);
}

async function rejection(promise: Promise<unknown>): Promise<OktaSignInError> {
  const error = await promise.then(
    () => undefined,
    (error: unknown) => error,
  );
  expect(error).toBeInstanceOf(OktaSignInError);
  return error as OktaSignInError;
}

function expectNoSecrets(error: Error) {
  const text = `${error.message} ${error.stack ?? ""}`;
  for (const secret of [PASSWORD, TOTP_SECRET, STATE_TOKEN, "02.id.abc", GP_COOKIE, SAML_RESPONSE, "gprequest", "gp-anon"]) {
    expect(text).not.toContain(secret);
  }
}

describe("signInGlobalProtect", () => {
  it("signs in through the gateway with a redirect binding and returns the prelogin cookie", async () => {
    const { fake, run } = setup();
    const result = await run();

    expect(result).toEqual({
      interface: "gateway",
      user: USERNAME,
      cookieName: "prelogin-cookie",
      cookie: GP_COOKIE,
      deviceToken: "dt-1",
    });
    expect(prelogins(fake.requests)).toEqual(["/ssl-vpn/prelogin.esp"]);

    const prelogin = fake.requests[0]!;
    expect(prelogin.method).toBe("POST");
    expect(prelogin.headers.get("user-agent")).toBe("PAN GlobalProtect");
    expect(new URLSearchParams(prelogin.body).get("clientos")).toBe("Mac");
  });

  it("follows a POST binding to Okta and reads the result from an HTML comment", async () => {
    const { fake, run } = setup({ gpBinding: "POST", gpResultIn: "comment" });
    const result = await run({ deviceToken: "dt-9" });

    expect(result.cookie).toBe(GP_COOKIE);
    expect(result.deviceToken).toBe("dt-9");
    const samlRequest = fake.requests.find((request) => request.url.hostname === OKTA)!;
    expect(samlRequest.method).toBe("POST");
    expect(new URLSearchParams(samlRequest.body).get("SAMLRequest")).toBe("gprequest");
    // The SAMLRequest sits in the body here, yet the first Okta request still carries the device token.
    expect(samlRequest.cookies.get("DT")).toBe("dt-9");
  });

  it("falls back to the portal when the gateway does not offer SAML", async () => {
    const { fake, run } = setup({ gpSaml: ["portal"] });
    const result = await run();

    expect(prelogins(fake.requests)).toEqual(["/ssl-vpn/prelogin.esp", "/global-protect/prelogin.esp"]);
    expect(result.interface).toBe("portal");
    // The portal also sends prelogin-cookie, set to the literal "empty".
    expect(result.cookieName).toBe("portal-userauthcookie");
    expect(result.cookie).toBe(GP_COOKIE);
  });

  it("asks only the interface it is told to", async () => {
    const { fake, run } = setup({ gpSaml: ["gateway"] });
    const error = await rejection(run({ interface: "portal" }));

    expect(error.code).toBe("unexpected_step");
    expect(prelogins(fake.requests)).toEqual(["/global-protect/prelogin.esp"]);
  });

  it("sends nothing to Okta when neither interface offers SAML", async () => {
    const { fake, run } = setup({ gpSaml: [] });
    const error = await rejection(run());

    expect(error.code).toBe("unexpected_step");
    expect(error.message).toContain(`${GP}/global-protect/prelogin.esp`);
    expect(fake.requests.some((request) => request.url.hostname === OKTA)).toBe(false);
    expectNoSecrets(error);
  });

  it("sends the password only to Okta and the SAML response only to the ACS", async () => {
    const { fake, run } = setup();
    await run();

    for (const request of fake.requests) {
      if (request.body.includes(PASSWORD)) expect(request.url.hostname).toBe(OKTA);
      if (request.body.includes("SAMLResponse")) expect(request.url.hostname).toBe(GP);
      if (request.url.hostname === GP) expect(request.cookies.has("DT")).toBe(false);
    }
  });

  it("skips IDX when Okta already has a session", async () => {
    const { fake, run } = setup({ oktaSession: true });
    const result = await run();

    expect(fake.requests.some((request) => request.url.pathname.startsWith("/idp/idx/"))).toBe(false);
    expect(result.cookie).toBe(GP_COOKIE);
  });

  it("reports handoff_failed when the ACS rejects the SAML response", async () => {
    const { run } = setup({ spRejects: true });
    const error = await rejection(run());

    expect(error.code).toBe("handoff_failed");
    expect(error.message).toContain(`${GP}/SAML20/SP/ACS`);
    expectNoSecrets(error);
  });

  it("rejects bad input before any request", async () => {
    const { fake, run } = setup();
    await expect(run({ server: "https://vpn.example.edu" })).rejects.toThrow(TypeError);
    await expect(run({ server: "vpn.example.edu/path" })).rejects.toThrow(TypeError);
    await expect(run({ totpSecret: "not base32!" })).rejects.toThrow(TypeError);
    expect(fake.requests).toEqual([]);
  });

  it("rejects malformed base32 before any request", async () => {
    const { fake, run } = setup();
    for (const totpSecret of ["A", "AAA", "AAAAAA", "MZ", "M=Y"]) {
      await expect(run({ totpSecret })).rejects.toThrow(TypeError);
    }
    expect(fake.requests).toEqual([]);
  });

  it("reports which interface it asks", async () => {
    const steps: string[] = [];
    const { run } = setup({ gpSaml: ["portal"], oktaSession: true });
    await run({ onProgress: (message) => steps.push(message) });

    expect(steps).toEqual([
      `Asking the gateway at ${GP} for SAML sign-in`,
      `Asking the portal at ${GP} for SAML sign-in`,
      `${OKTA} already has a session`,
      `Posting the SAML response to ${GP}`,
    ]);
  });

  it("caches the winning interface and reuses oktaSession without IDX or credentials", async () => {
    const { fake, run } = setup({ gpSaml: ["portal"] });
    const first = await run();
    expect(prelogins(fake.requests)).toEqual(["/ssl-vpn/prelogin.esp", "/global-protect/prelogin.esp"]);
    expect(first.oktaSession?.map((c) => c.name)).toEqual(["JSESSIONID", "sid"]);
    // oktaSession is non-enumerable so JSON serialization never leaks it.
    expect(JSON.stringify(first)).not.toContain("okta-session");

    fake.requests.length = 0;
    let credLoads = 0;
    const second = await run({
      username: undefined,
      password: undefined,
      totpSecret: undefined,
      oktaSession: first.oktaSession,
      credentials: async () => {
        credLoads++;
        return { username: USERNAME, password: PASSWORD, totpSecret: TOTP_SECRET };
      },
    });
    expect(credLoads).toBe(0);
    expect(prelogins(fake.requests)).toEqual(["/global-protect/prelogin.esp"]);
    expect(fake.requests.some((r) => r.url.pathname.startsWith("/idp/idx/"))).toBe(false);
    expect(second.cookie).toBe(GP_COOKIE);
  });

  it("races portal in parallel when gateway hangs and aborts the hanging gateway", async () => {
    const { fake, run } = setup({ gpSaml: ["portal"], oktaSession: true });
    let gatewayAborted = false;
    const baseFetch = fake.fetch;
    const slowGatewayFetch: typeof fake.fetch = (input, init) => {
      if (new URL(input).pathname === "/ssl-vpn/prelogin.esp") {
        return new Promise((_resolve, reject) => {
          init.signal?.addEventListener("abort", () => {
            gatewayAborted = true;
            reject(init.signal?.reason ?? new DOMException("aborted", "AbortError"));
          });
        });
      }
      return baseFetch(input, init);
    };

    const t0 = Date.now();
    const result = await run({ fetch: slowGatewayFetch, hedgeDelayMs: 25 });
    const elapsed = Date.now() - t0;

    expect(result.interface).toBe("portal");
    expect(result.cookie).toBe(GP_COOKIE);
    expect(gatewayAborted).toBe(true);
    expect(elapsed).toBeLessThan(500);
    // Gateway was merely aborted (slow), not failed, so portal is NOT cached.
    expect(result.persistInterface).toBe(false);
  });

  it("prefers gateway over portal when both offer SAML even if portal responds slightly faster", async () => {
    const { fake, run } = setup({ gpSaml: ["gateway", "portal"], oktaSession: true });
    const baseFetch = fake.fetch;
    const slowerGatewayFetch: typeof fake.fetch = async (input, init) => {
      if (new URL(input).pathname === "/ssl-vpn/prelogin.esp") {
        await new Promise((resolve) => setTimeout(resolve, 15));
      }
      return baseFetch(input, init);
    };

    const result = await run({ fetch: slowerGatewayFetch, hedgeDelayMs: 0 });
    expect(result.interface).toBe("gateway");
    expect(result.cookie).toBe(GP_COOKIE);
  });

  it("propagates abort signal across redirects when aborting a losing prelogin probe", async () => {
    const { fake, run } = setup({ gpSaml: ["portal"], oktaSession: true });
    let redirectedAborted = false;
    const baseFetch = fake.fetch;
    const redirectHangFetch: typeof fake.fetch = (input, init) => {
      const path = new URL(input).pathname;
      if (path === "/ssl-vpn/prelogin.esp") {
        return Promise.resolve(new Response(null, { status: 302, headers: { location: "/ssl-vpn/prelogin-hop.esp" } }));
      }
      if (path === "/ssl-vpn/prelogin-hop.esp") {
        return new Promise((_resolve, reject) => {
          init.signal?.addEventListener("abort", () => {
            redirectedAborted = true;
            reject(init.signal?.reason ?? new DOMException("aborted", "AbortError"));
          });
        });
      }
      return baseFetch(input, init);
    };

    const result = await run({ fetch: redirectHangFetch, hedgeDelayMs: 20 });
    expect(result.interface).toBe("portal");
    expect(redirectedAborted).toBe(true);
  });

  it("does not permanently cache portal when gateway was only slow on a previous attempt", async () => {
    const { fake, run } = setup({ gpSaml: ["gateway", "portal"], oktaSession: true });
    let hangGateway = true;
    const baseFetch = fake.fetch;
    const flakyFetch: typeof fake.fetch = (input, init) => {
      if (hangGateway && new URL(input).pathname === "/ssl-vpn/prelogin.esp") {
        return new Promise((_resolve, reject) => {
          init.signal?.addEventListener("abort", () => {
            reject(init.signal?.reason ?? new DOMException("aborted", "AbortError"));
          });
        });
      }
      return baseFetch(input, init);
    };

    const first = await run({ fetch: flakyFetch, hedgeDelayMs: 20 });
    expect(first.interface).toBe("portal");
    expect(first.persistInterface).toBe(false);

    hangGateway = false;
    fake.requests.length = 0;
    const second = await run({ fetch: flakyFetch, hedgeDelayMs: 200 });
    expect(second.interface).toBe("gateway");
    expect(prelogins(fake.requests)).toEqual(["/ssl-vpn/prelogin.esp"]);
  });

  it("transfers all host-scoped cookies from the winning probe including redirect hosts and discards the loser's jar", async () => {
    const { fake, run } = setup({ gpSaml: ["gateway"], oktaSession: true });
    const regionalHost = "vpn-eu.example.edu";
    let regionalCookieSentToAcs = false;
    let loserCookieSeen = false;
    const baseFetch = fake.fetch;
    const redirectProbeFetch: typeof fake.fetch = async (input, init) => {
      const url = new URL(input);
      const cookieHdr = new Headers(init.headers).get("cookie") ?? "";
      if (cookieHdr.includes("loser_tx=1")) loserCookieSeen = true;

      if (url.hostname === GP && url.pathname === "/ssl-vpn/prelogin.esp") {
        // Primary gateway redirects to regional host which sets a transaction cookie and answers SAML.
        return new Response(null, {
          status: 302,
          headers: { location: `https://${regionalHost}/ssl-vpn/prelogin.esp` },
        });
      }
      if (url.hostname === regionalHost && url.pathname === "/ssl-vpn/prelogin.esp") {
        const real = await baseFetch(`https://${GP}/ssl-vpn/prelogin.esp`, {
          ...init,
          method: "POST",
          headers: { "user-agent": "PAN GlobalProtect" },
          body: new URLSearchParams({ clientos: "Mac" }),
        });
        const headers = new Headers(real.headers);
        headers.append("set-cookie", "regional_tx=eu123; Path=/; Secure; HttpOnly");
        return new Response(await real.text(), { status: real.status, headers });
      }
      if (url.hostname === GP && url.pathname === "/global-protect/prelogin.esp") {
        // Losing portal probe sets a cookie before failing without SAML.
        return new Response("<prelogin-response><status>Error</status></prelogin-response>", {
          status: 200,
          headers: { "set-cookie": "loser_tx=1; Path=/; Secure; HttpOnly" },
        });
      }
      if (url.hostname === OKTA && url.pathname.includes("/sso/saml")) {
        const real = await baseFetch(input, init);
        const body = (await real.text()).replaceAll(GP, regionalHost);
        return new Response(body, { status: real.status, headers: real.headers });
      }
      if (url.hostname === regionalHost && url.pathname === "/SAML20/SP/ACS") {
        regionalCookieSentToAcs = cookieHdr.includes("regional_tx=eu123");
        return baseFetch(`https://${GP}/SAML20/SP/ACS`, init);
      }
      return baseFetch(input, init);
    };

    const result = await run({ fetch: redirectProbeFetch, hedgeDelayMs: 0 });
    expect(result.interface).toBe("gateway");
    expect(result.cookie).toBe(GP_COOKIE);
    expect(regionalCookieSentToAcs).toBe(true);
    expect(loserCookieSeen).toBe(false);
  });

  it("rejects cleanly instead of hanging when onProgress throws during the dual-interface race", async () => {
    // Throw on the first probe's onProgress.
    const { run: runFirst } = setup();
    await expect(
      runFirst({
        hedgeDelayMs: 0,
        onProgress: () => {
          throw new Error("progress-first-boom");
        },
      }),
    ).rejects.toThrow("progress-first-boom");

    // Throw on the second (hedged) probe's onProgress.
    const { run: runSecond } = setup({ gpSaml: ["portal"] });
    let calls = 0;
    await expect(
      runSecond({
        hedgeDelayMs: 0,
        onProgress: () => {
          calls++;
          if (calls === 2) throw new Error("progress-second-boom");
        },
      }),
    ).rejects.toThrow("progress-second-boom");
  });
});
