import { mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import type { Cookie } from "../src/index.js";

let failLockReadsRemaining = 0;
let failLockUnlinksRemaining = 0;

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...actual,
    readFile: (async (...args: Parameters<typeof actual.readFile>) => {
      const target = String(args[0]);
      if (target.endsWith("example.okta.com.json.lock") && failLockReadsRemaining > 0) {
        failLockReadsRemaining--;
        const err = Object.assign(new Error("simulated transient EIO"), { code: "EIO" });
        throw err;
      }
      return actual.readFile(...args);
    }) as typeof actual.readFile,
    rm: (async (...args: Parameters<typeof actual.rm>) => {
      const target = String(args[0]);
      if (target.endsWith("example.okta.com.json.lock") && failLockUnlinksRemaining > 0) {
        failLockUnlinksRemaining--;
        const err = Object.assign(new Error("simulated transient unlink EIO"), { code: "EIO" });
        throw err;
      }
      return actual.rm(...args);
    }) as typeof actual.rm,
  };
});

import { readOktaSession, saveOktaSession } from "../src/cli/store.js";

const OKTA = "example.okta.com";
const TARGET = "https://sp.example.edu/login/index.php";
const cookie = (value: string): Cookie => ({
  name: "sid",
  value,
  domain: OKTA,
  path: "/",
  secure: true,
  httpOnly: true,
});

describe("lock unlock resilience", () => {
  it("never strands our own live-PID lock when ownership reads fail with transient or persistent EIO during unlock", async () => {
    const home = await mkdtemp(join(tmpdir(), "okta-auth-unlock-"));
    process.env.OKTA_AUTH_HOME = home;
    const oktaDir = join(home, "okta-sessions");
    const lockFile = join(oktaDir, `${OKTA}.json.lock`);

    // 1. Single transient EIO during unlock: retried and removed cleanly.
    failLockReadsRemaining = 1;
    await saveOktaSession([cookie("v1")], TARGET, "alice@example.edu", OKTA, { isDefaultAccount: true });
    await expect(stat(lockFile)).rejects.toMatchObject({ code: "ENOENT" });

    // 2. Persistent EIO across all 3 unlock read retries: falls back to inode-verified unlink!
    failLockReadsRemaining = 10;
    await saveOktaSession([cookie("v2")], TARGET, "alice@example.edu", OKTA, { isDefaultAccount: true });
    failLockReadsRemaining = 0;
    await expect(stat(lockFile)).rejects.toMatchObject({ code: "ENOENT" });

    // 3. Immediately following write succeeds cleanly without timing out!
    await saveOktaSession([cookie("v3")], TARGET, "alice@example.edu", OKTA, { isDefaultAccount: true });
    expect((await readOktaSession(TARGET)).map((c) => c.value)).toEqual(["v3"]);
    expect((await readdir(oktaDir)).filter((name) => name.includes(".lock") || name.includes(".reclaim"))).toEqual([]);
  });

  it("retries lock unlink on transient EIO during unlock instead of stranding our live-PID lock", async () => {
    const home = await mkdtemp(join(tmpdir(), "okta-auth-unlink-retry-"));
    process.env.OKTA_AUTH_HOME = home;
    const oktaDir = join(home, "okta-sessions");
    const lockFile = join(oktaDir, `${OKTA}.json.lock`);

    failLockUnlinksRemaining = 2;
    await saveOktaSession([cookie("unlink-retry-1")], TARGET, "alice@example.edu", OKTA, { isDefaultAccount: true });
    expect(failLockUnlinksRemaining).toBe(0);
    await expect(stat(lockFile)).rejects.toMatchObject({ code: "ENOENT" });

    // Immediately following write succeeds cleanly without timing out.
    await saveOktaSession([cookie("unlink-retry-2")], TARGET, "alice@example.edu", OKTA, { isDefaultAccount: true });
    expect((await readOktaSession(TARGET)).map((c) => c.value)).toEqual(["unlink-retry-2"]);
    expect((await readdir(oktaDir)).filter((name) => name.includes(".lock") || name.includes(".reclaim"))).toEqual([]);
  });

  it("self-reclaims an abandoned own-PID lock when unlock exhausts all unlink retries on EIO", async () => {
    const home = await mkdtemp(join(tmpdir(), "okta-auth-abandoned-self-reclaim-"));
    process.env.OKTA_AUTH_HOME = home;
    const oktaDir = join(home, "okta-sessions");
    const lockFile = join(oktaDir, `${OKTA}.json.lock`);

    // Inject EIO on 8 consecutive unlink calls: exhausts all 6 unlock attempts of write #1
    // (leaving our own live-PID lock on disk) plus 2 more failures when write #2 reclaims it!
    failLockUnlinksRemaining = 8;
    await saveOktaSession([cookie("abandoned-1")], TARGET, "alice@example.edu", OKTA, { isDefaultAccount: true });
    expect(failLockUnlinksRemaining).toBe(2);
    // Lock is still present on disk after write #1 exhausted its unlock retry budget.
    await expect(stat(lockFile)).resolves.toBeDefined();

    // Write #2 immediately self-reclaims our abandoned own-PID lock without timing out!
    await saveOktaSession([cookie("abandoned-2")], TARGET, "alice@example.edu", OKTA, { isDefaultAccount: true });
    expect(failLockUnlinksRemaining).toBe(0);
    await expect(stat(lockFile)).rejects.toMatchObject({ code: "ENOENT" });
    expect((await readOktaSession(TARGET)).map((c) => c.value)).toEqual(["abandoned-2"]);
    expect((await readdir(oktaDir)).filter((name) => name.includes(".lock") || name.includes(".reclaim"))).toEqual([]);
  });

  it("never spawns an un-mutexed background sweep timer that could race with a live replacement lock", async () => {
    const home = await mkdtemp(join(tmpdir(), "okta-auth-no-bg-sweep-"));
    process.env.OKTA_AUTH_HOME = home;
    const oktaDir = join(home, "okta-sessions");
    const lockFile = join(oktaDir, `${OKTA}.json.lock`);

    // Exhaust all 6 unlock unlink attempts so the lock is recorded as abandoned.
    failLockUnlinksRemaining = 6;
    await saveOktaSession([cookie("abandoned-bg")], TARGET, "alice@example.edu", OKTA, { isDefaultAccount: true });
    expect(failLockUnlinksRemaining).toBe(0);
    await expect(stat(lockFile)).resolves.toBeDefined();

    // Replace the abandoned lock with a live writer's lock and wait across timer ticks:
    // NO un-mutexed background timer may run or unlink the live replacement lock!
    const replacementPayload = JSON.stringify({ pid: process.pid, token: "live-replacement", createdAt: Date.now() });
    await rm(lockFile, { force: true });
    await writeFile(lockFile, replacementPayload);
    await new Promise((res) => setTimeout(res, 350));
    expect(await readFile(lockFile, "utf8")).toBe(replacementPayload);
    await rm(lockFile, { force: true });
  });

  it("serializes abandoned-lock self-reclamation across distinct ESM imports via shared globalThis storeLocks", async () => {
    const home = await mkdtemp(join(tmpdir(), "okta-auth-dual-esm-abandoned-"));
    process.env.OKTA_AUTH_HOME = home;
    const oktaDir = join(home, "okta-sessions");
    const lockFile = join(oktaDir, `${OKTA}.json.lock`);

    // Exhaust all 6 unlock attempts so our own live-PID lock is abandoned on disk.
    failLockUnlinksRemaining = 6;
    await saveOktaSession([cookie("seed-sid")], TARGET, "seed@example.edu", OKTA, { isDefaultAccount: true });
    expect(failLockUnlinksRemaining).toBe(0);
    await expect(stat(lockFile)).resolves.toBeDefined();

    // Two distinct dynamic ESM module instances concurrently reclaim and write different accounts.
    const [storeA, storeB] = await Promise.all([
      import("../src/cli/store.js?dup=a" as string) as Promise<typeof import("../src/cli/store.js")>,
      import("../src/cli/store.js?dup=b" as string) as Promise<typeof import("../src/cli/store.js")>,
    ]);
    await Promise.all([
      storeA.saveOktaSession([cookie("alice-sid")], TARGET, "alice@example.edu", OKTA, { isDefaultAccount: true }),
      storeB.saveOktaSession([cookie("bob-sid")], TARGET, "bob@example.edu", OKTA, { isDefaultAccount: false }),
    ]);

    const saved = JSON.parse(await readFile(join(oktaDir, `${OKTA}.json`), "utf8")) as {
      accounts: Record<string, { cookies: Cookie[] }>;
    };
    expect(Object.keys(saved.accounts).sort()).toEqual(["alice@example.edu", "bob@example.edu", "seed@example.edu"]);
    expect(saved.accounts["alice@example.edu"]!.cookies.map((c) => c.value)).toEqual(["alice-sid"]);
    expect(saved.accounts["bob@example.edu"]!.cookies.map((c) => c.value)).toEqual(["bob-sid"]);
    expect((await readdir(oktaDir)).filter((name) => name.includes(".lock") || name.includes(".reclaim"))).toEqual([]);
  });
});
