import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { chmod, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { formatJson, main, progressReporter } from "../src/cli/main.js";
import { saveSession } from "../src/cli/store.js";

const URL_A = "https://learning.example.edu/login/index.php";

let home: string;
beforeEach(async () => {
  home = await mkdtemp(join(tmpdir(), "okta-cli-out-"));
  process.env.OKTA_AUTH_HOME = home;
});
afterEach(async () => {
  vi.restoreAllMocks();
  delete process.env.OKTA_AUTH_HOME;
  await rm(home, { recursive: true, force: true });
});

describe("CLI output compactness", () => {
  it("emits compact JSON when stdout is piped and always when alwaysCompact is set", () => {
    const sample = { host: "learning.example.edu", cookies: 2 };
    const orig = Object.getOwnPropertyDescriptor(process.stdout, "isTTY");
    try {
      Object.defineProperty(process.stdout, "isTTY", { value: false, configurable: true });
      expect(formatJson(sample)).toBe('{"host":"learning.example.edu","cookies":2}');

      Object.defineProperty(process.stdout, "isTTY", { value: true, configurable: true });
      expect(formatJson(sample)).toContain("\n  ");
      expect(formatJson(sample, true)).toBe('{"host":"learning.example.edu","cookies":2}');
    } finally {
      if (orig) Object.defineProperty(process.stdout, "isTTY", orig);
      else delete (process.stdout as { isTTY?: boolean }).isTTY;
    }
  });

  it("emits single-line compact JSON for status, cookies, and logout when piped", async () => {
    await saveSession(URL_A, [
      {
        name: "MoodleSession",
        value: "authed",
        domain: "learning.example.edu",
        path: "/",
        secure: true,
        httpOnly: true,
      },
    ]);

    const orig = Object.getOwnPropertyDescriptor(process.stdout, "isTTY");
    Object.defineProperty(process.stdout, "isTTY", { value: false, configurable: true });
    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((msg?: unknown) => logs.push(String(msg)));
    try {
      expect(await main(["status", "--json"])).toBe(0);
      expect(logs.at(-1)).not.toContain("\n");
      expect(JSON.parse(logs.at(-1)!)).toHaveLength(1);

      expect(await main(["cookies", URL_A, "--json"])).toBe(0);
      expect(logs.at(-1)).not.toContain("\n");
      expect(JSON.parse(logs.at(-1)!)[0].name).toBe("MoodleSession");

      expect(await main(["logout", URL_A, "--json"])).toBe(0);
      expect(logs.at(-1)).toBe('{"removed":["learning.example.edu"]}');
    } finally {
      if (orig) Object.defineProperty(process.stdout, "isTTY", orig);
      else delete (process.stdout as { isTTY?: boolean }).isTTY;
    }
  });

  it("prints a concise unknown-command error without dumping full usage", async () => {
    const errors: string[] = [];
    vi.spyOn(console, "error").mockImplementation((msg?: unknown) => errors.push(String(msg)));

    expect(await main(["bogus"])).toBe(1);
    expect(errors).toEqual([`okta-auth: unknown command "bogus". Run 'okta-auth --help'.`]);
  });

  it("suppresses stderr progress output under --json or non-TTY stderr", () => {
    const errors: string[] = [];
    vi.spyOn(console, "error").mockImplementation((msg?: unknown) => errors.push(String(msg)));
    const orig = Object.getOwnPropertyDescriptor(process.stderr, "isTTY");
    try {
      Object.defineProperty(process.stderr, "isTTY", { value: true, configurable: true });
      progressReporter(true)("Opening example.edu");
      expect(errors).toEqual([]);

      progressReporter(false)("Opening example.edu");
      expect(errors).toEqual(["okta-auth: Opening example.edu..."]);

      errors.length = 0;
      Object.defineProperty(process.stderr, "isTTY", { value: false, configurable: true });
      progressReporter(false)("Opening example.edu");
      expect(errors).toEqual([]);
    } finally {
      if (orig) Object.defineProperty(process.stderr, "isTTY", orig);
      else delete (process.stderr as { isTTY?: boolean }).isTTY;
    }
  });

  it("executes CLI subprocess normally even when VITEST=true is set in env", async () => {
    const pkgRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
    let cliEntry = join(pkgRoot, "dist", "cli", "main.js");
    if (!existsSync(cliEntry)) {
      const outDir = join(home, "dist");
      execFileSync(join(pkgRoot, "node_modules", ".bin", "tsc"), ["-p", join(pkgRoot, "tsconfig.build.json"), "--outDir", outDir], {
        cwd: pkgRoot,
      });
      cliEntry = join(outDir, "cli", "main.js");
    }

    const env = { ...process.env, VITEST: "true", OKTA_AUTH_HOME: home };
    const directOut = execFileSync(process.execPath, [cliEntry, "--version"], { env, encoding: "utf8" }).trim();
    expect(directOut).toMatch(/^\d+\.\d+\.\d+/);

    // Also works when invoked through a symlink (like ~/.bun/bin/okta-auth).
    const link = join(home, "okta-auth-link.js");
    await symlink(cliEntry, link);
    const linkOut = execFileSync(process.execPath, [link, "--version"], { env, encoding: "utf8" }).trim();
    expect(linkOut).toBe(directOut);
  });

  it("surfaces 1Password provider failure in quiet / piped export and login --json modes", async () => {
    // Configure 1Password op:// references in config + a fake `op` binary that exits 1.
    await writeFile(
      join(home, "config.json"),
      JSON.stringify({
        credential_provider: "op",
        op_env_file: join(home, "op.env"),
      }),
    );
    await writeFile(
      join(home, "op.env"),
      "OKTA_USERNAME=op://Private/Okta/username\nOKTA_PASSWORD=op://Private/Okta/password\n",
    );
    const fakeBin = join(home, "bin");
    const fakeOp = join(fakeBin, "op");
    const { mkdir } = await import("node:fs/promises");
    await mkdir(fakeBin, { recursive: true });
    await writeFile(fakeOp, "#!/bin/sh\necho '1Password vault locked' >&2\nexit 1\n");
    await chmod(fakeOp, 0o755);

    const origPath = process.env.PATH;
    const origUser = process.env.OKTA_USERNAME;
    const origPass = process.env.OKTA_PASSWORD;
    const origTotp = process.env.OKTA_TOTP_SECRET;
    const origStderrTty = Object.getOwnPropertyDescriptor(process.stderr, "isTTY");
    const origStdoutTty = Object.getOwnPropertyDescriptor(process.stdout, "isTTY");
    const errors: string[] = [];
    vi.spyOn(console, "error").mockImplementation((msg?: unknown) => errors.push(String(msg)));
    try {
      process.env.PATH = `${fakeBin}:${origPath ?? ""}`;
      delete process.env.OKTA_USERNAME;
      delete process.env.OKTA_PASSWORD;
      delete process.env.OKTA_TOTP_SECRET;
      Object.defineProperty(process.stderr, "isTTY", { value: false, configurable: true });
      Object.defineProperty(process.stdout, "isTTY", { value: false, configurable: true });

      // 1. `export --dangerously-print-password-and-totp-secret` with piped stderr must surface the 1Password error!
      expect(await main(["export", "--dangerously-print-password-and-totp-secret"])).toBe(1);
      expect(errors.join("\n")).toContain(
        "Could not read the username and password from 1Password: op inject exited with status 1",
      );

      // 2. `login --json` (quiet progress) must surface the 1Password error inside MissingCredentialsError!
      const { fakeSso, TARGET } = await import("./fake-sso.js");
      const fake = fakeSso({ now: Date.now });
      vi.stubGlobal("fetch", fake.fetch);
      await expect(main(["login", TARGET, "--json"])).rejects.toThrow(
        "Could not read the username and password from 1Password: op inject exited with status 1",
      );
    } finally {
      vi.unstubAllGlobals();
      if (origPath === undefined) delete process.env.PATH;
      else process.env.PATH = origPath;
      if (origUser !== undefined) process.env.OKTA_USERNAME = origUser;
      if (origPass !== undefined) process.env.OKTA_PASSWORD = origPass;
      if (origTotp !== undefined) process.env.OKTA_TOTP_SECRET = origTotp;
      if (origStderrTty) Object.defineProperty(process.stderr, "isTTY", origStderrTty);
      else delete (process.stderr as { isTTY?: boolean }).isTTY;
      if (origStdoutTty) Object.defineProperty(process.stdout, "isTTY", origStdoutTty);
      else delete (process.stdout as { isTTY?: boolean }).isTTY;
    }
  });
});
