import { linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

// Swaps the watched path for a symlink right after it was inspected, as an attacker sharing the folder could.
const swap = vi.hoisted(() => ({ path: "", target: "", skip: 0 }));
vi.mock("node:fs", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs")>();
  const lstatSync = (path: string, options?: never) => {
    try {
      return fs.lstatSync(path, options);
    } finally {
      if (swap.path && path === swap.path && swap.skip-- <= 0) {
        swap.path = "";
        fs.rmSync(path, { force: true });
        fs.symlinkSync(swap.target, path);
      }
    }
  };
  return { ...fs, default: fs, lstatSync };
});

const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));

const { runCli } = await import("../src/cli.js");

function setup() {
  const dir = mkdtempSync(join(tmpdir(), "jfx-out-race-"));
  dirs.push(dir);
  const outside = join(dir, "outside.txt");
  writeFileSync(outside, "keep me");
  return { dir, outside };
}

const MODEL_REPLY = {
  jfx_version: "1.0",
  package_id: "com.community.os-version-check",
  version: "1.0.0",
  metadata: {
    name: "Check OS Version",
    description: "Reads the local OS version for diagnostics.",
    author: "Contributor",
    platform: ["windows", "macos", "linux"],
    category: "other",
    risk_level: "low",
    estimated_time_minutes: 1,
    requires_reboot: false,
    tags: ["diagnostics", "os"],
  },
  diagnostics: {
    detection_rules: [],
    applies_when: "ALL",
  },
  prerequisites: [],
  execution: {
    steps: [
      {
        step: 1,
        op: "GET_OS_VERSION → $os_version",
        on_fail: "ABORT",
        timeout_seconds: 30,
      },
    ],
  },
  rollback: {
    steps: [
      {
        step: 1,
        op: "LOG 'Nothing to roll back: read-only check'",
        on_fail: "CONTINUE",
      },
    ],
  },
  verification: {
    success_criteria: [],
  },
};

function draftTo(out: string, err: string[]): Promise<number> {
  vi.stubGlobal("fetch", async () => new Response(JSON.stringify({ message: { content: JSON.stringify(MODEL_REPLY) } })));
  return runCli(["draft", "--symptom", "check os version", "--platform", "linux", "--provider", "ollama", "--out", out], {
    stdout: () => {},
    stderr: (l: string) => err.push(l),
  } as never);
}
afterEach(() => vi.unstubAllGlobals());

describe("CLI output races", () => {
  it.skipIf(process.platform === "win32")("draft --out does not write through a symlink planted after the check", async () => {
    const { dir, outside } = setup();
    const out = join(dir, "draft.jfx");
    writeFileSync(out, "old");
    // The first inspection is the argument check; swap after the one next to the write
    Object.assign(swap, { path: out, target: outside, skip: 1 });
    await draftTo(out, []);
    expect(swap.path).toBe("");
    expect(readFileSync(outside, "utf8")).toBe("keep me");
  });

  it("draft --out refuses a hard-linked target and fully replaces a longer file", async () => {
    const { dir, outside } = setup();
    const linked = join(dir, "linked.jfx");
    linkSync(outside, linked);
    const err: string[] = [];
    expect(await draftTo(linked, err)).toBe(1);
    expect(err.join("\n")).toMatch(/hard-linked/);
    expect(readFileSync(outside, "utf8")).toBe("keep me");

    const longer = join(dir, "longer.jfx");
    writeFileSync(longer, "x".repeat(50_000));
    expect(await draftTo(longer, err), err.join("\n")).toBe(0);
    expect(() => JSON.parse(readFileSync(longer, "utf8"))).not.toThrow();
  });

  it.skipIf(process.platform === "win32")("import --force does not write through a symlink planted after the check", async () => {
    const { dir, outside } = setup();
    const src = join(dir, "src");
    const out = join(dir, "out");
    mkdirSync(src);
    mkdirSync(join(out, "org.acme.flush"), { recursive: true });
    writeFileSync(join(src, "flush.sh"), "echo 'x'\n");
    const dest = join(out, "org.acme.flush", "1.0.0.jfx");
    writeFileSync(dest, "old");
    Object.assign(swap, { path: dest, target: outside, skip: 0 });
    await runCli(["import", src, "--out", out, "--prefix", "org.acme", "--force"], {
      stdout: () => {},
      stderr: () => {},
    } as never);
    expect(swap.path).toBe("");
    expect(readFileSync(outside, "utf8")).toBe("keep me");
  });
});
