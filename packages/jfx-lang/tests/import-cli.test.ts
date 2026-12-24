import { describe, it, expect, afterEach } from "vitest";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { JfxPackage } from "@justfixit/shared-types";
import { runCli } from "../src/cli.js";
import { validatePackage } from "../src/validator.js";
import { computeContentHash } from "../src/signature.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("jfx import <dir>", () => {
  it("converts mixed .ps1 and .sh scripts into validated <id>/1.0.0.jfx packages with content_hash", async () => {
    const src = makeTempDir("jfx-import-src-");
    const out = makeTempDir("jfx-import-out-");
    mkdirSync(join(src, "win"), { recursive: true });
    mkdirSync(join(src, "mac"), { recursive: true });
    mkdirSync(join(src, "node_modules", "ignored"), { recursive: true });

    writeFileSync(
      join(src, "win", "flush-dns.ps1"),
      "Clear-DnsClientCache\nRestart-Service -Name 'Spooler'\n",
      "utf-8",
    );
    writeFileSync(
      join(src, "mac", "dns-refresh.sh"),
      "#!/bin/bash\nsudo dscacheutil -flushcache\necho 'Done'\n",
      "utf-8",
    );
    writeFileSync(
      join(src, "node_modules", "ignored", "should-skip.sh"),
      "echo 'skip'\n",
      "utf-8",
    );

    const outLines: string[] = [];
    const errLines: string[] = [];
    const code = await runCli(
      ["import", src, "--out", out, "--prefix", "org.acme", "--json"],
      {
        platform: "macos",
        stdout: (l) => outLines.push(l),
        stderr: (l) => errLines.push(l),
      },
    );

    expect(code).toBe(0);
    expect(errLines).toEqual([]);
    const report = JSON.parse(outLines.join("\n"));
    expect(report.total).toBe(2);
    expect(report.converted).toBe(2);
    expect(report.partial).toBe(0);
    expect(report.failed).toBe(0);

    for (const r of report.results) {
      const fullOut = join(out, r.outputPath);
      expect(existsSync(fullOut)).toBe(true);
      const pkg = JSON.parse(readFileSync(fullOut, "utf-8")) as JfxPackage;
      expect(validatePackage(pkg).valid).toBe(true);
      expect(pkg.signatures?.content_hash).toBe(computeContentHash(pkg));
      expect(pkg.package_id.startsWith("org.acme.")).toBe(true);
    }
  });

  it("reports partial conversion in non-strict mode and fails in --strict mode without emitting shell", async () => {
    const src = makeTempDir("jfx-import-mixed-");
    const outNonStrict = makeTempDir("jfx-import-out-ns-");
    const outStrict = makeTempDir("jfx-import-out-s-");

    writeFileSync(
      join(src, "partial.ps1"),
      "Clear-DnsClientCache\nInvoke-Expression $payload\n",
      "utf-8",
    );

    const nsOut: string[] = [];
    const nsCode = await runCli(["import", src, "--out", outNonStrict, "--json"], {
      stdout: (l) => nsOut.push(l),
      stderr: () => {},
    });
    expect(nsCode).toBe(0);
    const nsReport = JSON.parse(nsOut.join("\n"));
    expect(nsReport.partial).toBe(1);
    expect(nsReport.converted).toBe(0);
    const pkgText = readFileSync(join(outNonStrict, nsReport.results[0].outputPath), "utf-8");
    expect(pkgText).not.toContain("Invoke-Expression");

    const sOut: string[] = [];
    const sCode = await runCli(
      ["import", src, "--out", outStrict, "--strict", "--json"],
      {
        stdout: (l) => sOut.push(l),
        stderr: () => {},
      },
    );
    expect(sCode).toBe(1);
    const sReport = JSON.parse(sOut.join("\n"));
    expect(sReport.failed).toBe(1);
    expect(sReport.results[0].outputPath).toBeNull();
  });

  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)("fails and names directories it could not read", async () => {
    const src = makeTempDir("jfx-import-unreadable-src-");
    const out = makeTempDir("jfx-import-unreadable-out-");
    writeFileSync(join(src, "safe.sh"), "echo 'safe'\n", "utf-8");
    const locked = join(src, "locked");
    mkdirSync(locked);
    const lines: string[] = [];
    const io = { stdout: (l: string) => void lines.push(l), stderr: () => {} };
    try {
      chmodSync(locked, 0o000);
      expect(await runCli(["import", src, "--out", out, "--json"], io)).toBe(1);
      expect(JSON.parse(lines.splice(0).join("\n")).unreadableDirs).toEqual(["locked"]);
      chmodSync(src, 0o000);
      expect(await runCli(["import", src, "--out", out], io)).toBe(1);
      expect(lines.join("\n")).toContain("Unreadable: .");
    } finally {
      chmodSync(src, 0o700);
      chmodSync(locked, 0o700);
    }
  });

  it.skipIf(process.platform === "win32")("skips symlinked scripts and refuses symlinked source directories", async () => {
    const src = makeTempDir("jfx-import-sym-src-");
    const out = makeTempDir("jfx-import-sym-out-");
    const targetDir = makeTempDir("jfx-import-outside-");
    const outsideScript = join(targetDir, "secret.sh");
    writeFileSync(outsideScript, "echo 'outside'\n", "utf-8");
    writeFileSync(join(src, "safe.sh"), "echo 'safe'\n", "utf-8");
    symlinkSync(outsideScript, join(src, "linked.sh"));

    const outLines: string[] = [];
    const code = await runCli(["import", src, "--out", out, "--json"], {
      stdout: (l) => outLines.push(l),
      stderr: () => {},
    });
    expect(code).toBe(0);
    const report = JSON.parse(outLines.join("\n"));
    expect(report.total).toBe(1);
    expect(report.skippedSymlinks).toEqual(["linked.sh"]);

    const symDir = join(targetDir, "sym-dir");
    symlinkSync(src, symDir);
    const symErr: string[] = [];
    const symCode = await runCli(["import", symDir, "--out", out], {
      stdout: () => {},
      stderr: (l) => symErr.push(l),
    });
    expect(symCode).toBe(1);
    expect(symErr.join(" ")).toContain("not a symlink");
  });

  it.skipIf(process.platform === "win32")("refuses to write through a pre-planted symlink at <out>/<package-id>", async () => {
    const src = makeTempDir("jfx-import-pd-src-");
    const out = makeTempDir("jfx-import-pd-out-");
    const outside = makeTempDir("jfx-import-pd-outside-");
    writeFileSync(join(src, "flush.sh"), "echo 'x'\n", "utf-8");
    symlinkSync(outside, join(out, "org.acme.flush"));

    const lines: string[] = [];
    const code = await runCli(["import", src, "--out", out, "--prefix", "org.acme", "--json"], {
      stdout: (l) => lines.push(l),
      stderr: () => {},
    });
    expect(code).toBe(1);
    const report = JSON.parse(lines.join("\n"));
    expect(report.failed).toBe(1);
    expect(existsSync(join(outside, "1.0.0.jfx"))).toBe(false);
  });

  it("does not overwrite existing packages without --force and exits 1", async () => {
    const src = makeTempDir("jfx-import-ow-src-");
    const out = makeTempDir("jfx-import-ow-out-");
    writeFileSync(join(src, "flush.sh"), "echo 'x'\n", "utf-8");
    const args = ["import", src, "--out", out, "--prefix", "org.acme", "--json"];
    const deps = { stdout: () => {}, stderr: () => {} };

    expect(await runCli(args, deps)).toBe(0);
    const dest = join(out, "org.acme.flush", "1.0.0.jfx");
    writeFileSync(dest, "SENTINEL", "utf-8");

    expect(await runCli(args, deps)).toBe(1);
    expect(readFileSync(dest, "utf-8")).toBe("SENTINEL");

    expect(await runCli([...args, "--force"], deps)).toBe(0);
    expect(readFileSync(dest, "utf-8")).not.toBe("SENTINEL");
  });

  it("exits 1 when any script fails even if others converted", async () => {
    const src = makeTempDir("jfx-import-mix-src-");
    const out = makeTempDir("jfx-import-mix-out-");
    writeFileSync(join(src, "good.sh"), "echo 'x'\n", "utf-8");
    writeFileSync(join(src, "bad.ps1"), "Invoke-Expression $payload\n", "utf-8");

    const lines: string[] = [];
    const code = await runCli(["import", src, "--out", out, "--strict", "--json"], {
      stdout: (l) => lines.push(l),
      stderr: () => {},
    });
    expect(code).toBe(1);
    const report = JSON.parse(lines.join("\n"));
    expect(report.failed).toBeGreaterThan(0);
  });

  it("rejects --prefix segments that start or end with a hyphen", async () => {
    const src = makeTempDir("jfx-import-pfx-");
    const err: string[] = [];
    expect(
      await runCli(["import", src, "--out", src, "--prefix", "a.-b"], {
        stdout: () => {},
        stderr: (l) => err.push(l),
      }),
    ).toBe(1);
    expect(err.join(" ")).toContain("--prefix");
  });

  it("prints usage and rejects missing --out or invalid --prefix", async () => {
    const src = makeTempDir("jfx-import-arg-");
    const usage: string[] = [];
    expect(await runCli(["import", "--help"], { stdout: (l) => usage.push(l), stderr: () => {} })).toBe(0);
    expect(usage.join("\n")).toContain("jfx import <dir> --out <dir>");

    const err1: string[] = [];
    expect(await runCli(["import", src], { stdout: () => {}, stderr: (l) => err1.push(l) })).toBe(1);
    expect(err1.join(" ")).toContain("--out");

    const err2: string[] = [];
    expect(
      await runCli(["import", src, "--out", src, "--prefix", "../bad"], {
        stdout: () => {},
        stderr: (l) => err2.push(l),
      }),
    ).toBe(1);
    expect(err2.join(" ")).toContain("--prefix");
  });
});
