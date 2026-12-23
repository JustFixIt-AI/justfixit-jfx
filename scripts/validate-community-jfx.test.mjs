import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  loadJfxLang,
  validateSingleFile,
  buildMarkdownReport,
} from "./validate-community-jfx.mjs";

function makeBasePackage() {
  return {
    jfx_version: "1.0",
    package_id: "com.community.test-os-preview",
    version: "1.0.0",
    metadata: {
      name: "OS version preview",
      description: "Read-only demonstration of JFX syntax and plan translation.",
      author: "Community Contributor",
      platform: ["windows", "macos", "linux"],
      category: "other",
      risk_level: "low",
      license: "CC-BY-SA-4.0",
      estimated_time_minutes: 1,
      requires_reboot: false,
      tags: ["example", "preview"],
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
    provenance: {
      generated_by: "human",
    },
    signatures: {},
  };
}

function withTempCommunityFile(pkg, fn) {
  const dir = mkdtempSync(join(tmpdir(), "jfx-val-test-"));
  const sub = join(dir, "fixtures", "community", pkg.package_id ?? "pkg");
  const file = join(sub, `${pkg.version ?? "1.0.0"}.jfx`);
  try {
    // Use requireCommunity option so we don't need deep mkdir; write directly in dir.
    const direct = join(dir, "submission.jfx");
    writeFileSync(direct, `${JSON.stringify(pkg, null, 2)}\n`, "utf8");
    return fn(direct, file);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("accepts valid unsigned CC-BY-SA-4.0 community package with non-empty rollback and matching content_hash", async () => {
  const jfx = await loadJfxLang();
  const pkg = makeBasePackage();
  pkg.signatures.content_hash = jfx.computeContentHash(pkg);

  withTempCommunityFile(pkg, (direct) => {
    const res = validateSingleFile(direct, jfx, { requireCommunity: true });
    assert.equal(res.ok, true, `Expected valid, got errors: ${res.errors.join(" | ")}`);
    const report = buildMarkdownReport([res]);
    assert.equal(report.passed, true);
    assert.equal(report.okCount, 1);
    assert.match(report.markdown, /justfixit-jfx-validator/);
  });
});

test("rejects empty rollback.steps (Rust parity)", async () => {
  const jfx = await loadJfxLang();
  const pkg = makeBasePackage();
  pkg.rollback.steps = [];
  pkg.signatures.content_hash = jfx.computeContentHash(pkg);

  withTempCommunityFile(pkg, (direct) => {
    const res = validateSingleFile(direct, jfx, { requireCommunity: true });
    assert.equal(res.ok, false);
    assert.ok(
      res.errors.some((e) => e.includes("rollback.steps")),
      `Expected rollback.steps error, got: ${res.errors.join(" | ")}`,
    );
  });
});

test("rejects missing metadata.license, rsa-sha256, platform sig, and mismatched content_hash", async () => {
  const jfx = await loadJfxLang();
  const pkg = makeBasePackage();
  delete pkg.metadata.license;
  pkg.signature_format = "rsa-sha256";
  pkg.signatures = {
    content_hash: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    platform: "deadbeef",
  };

  withTempCommunityFile(pkg, (direct) => {
    const res = validateSingleFile(direct, jfx, { requireCommunity: true });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes("metadata.license")));
    assert.ok(res.errors.some((e) => e.includes("signature_format")));
    assert.ok(res.errors.some((e) => e.includes("signatures.platform")));
    assert.ok(res.errors.some((e) => e.includes("content_hash: mismatch")));
  });
});

test("rejects duplicate JSON keys via JCS guard", async () => {
  const jfx = await loadJfxLang();
  const dir = mkdtempSync(join(tmpdir(), "jfx-val-jcs-"));
  const direct = join(dir, "dup.jfx");
  try {
    writeFileSync(direct, '{"package_id":"a","package_id":"b"}\n', "utf8");
    const res = validateSingleFile(direct, jfx, { requireCommunity: true });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes("JCS safety guard")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("refuses symlinked submissions and neutralises HTML and @mentions in the report", async () => {
  const jfx = await loadJfxLang();
  const dir = mkdtempSync(join(tmpdir(), "jfx-validate-sec-"));
  try {
    const target = join(dir, "real.jfx");
    const link = join(dir, "link.jfx");
    writeFileSync(target, "{}");
    symlinkSync(target, link);
    const res = validateSingleFile(link, jfx, { requireCommunity: true });
    assert.equal(res.ok, false);
    assert.match(res.errors.join("\n"), /symlinks are not allowed/);

    const { markdown } = buildMarkdownReport([
      { file: "x.jfx", ok: false, community: true, platforms: [], errors: ["<img src=x onerror=1> ping @everyone"] },
    ]);
    assert.ok(!markdown.includes("<img"));
    assert.ok(!/@everyone/.test(markdown));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
