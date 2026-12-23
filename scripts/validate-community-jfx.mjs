#!/usr/bin/env node
/**
 * Fork-safe validator for community JFX 1.0 submissions.
 *
 * Enforces:
 *   - Fail-closed RFC 8785 JCS raw-JSON text guard (duplicate keys, unsafe ints,
 *     lone surrogates, excessive depth)
 *   - @justfixit/jfx-lang validatePackage() + dryRunPackage() for every declared
 *     platform (windows / macos / linux)
 *   - Rust validator.rs parity:
 *       * rollback.steps MUST be a non-empty array for ALL packages
 *       * signature_format (if present) MUST be "ed25519"
 *   - Community submission rules (for paths under fixtures/community/ or when
 *     --require-community is passed):
 *       * metadata.license MUST be "CC-BY-SA-4.0"
 *       * signatures.platform and signatures.vendor MUST NOT be present
 *       * signatures.content_hash MUST be present and match canonical SHA-256
 *
 * Usage:
 *   node scripts/validate-community-jfx.mjs [--json-report <path>] [--pr-number <n>] [--require-community] <files...>
 */

import { readFileSync, writeFileSync, existsSync, lstatSync } from "node:fs";
import { resolve, relative, isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";

const MARKER = "<!-- justfixit-jfx-validator -->";
const MAX_REPORT_MARKDOWN_BYTES = 16 * 1024;
const DEFAULT_PLATFORMS = ["windows", "macos", "linux"];
const SUPPORTED_PLATFORMS = new Set(DEFAULT_PLATFORMS);

function isCommunityPath(filePath) {
  const normalized = filePath.replace(/\\/g, "/");
  return (
    normalized.startsWith("fixtures/community/") ||
    normalized.includes("/fixtures/community/")
  );
}

function normalizeDisplayPath(filePath) {
  const rel = isAbsolute(filePath) ? relative(process.cwd(), filePath) : filePath;
  return rel.replace(/\\/g, "/").replace(/^pr-data\//, "");
}

function normalizePlatforms(pkg) {
  const raw = pkg?.metadata?.platform;
  if (Array.isArray(raw) && raw.length > 0) {
    const out = [];
    for (const p of raw) {
      if (typeof p === "string") {
        const lower = p.toLowerCase();
        if (lower === "all" || lower === "any") {
          return DEFAULT_PLATFORMS;
        }
        if (SUPPORTED_PLATFORMS.has(lower) && !out.includes(lower)) {
          out.push(lower);
        }
      }
    }
    if (out.length > 0) return out;
  }
  return ["windows"];
}

function sanitizeInline(text) {
  return String(text)
    .replace(/[\r\n]+/g, " ")
    .replace(/`/g, "'")
    .replace(/</g, "&lt;")
    .replace(/@/g, "@\u200b")
    .slice(0, 300);
}

export async function loadJfxLang() {
  const distUrl = pathToFileURL(
    resolve(process.cwd(), "packages/jfx-lang/dist/index.js"),
  ).href;
  return import(distUrl);
}

export function validateSingleFile(filePath, jfx, options = {}) {
  const displayPath = normalizeDisplayPath(filePath);
  const errors = [];
  const requireCommunity = Boolean(options.requireCommunity || isCommunityPath(displayPath));

  let rawText;
  try {
    if (lstatSync(filePath).isSymbolicLink()) {
      throw new Error("symlinks are not allowed");
    }
    rawText = readFileSync(filePath, "utf8");
  } catch (err) {
    return {
      file: displayPath,
      ok: false,
      community: requireCommunity,
      platforms: [],
      errors: [`Cannot read file: ${err?.message ?? String(err)}`],
    };
  }

  try {
    jfx.assertSafeJcsJsonText(rawText);
  } catch (err) {
    return {
      file: displayPath,
      ok: false,
      community: requireCommunity,
      platforms: [],
      errors: [`JCS safety guard failed: ${err?.message ?? String(err)}`],
    };
  }

  let pkg;
  try {
    pkg = JSON.parse(rawText);
  } catch (err) {
    return {
      file: displayPath,
      ok: false,
      community: requireCommunity,
      platforms: [],
      errors: [`Invalid JSON: ${err?.message ?? String(err)}`],
    };
  }

  if (!pkg || typeof pkg !== "object" || Array.isArray(pkg)) {
    return {
      file: displayPath,
      ok: false,
      community: requireCommunity,
      platforms: [],
      errors: ["Root JSON value must be an object."],
    };
  }

  // 1. Standard TS schema & vocabulary validation
  const validation = jfx.validatePackage(pkg);
  if (!validation.valid) {
    for (const e of validation.errors ?? []) {
      errors.push(`${e.path ? `${e.path}: ` : ""}${e.message}`);
    }
  }

  // 2. Rust validator.rs parity: rollback.steps MUST be non-empty for ALL packages
  if (!Array.isArray(pkg.rollback?.steps) || pkg.rollback.steps.length === 0) {
    errors.push(
      "rollback.steps: must be a non-empty array (Rust jfx-validate parity — include restorative steps or a LOG step).",
    );
  }

  // 3. Verifier parity: only ed25519 signature_format is accepted
  if (
    pkg.signature_format !== undefined &&
    pkg.signature_format !== null &&
    pkg.signature_format !== "ed25519"
  ) {
    errors.push(
      `signature_format: unsupported value "${sanitizeInline(pkg.signature_format)}" (only "ed25519" is supported).`,
    );
  }
  if (
    pkg.signatures?.signature_format !== undefined &&
    pkg.signatures?.signature_format !== null &&
    pkg.signatures?.signature_format !== "ed25519"
  ) {
    errors.push(
      `signatures.signature_format: unsupported value "${sanitizeInline(pkg.signatures.signature_format)}" (only "ed25519" is supported).`,
    );
  }

  // 4. Community submission policy rules
  if (requireCommunity) {
    if (pkg.metadata?.license !== "CC-BY-SA-4.0") {
      errors.push(
        `metadata.license: must be "CC-BY-SA-4.0" for community submissions (found ${JSON.stringify(pkg.metadata?.license ?? null)}).`,
      );
    }

    if (pkg.signatures?.platform !== undefined && pkg.signatures?.platform !== null) {
      errors.push(
        "signatures.platform: must be omitted on community PR submissions (unsigned drafts only — maintainers sign on release).",
      );
    }
    if (pkg.signatures?.vendor !== undefined && pkg.signatures?.vendor !== null) {
      errors.push(
        "signatures.vendor: must be omitted on community PR submissions (unsigned drafts only — maintainers sign on release).",
      );
    }

    const declaredHash = pkg.signatures?.content_hash;
    if (typeof declaredHash !== "string" || !declaredHash.startsWith("sha256:")) {
      errors.push(
        'signatures.content_hash: required for community submissions (must be "sha256:<hex>" computed with RFC 8785 JCS).',
      );
    } else {
      try {
        const expectedHash = jfx.computeContentHash(pkg);
        if (declaredHash !== expectedHash) {
          errors.push(
            `signatures.content_hash: mismatch (declared ${declaredHash}, expected ${expectedHash}).`,
          );
        }
      } catch (err) {
        errors.push(
          `signatures.content_hash: failed to compute canonical hash (${err?.message ?? String(err)}).`,
        );
      }
    }
  }

  // 5. Dry-run translation across all declared platforms
  const platforms = normalizePlatforms(pkg);
  for (const platform of platforms) {
    try {
      const dr = jfx.dryRunPackage(pkg, platform);
      if (!dr.valid) {
        for (const errMsg of dr.validation_errors ?? []) {
          const formatted = `[dry-run:${platform}] ${errMsg}`;
          if (!errors.includes(formatted)) errors.push(formatted);
        }
      }
    } catch (err) {
      errors.push(`[dry-run:${platform}] ${err?.message ?? String(err)}`);
    }
  }

  return {
    file: displayPath,
    ok: errors.length === 0,
    community: requireCommunity,
    platforms,
    errors,
  };
}

export function buildMarkdownReport(results) {
  const okCount = results.filter((r) => r.ok).length;
  const failCount = results.length - okCount;
  const heading =
    failCount === 0
      ? "### ✅ JFX Package Validation Passed"
      : "### ❌ JFX Package Validation Failed";

  const lines = [
    MARKER,
    heading,
    "",
    `Passed: **${okCount}** | Failed: **${failCount}**`,
    "",
  ];

  for (const r of results) {
    if (r.ok) {
      const plats = r.platforms.join(", ") || "windows";
      lines.push(
        `- ✅ \`${sanitizeInline(r.file)}\` — valid JFX 1.0, Rust-parity rollback OK, dry-run OK (${plats})`,
      );
    } else {
      lines.push(`- ❌ \`${sanitizeInline(r.file)}\``);
      for (const e of r.errors.slice(0, 8)) {
        lines.push(`  - ${sanitizeInline(e)}`);
      }
      if (r.errors.length > 8) {
        lines.push(`  - ... and ${r.errors.length - 8} more error(s)`);
      }
    }
  }

  lines.push("");
  if (failCount === 0) {
    lines.push(
      "Ready for maintainer review, OS testing, and official signing under **CC BY-SA 4.0**.",
    );
    lines.push("Tip: convert scripts in your browser at <https://justfixit.ai/convert>.");
  } else {
    lines.push(
      "Fix the errors above (or re-convert at <https://justfixit.ai/convert>) and push an update.",
    );
    lines.push(
      "Canonical submission path: `fixtures/community/<package_id>/<version>.jfx`.",
    );
  }

  let markdown = lines.join("\n");
  if (Buffer.byteLength(markdown, "utf8") > MAX_REPORT_MARKDOWN_BYTES) {
    markdown =
      markdown.slice(0, MAX_REPORT_MARKDOWN_BYTES - 64) +
      "\n\n*(Report truncated to fit comment size limit.)*";
  }
  return { okCount, failCount, passed: failCount === 0, markdown };
}

function parseArgs(argv) {
  let jsonReportPath = null;
  let prNumber = null;
  let requireCommunity = false;
  const files = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json-report") {
      jsonReportPath = argv[++i] ?? null;
    } else if (arg === "--pr-number") {
      const raw = argv[++i];
      const parsed = Number.parseInt(raw ?? "", 10);
      if (Number.isInteger(parsed) && parsed > 0) prNumber = parsed;
    } else if (arg === "--require-community") {
      requireCommunity = true;
    } else if (arg === "--") {
      files.push(...argv.slice(i + 1));
      break;
    } else if (!arg.startsWith("-")) {
      files.push(arg);
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return { jsonReportPath, prNumber, requireCommunity, files };
}

async function main() {
  const { jsonReportPath, prNumber, requireCommunity, files } = parseArgs(
    process.argv.slice(2),
  );

  if (files.length === 0) {
    const summary = {
      pr_number: prNumber,
      passed: true,
      ok_count: 0,
      fail_count: 0,
      results: [],
      markdown: `${MARKER}\nNo added or modified JFX files matched validation globs.`,
    };
    if (jsonReportPath) {
      writeFileSync(jsonReportPath, `${JSON.stringify(summary, null, 2)}\n`, "utf8");
    }
    console.log("No JFX files to validate.");
    return 0;
  }

  const jfx = await loadJfxLang();
  const results = [];
  for (const file of files) {
    if (!existsSync(file)) continue;
    results.push(validateSingleFile(file, jfx, { requireCommunity }));
  }

  const { okCount, failCount, passed, markdown } = buildMarkdownReport(results);
  const report = {
    pr_number: prNumber,
    passed,
    ok_count: okCount,
    fail_count: failCount,
    results,
    markdown,
  };

  if (jsonReportPath) {
    writeFileSync(jsonReportPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
  }

  if (passed) {
    console.log(markdown);
    return 0;
  }
  console.error(markdown);
  return 1;
}

const isEntrypoint =
  process.argv[1] && resolve(process.argv[1]) === resolve(new URL(import.meta.url).pathname);

if (isEntrypoint) {
  main()
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(err?.stack ?? String(err));
      process.exit(1);
    });
}
