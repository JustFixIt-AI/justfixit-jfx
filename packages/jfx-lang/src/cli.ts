#!/usr/bin/env node
/**
 * JFX CLI — Safe dry-run preview (default), verified execution, and pure
 * `node:crypto` Ed25519 keygen / sign / verify subcommands for JFX packages.
 *
 * Security invariants (fail-closed):
 *   1. Dry-run is the DEFAULT mode (`dryRun = true`). Running `jfx <fixture.json>`
 *      or `jfx --dry-run <fixture.json>` validates schema/operations, checks
 *      `signatures.content_hash` integrity whenever declared, prints the
 *      execution plan, and performs zero system mutations.
 *   2. Real execution requires ALL FIVE gates in order BEFORE printing
 *      `Mode: REAL` or constructing an executor:
 *      (a) explicit `--execute` flag (cannot be combined with `--dry-run`),
 *      (b) schema & zero-shell JFX vocabulary validation (`validatePackage` +
 *          step-level `dryRunPackage`),
 *      (c) cryptographic signature + canonical content-hash verification against
 *          a trusted public key (`--trusted-key <hex|path>`,
 *          `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`, or bundled trust root
 *          `config/trust/jfx-production-public-key.hex`), supporting Hybrid v2
 *          (`ML-DSA-87 + ECDSA P-384` via `@justfixit/signing`) and Ed25519 v1
 *          (`.hex`, SPKI `.pem`, or inline 64-hex),
 *      (d) explicit interactive human confirmation (`"yes"` on a TTY, or an
 *          injected confirmation hook in tests). Non-interactive stdin fails
 *          closed without executing, AND
 *      (e) a verified pre-execution system snapshot (`createPreExecutionSnapshot`,
 *          or an injected `createSnapshot` hook in tests) — if snapshot creation
 *          fails, execution aborts fail-closed with zero executor calls.
 *   3. `jfx keygen`, `jfx sign`, and `jfx verify` use pure `node:crypto`
 *      Ed25519 operations (zero `openssl` dependency — works identically on
 *      stock macOS, Linux, and Windows).
 *
 * Usage:
 *   jfx [--dry-run] <fixture.json>
 *   jfx --execute [--trusted-key <hex|path>] [--no-sudo] [--verbose] <fixture.json>
 *   jfx keygen --out <dir> [--force]
 *   jfx sign <pkg.json> (--private-key <path> | --gen-key [--dev-skip-rust]) [--rust-bin <path>] [--out <path>] [--signer <name>]
 *   jfx verify <pkg.json> [--trusted-key <hex|path>]
 *   jfx convert <script.ps1|script.sh> [--platform windows|macos|linux] [--lang powershell|bash|auto] [--id <reverse.dns.id>] [--name <title>] [--out <pkg.json>] [--strict]
 */

import { execFileSync } from "node:child_process";
import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
} from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  ftruncateSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
  existsSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, extname, join, relative, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";
import type { HybridPublicKeyV2, JfxPackage } from "@justfixit/shared-types";
import { validatePackage } from "./validator.js";
import { createInterpreter } from "./interpreter.js";
import type { CommandExecutor, StepEvent } from "./interpreter.js";
import { dryRunPackage } from "./dry-run.js";
import type { DryRunPlatform } from "./dry-run.js";
import { createRealExecutor } from "./executor.js";
import {
  assertSafeJcsJsonText,
  assertSafeJcsValue,
  computeContentHash,
  derivePublicKeyHex,
  signContentHash,
  verifyPackage,
  verifyPackageHybridV2,
} from "./signature.js";
import {
  convertScriptToJfx,
  MAX_CONVERTER_SCRIPT_BYTES,
  type ScriptLanguage,
} from "./converter.js";
import {
  buildDraftPrompts,
  createByoLlmCompleter,
  draftJfxWithLlm,
  DEFAULT_DRAFT_MAX_RETRIES,
  DEFAULT_DRAFT_TIMEOUT_MS,
  DEFAULT_PROVIDER_ENDPOINTS,
  DEFAULT_PROVIDER_MODELS,
  type DraftProvider,
} from "./draft.js";
import {
  createPreExecutionSnapshot,
  restorePreExecutionSnapshot,
  type PreExecutionSnapshot,
  type RestoreSnapshotOptions,
  type RestoreSnapshotResult,
  type SnapshotProvider,
  type SnapshotStateRestorer,
} from "./snapshot.js";

// ── Constants & Types ────────────────────────────────────────────

const HEX64_RE = /^[0-9a-f]{64}$/i;
const MAX_TRUSTED_KEY_FILE_BYTES = 64 * 1024;
const MAX_PACKAGE_FILE_BYTES = 4 * 1024 * 1024;
const RUST_VALIDATOR_TIMEOUT_MS = 30_000;

const CLI_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_TRUST_ROOT_CANDIDATES: readonly string[] = [
  resolve(CLI_DIR, "../../../config/trust/jfx-production-public-key.hex"),
  resolve(CLI_DIR, "../../config/trust/jfx-production-public-key.hex"),
];

/** Parsed CLI arguments for `jfx`. */
export interface ParsedCliArgs {
  dryRun: boolean;
  execute: boolean;
  noSudo: boolean;
  verbose: boolean;
  trustedKey?: string;
  fixturePath: string;
}

/** Resolved trust anchor used to cryptographically verify a package prior to execution. */
export type ResolvedTrustAnchor =
  | { kind: "ed25519"; publicKeyHex: string; source: string }
  | { kind: "hybrid-v2"; publicKeys: HybridPublicKeyV2[]; source: string };

/** Outcome of cryptographic signature verification before execution. */
export interface ExecutionSignatureVerification {
  valid: boolean;
  scheme: "ed25519-v1" | "hybrid-v2";
  detail?: string;
  error?: string;
}

/** Injectable runtime dependencies for deterministic testing of {@link runCli}. */
export interface CliDeps {
  env?: NodeJS.ProcessEnv;
  platform?: DryRunPlatform;
  stdout?: (line: string) => void;
  stderr?: (line: string) => void;
  /**
   * Explicit confirmation hook for testing or embedding.
   * When omitted, {@link promptInteractiveConfirmation} prompts on a TTY and
   * fails closed when `stdin` is non-interactive.
   */
  confirm?: (pkg: JfxPackage) => Promise<boolean> | boolean;
  /** Executor factory override for deterministic unit testing. */
  createExecutor?: (opts: { verbose: boolean; skipElevated: boolean }) => CommandExecutor;
  /**
   * Pre-execution snapshot provider override for deterministic testing or custom
   * OS snapshot integration. Defaults to {@link createPreExecutionSnapshot}.
   */
  createSnapshot?: SnapshotProvider;
  /** Override bundled trust root lookup paths for deterministic unit testing. */
  defaultTrustRootPaths?: readonly string[];
  /** Optional `execFileSync` implementation override for deterministic Rust validator testing. */
  execFileSyncImpl?: typeof execFileSync;
  /** Optional state restorer override for deterministic `jfx restore` tests. */
  stateRestorer?: SnapshotStateRestorer;
  /** Optional snapshot restorer override for deterministic `jfx restore` tests. */
  restoreSnapshot?: (
    backupDir: string,
    options?: RestoreSnapshotOptions,
  ) => Promise<RestoreSnapshotResult>;
}

// ── Usage & Arg Parsing ──────────────────────────────────────────

function printUsage(write: (line: string) => void): void {
  write("Usage:");
  write("  jfx [--dry-run] [--execute] [--trusted-key <hex|path>] [--no-sudo] [--verbose] <fixture.json>");
  write("  jfx keygen --out <dir> [--force]");
  write("  jfx sign <pkg.json> (--private-key <path> | --gen-key [--dev-skip-rust]) [--rust-bin <path>] [--out <path>] [--signer <name>]");
  write("  jfx verify <pkg.json> [--trusted-key <hex|path>]");
  write("  jfx convert <script.ps1|script.sh> [--platform windows|macos|linux] [--lang powershell|bash|auto] [--id <id>] [--name <title>] [--out <pkg.json>] [--strict]");
  write("  jfx import <dir> --out <dir> [--platform windows|macos|linux] [--lang powershell|bash|auto] [--prefix <namespace>] [--strict|--non-strict] [--force] [--json]");
  write("  jfx draft --symptom <text> [--platform windows|macos|linux] [--provider ollama|openai|anthropic|gemini] [--model <name>] [--out <file> | --out-dir <dir>] [--print-prompt]");
  write("  jfx restore <snapshot-dir> [--dry-run] [--execute]");
  write("");
  write("Default mode is dry-run (no changes made). Real execution requires --execute,");
  write("a valid cryptographic signature under a trusted key, and interactive confirmation.");
  write("");
  write("Flags:");
  write("  --dry-run                  Show execution plan without running anything (default)");
  write("  --execute                  Execute a verified JFX package after confirmation");
  write("  --trusted-key <hex|path>   Trusted 64-hex Ed25519 key or key file (.hex, SPKI .pem, or hybrid v2 .json)");
  write("  --no-sudo                  Skip commands that require elevation");
  write("  --verbose, -v              Print each command before execution");
  write("  --help, -h                 Show this usage message");
}

/**
 * Parse and validate CLI arguments fail-closed.
 *
 * Defaults to dry-run (`dryRun: true`, `execute: false`) unless `--execute` is
 * explicitly passed. Rejects unknown flags, conflicting `--dry-run` + `--execute`,
 * missing `--trusted-key` values, and missing or extra positional file arguments.
 *
 * @param argv CLI arguments excluding `node` and script path.
 * @returns Validated {@link ParsedCliArgs}.
 * @throws Error with an actionable message when arguments are invalid.
 */
export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  let explicitDryRun = false;
  let execute = false;
  let noSudo = false;
  let verbose = false;
  let trustedKey: string | undefined;
  const files: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--dry-run") {
      explicitDryRun = true;
    } else if (arg === "--execute") {
      execute = true;
    } else if (arg === "--no-sudo") {
      noSudo = true;
    } else if (arg === "--verbose" || arg === "-v") {
      verbose = true;
    } else if (arg === "--trusted-key") {
      const next = argv[i + 1];
      if (!next || !next.trim() || next.startsWith("-")) {
        throw new Error("--trusted-key requires a 64-hex public key or file path");
      }
      trustedKey = next.trim();
      i += 1;
    } else if (arg.startsWith("--trusted-key=")) {
      const val = arg.slice("--trusted-key=".length).trim();
      if (!val) {
        throw new Error("--trusted-key requires a non-empty 64-hex public key or file path");
      }
      trustedKey = val;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag: ${arg}`);
    } else {
      files.push(arg);
    }
  }

  if (explicitDryRun && execute) {
    throw new Error("Conflicting flags: --dry-run and --execute cannot be combined");
  }
  if (files.length === 0) {
    throw new Error("Missing required <fixture.json> path");
  }
  if (files.length > 1) {
    throw new Error(`Expected a single fixture path, received ${files.length}`);
  }

  return {
    dryRun: !execute,
    execute,
    noSudo,
    verbose,
    trustedKey,
    fixturePath: files[0],
  };
}

// ── Trust Root Resolution & Signature Verification ───────────────

function isHybridPublicKeyV2(value: unknown): value is HybridPublicKeyV2 {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  return (
    typeof obj["key_id"] === "string" &&
    obj["key_id"].length > 0 &&
    typeof obj["p384_spki_b64"] === "string" &&
    obj["p384_spki_b64"].length > 0 &&
    typeof obj["ml_dsa_87_pub_b64"] === "string" &&
    obj["ml_dsa_87_pub_b64"].length > 0
  );
}

function parseHybridKeyJson(raw: string, source: string): HybridPublicKeyV2[] {
  let parsed: unknown;
  try {
    assertSafeJcsJsonText(raw);
    parsed = JSON.parse(raw);
  } catch (err) {
    const detail = err instanceof Error && err.message.startsWith("RFC 8785") ? `: ${err.message}` : "";
    throw new Error(
      `Trusted key file '${source}' is neither 64-hex Ed25519 nor valid JSON${detail}`,
      { cause: err },
    );
  }

  if (isHybridPublicKeyV2(parsed)) {
    return [parsed];
  }
  if (Array.isArray(parsed) && parsed.length > 0 && parsed.every(isHybridPublicKeyV2)) {
    return parsed;
  }
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    const obj = parsed as Record<string, unknown>;
    if (isHybridPublicKeyV2(obj["public_key"])) {
      return [obj["public_key"]];
    }
    if (Array.isArray(obj["keys"]) && obj["keys"].length > 0 && obj["keys"].every(isHybridPublicKeyV2)) {
      return obj["keys"];
    }
  }

  throw new Error(
    `Trusted key JSON file '${source}' does not contain a valid HybridPublicKeyV2 object or array`,
  );
}

/**
 * Resolve the cryptographic trust anchor fail-closed.
 *
 * Precedence (strict — never silently falls back from an invalid explicit source):
 *   1. `--trusted-key <hex|path>` (inline 64-hex Ed25519, `.hex` key file, or Hybrid v2 JSON key file)
 *   2. `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` environment variable (64-hex Ed25519)
 *   3. Bundled trust root (`config/trust/jfx-production-public-key.hex`)
 *
 * @throws Error when no valid trusted public key can be loaded.
 */
export function resolveTrustAnchor(options: {
  trustedKeyArg?: string;
  env?: NodeJS.ProcessEnv;
  defaultTrustRootPaths?: readonly string[];
}): ResolvedTrustAnchor {
  const { trustedKeyArg, env = process.env, defaultTrustRootPaths = DEFAULT_TRUST_ROOT_CANDIDATES } = options;

  if (trustedKeyArg !== undefined) {
    const trimmed = trustedKeyArg.trim();
    if (HEX64_RE.test(trimmed)) {
      return {
        kind: "ed25519",
        publicKeyHex: trimmed.toLowerCase(),
        source: "--trusted-key (hex)",
      };
    }

    const keyPath = resolve(trimmed);
    let stats;
    try {
      // Guard against FIFOs, device nodes, directories, or unbounded files before reading.
      stats = statSync(keyPath);
    } catch {
      throw new Error(
        `Cannot read trusted public key from '${trustedKeyArg}' (expected 64-hex Ed25519 key or readable key file)`,
      );
    }
    if (!stats.isFile()) {
      throw new Error(`Trusted key path '${trustedKeyArg}' is not a regular file`);
    }
    if (stats.size > MAX_TRUSTED_KEY_FILE_BYTES) {
      throw new Error(
        `Trusted key file '${trustedKeyArg}' exceeds maximum allowed size of ${MAX_TRUSTED_KEY_FILE_BYTES} bytes`,
      );
    }
    let content: string;
    try {
      content = readFileSync(keyPath, "utf-8").trim();
    } catch {
      throw new Error(
        `Cannot read trusted public key from '${trustedKeyArg}' (expected 64-hex Ed25519 key or readable key file)`,
      );
    }

    if (HEX64_RE.test(content)) {
      return {
        kind: "ed25519",
        publicKeyHex: content.toLowerCase(),
        source: keyPath,
      };
    }

    if (content.startsWith("-----BEGIN PUBLIC KEY-----")) {
      const pubHex = extractEd25519PublicKeyHexFromPem(content, keyPath);
      return {
        kind: "ed25519",
        publicKeyHex: pubHex,
        source: keyPath,
      };
    }

    const hybridKeys = parseHybridKeyJson(content, keyPath);
    return {
      kind: "hybrid-v2",
      publicKeys: hybridKeys,
      source: keyPath,
    };
  }

  const envHex = env.JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX?.trim();
  if (envHex !== undefined && envHex.length > 0) {
    if (!HEX64_RE.test(envHex)) {
      throw new Error(
        "Invalid JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX: expected exactly 64 hex characters (32-byte Ed25519 public key)",
      );
    }
    return {
      kind: "ed25519",
      publicKeyHex: envHex.toLowerCase(),
      source: "JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX",
    };
  }

  for (const candidate of defaultTrustRootPaths) {
    if (!existsSync(candidate)) {
      continue;
    }
    let content: string;
    try {
      content = readFileSync(candidate, "utf-8").trim();
    } catch {
      continue;
    }
    if (!HEX64_RE.test(content)) {
      throw new Error(
        `Bundled trust root '${candidate}' is malformed (expected 64-hex Ed25519 public key)`,
      );
    }
    return {
      kind: "ed25519",
      publicKeyHex: content.toLowerCase(),
      source: candidate,
    };
  }

  throw new Error(
    "No trusted public key available for package signature verification. Supply --trusted-key <hex|path> or set JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX.",
  );
}

/**
 * Cryptographically verify a JFX package against the resolved trust anchor.
 *
 * Rejects unsigned packages, tampered package bodies/metadata, mismatched
 * content hashes, and signatures under untrusted keys fail-closed.
 */
export function verifyPackageForExecution(
  pkg: JfxPackage,
  trustAnchor: ResolvedTrustAnchor,
): ExecutionSignatureVerification {
  if (trustAnchor.kind === "hybrid-v2") {
    const res = verifyPackageHybridV2(pkg, trustAnchor.publicKeys);
    if (!res.valid) {
      return {
        valid: false,
        scheme: "hybrid-v2",
        error: res.error ?? "Hybrid v2 signature verification failed",
      };
    }
    return {
      valid: true,
      scheme: "hybrid-v2",
      detail: `Hybrid v2 (${res.key_id ?? "verified"})`,
    };
  }

  const res = verifyPackage(pkg, trustAnchor.publicKeyHex);
  if (!res.valid) {
    return {
      valid: false,
      scheme: "ed25519-v1",
      error: res.error ?? "Ed25519 signature verification failed",
    };
  }
  return {
    valid: true,
    scheme: "ed25519-v1",
    detail: `Ed25519 v1 (${res.contentHash ?? "verified"})`,
  };
}

/**
 * Extract a raw 64-hex Ed25519 public key from a PEM-encoded SPKI public key
 * using pure `node:crypto` (works cross-platform with zero `openssl` dependency).
 */
export function extractEd25519PublicKeyHexFromPem(pem: string, source: string): string {
  let keyObj;
  try {
    keyObj = createPublicKey(pem);
  } catch {
    throw new Error(`Trusted key file '${source}' is not a valid PEM public key`);
  }
  if (keyObj.asymmetricKeyType !== "ed25519") {
    throw new Error(
      `Trusted key file '${source}' must be an Ed25519 public key (got ${keyObj.asymmetricKeyType ?? "unknown"})`,
    );
  }
  const jwk = keyObj.export({ format: "jwk" }) as { x?: string };
  if (!jwk.x) {
    throw new Error(`Trusted key file '${source}' did not export an Ed25519 public key coordinate`);
  }
  const hex = Buffer.from(jwk.x, "base64url").toString("hex");
  if (!HEX64_RE.test(hex)) {
    throw new Error(`Trusted key file '${source}' exported an invalid Ed25519 public key length`);
  }
  return hex.toLowerCase();
}

/**
 * Load a raw 64-hex Ed25519 private seed from either a 64-hex file or a
 * PKCS#8 PEM Ed25519 private key file using pure `node:crypto`.
 */
export function loadEd25519PrivateKeyHex(keyFilePath: string): string {
  const resolved = resolve(keyFilePath);
  let stats;
  try {
    stats = statSync(resolved);
  } catch {
    throw new Error(`Cannot read private key file '${keyFilePath}'`);
  }
  if (!stats.isFile()) {
    throw new Error(`Private key path '${keyFilePath}' is not a regular file`);
  }
  if (stats.size > MAX_TRUSTED_KEY_FILE_BYTES) {
    throw new Error(
      `Private key file '${keyFilePath}' exceeds maximum allowed size of ${MAX_TRUSTED_KEY_FILE_BYTES} bytes`,
    );
  }

  let content: string;
  try {
    content = readFileSync(resolved, "utf-8").trim();
  } catch {
    throw new Error(`Cannot read private key file '${keyFilePath}'`);
  }

  if (HEX64_RE.test(content)) {
    return content.toLowerCase();
  }

  if (content.startsWith("-----BEGIN PRIVATE KEY-----")) {
    let keyObj;
    try {
      keyObj = createPrivateKey(content);
    } catch {
      throw new Error(`Private key file '${keyFilePath}' is not a valid PKCS#8 PEM private key`);
    }
    if (keyObj.asymmetricKeyType !== "ed25519") {
      throw new Error(
        `Private key file '${keyFilePath}' must be an Ed25519 private key (got ${keyObj.asymmetricKeyType ?? "unknown"})`,
      );
    }
    const jwk = keyObj.export({ format: "jwk" }) as { d?: string };
    if (!jwk.d) {
      throw new Error(`Private key file '${keyFilePath}' did not export an Ed25519 private seed`);
    }
    const hex = Buffer.from(jwk.d, "base64url").toString("hex");
    if (!HEX64_RE.test(hex)) {
      throw new Error(`Private key file '${keyFilePath}' exported an invalid Ed25519 seed length`);
    }
    return hex.toLowerCase();
  }

  throw new Error(
    `Private key file '${keyFilePath}' must be a 64-hex Ed25519 seed or PKCS#8 Ed25519 PEM file`,
  );
}

// ── Subcommands: keygen, sign, verify (`justfixit-jfx#12`) ───────

/** Nearest enclosing directory that holds a `.git` entry, or `undefined`. */
function findEnclosingGitRepository(dir: string): string | undefined {
  for (let current = dir; ; current = dirname(current)) {
    if (existsSync(join(current, ".git"))) return current;
    if (dirname(current) === current) return undefined;
  }
}

function runKeygenSubcommand(
  argv: readonly string[],
  stdout: (line: string) => void,
  stderr: (line: string) => void,
): number {
  let outDir: string | undefined;
  let force = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--out") {
      const next = argv[i + 1];
      if (!next || !next.trim() || next.startsWith("-")) {
        stderr("Error: --out requires an output directory path");
        return 1;
      }
      outDir = next.trim();
      i += 1;
    } else if (arg.startsWith("--out=")) {
      const val = arg.slice("--out=".length).trim();
      if (!val) {
        stderr("Error: --out requires a non-empty directory path");
        return 1;
      }
      outDir = val;
    } else if (arg === "--force") {
      force = true;
    } else if (arg === "--help" || arg === "-h") {
      stdout("Usage: jfx keygen --out <dir> [--force]");
      return 0;
    } else {
      stderr(`Error: Unknown argument for keygen: ${arg}`);
      return 1;
    }
  }

  if (!outDir) {
    stderr("Error: keygen requires --out <dir>");
    return 1;
  }

  const targetDir = resolve(outDir);
  try {
    mkdirSync(targetDir, { recursive: true });
    const dirStats = lstatSync(targetDir);
    if (dirStats.isSymbolicLink() || !dirStats.isDirectory()) {
      stderr(`Error: Output path '${targetDir}' is not a regular directory`);
      return 1;
    }
  } catch (err) {
    stderr(
      `Error: Failed to prepare output directory '${targetDir}': ${err instanceof Error ? err.message : String(err)}`,
    );
    return 1;
  }

  const privatePemPath = join(targetDir, "jfx-dev-private.pem");
  const privateHexPath = join(targetDir, "jfx-dev-private.hex");
  const publicPemPath = join(targetDir, "jfx-dev-public.pem");
  const publicHexPath = join(targetDir, "jfx-dev-public.hex");

  const targets = [privatePemPath, privateHexPath, publicPemPath, publicHexPath];
  for (const targetPath of targets) {
    let existingStats;
    try {
      existingStats = lstatSync(targetPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        continue;
      }
      stderr(
        `Error: Cannot inspect key path '${targetPath}': ${err instanceof Error ? err.message : String(err)}`,
      );
      return 1;
    }

    // Always reject symlinks (including dangling symlinks) and non-regular files, even with --force.
    if (existingStats.isSymbolicLink() || !existingStats.isFile()) {
      stderr(
        `Error: Refusing to write key file to symlink or non-regular path '${targetPath}'`,
      );
      return 1;
    }

    if (!force) {
      stderr(
        `Error: Refusing to overwrite existing key file '${targetPath}' (pass --force to overwrite)`,
      );
      return 1;
    }
  }

  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateJwk = privateKey.export({ format: "jwk" }) as { d: string; x: string };
  const privateHex = Buffer.from(privateJwk.d, "base64url").toString("hex");
  const publicHex = Buffer.from(privateJwk.x, "base64url").toString("hex");

  if (derivePublicKeyHex(privateHex) !== publicHex) {
    stderr("Error: Internal Ed25519 key derivation self-check failed");
    return 1;
  }

  try {
    writeFileSync(privatePemPath, privatePem, { encoding: "utf-8", mode: 0o600 });
    writeFileSync(privateHexPath, `${privateHex}\n`, { encoding: "utf-8", mode: 0o600 });
    writeFileSync(publicPemPath, publicPem, { encoding: "utf-8", mode: 0o644 });
    writeFileSync(publicHexPath, `${publicHex}\n`, { encoding: "utf-8", mode: 0o644 });
    // Enforce 0600 on private key files even when --force overwrote a pre-existing 0644 file.
    if (process.platform !== "win32") {
      chmodSync(privatePemPath, 0o600);
      chmodSync(privateHexPath, 0o600);
    }
  } catch (err) {
    stderr(
      `Error: Failed to write keypair files in '${targetDir}': ${err instanceof Error ? err.message : String(err)}`,
    );
    return 1;
  }

  stdout("Generated Ed25519 developer keypair (pure node:crypto):");
  stdout(`  Private PEM (0600): ${privatePemPath}`);
  stdout(`  Private HEX (0600): ${privateHexPath}`);
  stdout(`  Public  PEM (0644): ${publicPemPath}`);
  stdout(`  Public  HEX (0644): ${publicHexPath}`);
  stdout(`  Public key hex:     ${publicHex}`);
  const enclosingRepo = findEnclosingGitRepository(targetDir);
  if (enclosingRepo) {
    stderr(
      `Warning: ${targetDir} is inside the git repository ${enclosingRepo}; move the private key files outside the repository ("git add -A" would stage them)`,
    );
  }
  return 0;
}

function resolveJfxValidateBin(
  explicitBin: string | undefined,
  env: NodeJS.ProcessEnv,
): string | null {
  const validateCandidate = (candidate: string, label: string): string => {
    const resolved = resolve(candidate);
    if (!existsSync(resolved)) {
      throw new Error(`Specified ${label} does not exist: ${candidate}`);
    }
    let st;
    try {
      st = statSync(resolved);
    } catch (err) {
      throw new Error(
        `Cannot stat ${label} '${candidate}': ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
    if (!st.isFile()) {
      throw new Error(`Specified ${label} is not a regular file: ${candidate}`);
    }
    return resolved;
  };

  if (explicitBin !== undefined && explicitBin !== "") {
    return validateCandidate(explicitBin, "--rust-bin");
  }

  const envBin = env["JUSTFIXIT_RUST_VALIDATOR_BIN"]?.trim();
  if (envBin) {
    return validateCandidate(envBin, "JUSTFIXIT_RUST_VALIDATOR_BIN");
  }

  const exeSuffix = process.platform === "win32" ? ".exe" : "";
  const candidates: string[] = [];
  const cargoTargetDir = env["CARGO_TARGET_DIR"]?.trim();
  if (cargoTargetDir) {
    candidates.push(
      resolve(cargoTargetDir, `release/jfx-validate${exeSuffix}`),
      resolve(cargoTargetDir, `debug/jfx-validate${exeSuffix}`),
    );
  }
  candidates.push(
    resolve(CLI_DIR, `../../../packages/local-agent/target/release/jfx-validate${exeSuffix}`),
    resolve(CLI_DIR, `../../../packages/local-agent/target/debug/jfx-validate${exeSuffix}`),
    resolve(CLI_DIR, `../../local-agent/target/release/jfx-validate${exeSuffix}`),
    resolve(CLI_DIR, `../../local-agent/target/debug/jfx-validate${exeSuffix}`),
  );
  const pathEnv = env["PATH"] ?? "";
  const delimiter = process.platform === "win32" ? ";" : ":";
  for (const dirEntry of pathEnv.split(delimiter)) {
    const trimmedDir = dirEntry.trim();
    if (!trimmedDir) continue;
    candidates.push(join(trimmedDir, `jfx-validate${exeSuffix}`));
  }

  for (const candidate of candidates) {
    if (!existsSync(candidate)) continue;
    try {
      if (statSync(candidate).isFile()) {
        return candidate;
      }
    } catch {
      // Continue scanning fallback paths.
    }
  }
  return null;
}

function runRustValidatorForSign(
  inputPath: string,
  rustBin: string,
  execImpl: typeof execFileSync,
): { valid: boolean; errors: string[] } {
  const argv = [resolve(inputPath), "--format", "json", "--unsigned"];
  let stdout = "";
  let stderr = "";
  let exitCode = 0;

  try {
    stdout = execImpl(rustBin, argv, {
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: RUST_VALIDATOR_TIMEOUT_MS,
    });
  } catch (err) {
    if (err && typeof err === "object" && "status" in err && typeof err.status === "number") {
      const spawnErr = err as { status: number; stdout?: unknown; stderr?: unknown };
      exitCode = spawnErr.status;
      stdout = typeof spawnErr.stdout === "string" ? spawnErr.stdout : "";
      stderr = typeof spawnErr.stderr === "string" ? spawnErr.stderr : "";
    } else {
      return {
        valid: false,
        errors: [
          `[rust] failed to execute ${rustBin}: ${err instanceof Error ? err.message : String(err)}`,
        ],
      };
    }
  }

  if (stdout.trim().length > 0) {
    try {
      const summary = JSON.parse(stdout) as {
        results?: Array<{ valid?: boolean; errors?: unknown[] }>;
      };
      const fileResult = Array.isArray(summary.results) ? summary.results[0] : undefined;
      if (fileResult && typeof fileResult === "object") {
        const rustErrors = Array.isArray(fileResult.errors)
          ? fileResult.errors.map((e) => `[rust] ${String(e)}`)
          : [];
        const isValid = exitCode === 0 && fileResult.valid === true && rustErrors.length === 0;
        if (!isValid && rustErrors.length === 0) {
          rustErrors.push(`[rust] jfx-validate rejected package (exit ${exitCode})`);
        }
        return { valid: isValid, errors: rustErrors };
      }
    } catch (parseErr) {
      return {
        valid: false,
        errors: [
          `[rust] jfx-validate returned non-JSON output (exit ${exitCode}): ${
            parseErr instanceof Error ? parseErr.message : String(parseErr)
          }`,
        ],
      };
    }
  }

  if (exitCode !== 0) {
    const detail = stderr.trim() || `exit code ${exitCode}`;
    return { valid: false, errors: [`[rust] jfx-validate failed: ${detail}`] };
  }

  return {
    valid: false,
    errors: ["[rust] jfx-validate produced empty output (fail closed)"],
  };
}

function isUnsignedPlaceholderSigs(signatures: unknown): boolean {
  if (signatures === undefined) {
    return true;
  }
  if (!signatures || typeof signatures !== "object" || Array.isArray(signatures)) {
    return false;
  }
  const obj = signatures as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length === 0) {
    return true;
  }
  return keys.length === 1 && keys[0] === "content_hash" && obj["content_hash"] === "";
}

function runSignSubcommand(
  argv: readonly string[],
  deps: CliDeps,
  stdout: (line: string) => void,
  stderr: (line: string) => void,
): number {
  let privateKeyPath: string | undefined;
  let genKey = false;
  let devSkipRust = false;
  let rustBinArg: string | undefined;
  let outPath: string | undefined;
  let signer = "local-dev";
  const files: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--private-key") {
      const next = argv[i + 1];
      if (!next || !next.trim() || next.startsWith("-")) {
        stderr("Error: --private-key requires a path to a 64-hex or PKCS#8 PEM Ed25519 private key");
        return 1;
      }
      privateKeyPath = next.trim();
      i += 1;
    } else if (arg.startsWith("--private-key=")) {
      const val = arg.slice("--private-key=".length).trim();
      if (!val) {
        stderr("Error: --private-key requires a non-empty path");
        return 1;
      }
      privateKeyPath = val;
    } else if (arg === "--gen-key") {
      genKey = true;
    } else if (arg === "--dev-skip-rust" || arg === "--allow-ts-only-dev") {
      devSkipRust = true;
    } else if (arg === "--rust-bin") {
      const next = argv[i + 1];
      if (!next || !next.trim() || next.startsWith("-")) {
        stderr("Error: --rust-bin requires a binary path");
        return 1;
      }
      rustBinArg = next.trim();
      i += 1;
    } else if (arg.startsWith("--rust-bin=")) {
      const val = arg.slice("--rust-bin=".length).trim();
      if (!val) {
        stderr("Error: --rust-bin requires a non-empty binary path");
        return 1;
      }
      rustBinArg = val;
    } else if (arg === "--out") {
      const next = argv[i + 1];
      if (!next || !next.trim() || next.startsWith("-")) {
        stderr("Error: --out requires an output file path");
        return 1;
      }
      outPath = next.trim();
      i += 1;
    } else if (arg.startsWith("--out=")) {
      const val = arg.slice("--out=".length).trim();
      if (!val) {
        stderr("Error: --out requires a non-empty file path");
        return 1;
      }
      outPath = val;
    } else if (arg === "--signer") {
      const next = argv[i + 1];
      if (!next || !next.trim() || next.startsWith("-")) {
        stderr("Error: --signer requires a non-empty signer label");
        return 1;
      }
      signer = next.trim();
      i += 1;
    } else if (arg.startsWith("--signer=")) {
      const val = arg.slice("--signer=".length).trim();
      if (!val) {
        stderr("Error: --signer requires a non-empty signer label");
        return 1;
      }
      signer = val;
    } else if (arg === "--help" || arg === "-h") {
      stdout(
        "Usage: jfx sign <pkg.json> (--private-key <path> | --gen-key [--dev-skip-rust]) [--rust-bin <path>] [--out <path>] [--signer <name>]",
      );
      return 0;
    } else if (arg.startsWith("-")) {
      stderr(`Error: Unknown flag for sign: ${arg}`);
      return 1;
    } else {
      files.push(arg);
    }
  }

  if (files.length !== 1) {
    stderr("Error: sign requires exactly one <pkg.json> path");
    return 1;
  }
  if (privateKeyPath && genKey) {
    stderr("Error: --private-key and --gen-key cannot be combined");
    return 1;
  }
  if (!privateKeyPath && !genKey) {
    stderr("Error: sign requires --private-key <path> or --gen-key");
    return 1;
  }

  const env = deps.env ?? process.env;
  if (devSkipRust) {
    if (privateKeyPath) {
      stderr(
        "Error: --dev-skip-rust is forbidden with --private-key; only ephemeral --gen-key may skip Rust validation",
      );
      return 1;
    }
    if (rustBinArg || env["JUSTFIXIT_RUST_VALIDATOR_BIN"]?.trim()) {
      stderr(
        "Error: --dev-skip-rust cannot be combined with --rust-bin or JUSTFIXIT_RUST_VALIDATOR_BIN",
      );
      return 1;
    }
  }

  // Gate 1: Read bounded non-symlink file, enforce JCS text bounds BEFORE
  // JSON.parse, validate schema/semantics, dry-run every declared platform,
  // and run Rust jfx-validate BEFORE reading or generating any signing key.
  const inputPath = resolve(files[0]);
  const readOutcome = readRegularScriptFileBounded(inputPath, MAX_PACKAGE_FILE_BYTES);
  if (!readOutcome.ok) {
    stderr(`Error: ${readOutcome.error}`);
    return 1;
  }
  const raw = readOutcome.content;

  try {
    assertSafeJcsJsonText(raw);
  } catch (err) {
    stderr(`Error: Unsafe JSON for RFC 8785 canonicalization in ${inputPath}: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }

  let pkg: JfxPackage;
  try {
    assertSafeJcsJsonText(raw);
    pkg = JSON.parse(raw) as JfxPackage;
  } catch (err) {
    stderr(
      `Error: Invalid JSON in ${inputPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
    return 1;
  }

  if (!pkg || typeof pkg !== "object" || Array.isArray(pkg)) {
    stderr(`Error: Package root must be a JSON object in ${inputPath}`);
    return 1;
  }

  try {
    assertSafeJcsValue(pkg);
  } catch (err) {
    stderr(`Error: Unsafe JCS value in ${inputPath}: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }

  let validationCandidate = pkg;
  const rawRecord = pkg as unknown as Record<string, unknown>;
  if (isUnsignedPlaceholderSigs(rawRecord["signatures"])) {
    let candidateHash = `sha256:${"0".repeat(64)}`;
    try {
      candidateHash = computeContentHash(pkg);
    } catch {
      // Schema validation below surfaces canonicalization/shape defects.
    }
    validationCandidate = {
      ...pkg,
      signatures: { content_hash: candidateHash },
    };
  }

  const validation = validatePackage(validationCandidate);
  if (!validation.valid) {
    stderr("Validation errors (refusing to sign invalid package):");
    for (const err of validation.errors) {
      stderr(`  - [${err.path}] ${err.message}`);
    }
    return 1;
  }

  const declaredPlatforms = Array.isArray(validationCandidate.metadata?.platform)
    ? [...new Set(validationCandidate.metadata.platform)]
    : [];
  for (const plat of declaredPlatforms) {
    const dryRun = dryRunPackage(validationCandidate, plat as DryRunPlatform);
    if (!dryRun.valid || dryRun.validation_errors.length > 0) {
      stderr(`Dry-run validation errors for platform '${plat}' (refusing to sign invalid package):`);
      for (const err of dryRun.validation_errors) {
        stderr(`  - ${err}`);
      }
      return 1;
    }
  }

  if (!devSkipRust) {
    let rustBin: string | null = null;
    try {
      rustBin = resolveJfxValidateBin(rustBinArg, env);
    } catch (err) {
      stderr(`Error: [rust] ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
    if (!rustBin) {
      stderr(
        "Error: [rust] jfx-validate binary not found. Pass --rust-bin <path>, set JUSTFIXIT_RUST_VALIDATOR_BIN, " +
          "or use ephemeral --gen-key --dev-skip-rust for local dev-only testing.",
      );
      return 1;
    }
    const rustRes = runRustValidatorForSign(
      inputPath,
      rustBin,
      deps.execFileSyncImpl ?? execFileSync,
    );
    if (!rustRes.valid) {
      stderr("Rust dual-validator rejected package (refusing to sign):");
      for (const err of rustRes.errors) {
        stderr(`  - ${err}`);
      }
      return 1;
    }
  }

  // Gate 2: Resolve private signing key ONLY after all validation gates pass.
  let privateKeyHex: string;
  if (privateKeyPath) {
    try {
      privateKeyHex = loadEd25519PrivateKeyHex(privateKeyPath);
    } catch (err) {
      stderr(`Error: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  } else {
    const { privateKey } = generateKeyPairSync("ed25519");
    const jwk = privateKey.export({ format: "jwk" }) as { d: string };
    privateKeyHex = Buffer.from(jwk.d, "base64url").toString("hex");
    const keyDir = mkdtempSync(join(tmpdir(), "jfx-gen-key-"));
    try {
      if (process.platform !== "win32") {
        chmodSync(keyDir, 0o700);
      }
    } catch {
      // Best-effort permissions tightening.
    }
    const genPath = join(keyDir, "private.hex");
    writeFileSync(genPath, `${privateKeyHex}\n`, { encoding: "utf-8", mode: 0o600, flag: "wx" });
    stderr(`Generated ephemeral private key -> ${genPath} (0600, KEEP OUT OF GIT)`);
  }

  const contentHash = computeContentHash(pkg);
  const sigHex = signContentHash(contentHash, privateKeyHex);
  // Construct a clean Ed25519 v1 signatures block rather than carrying over
  // stale v2/content_hash_sha384/vendor fields from a previously signed file.
  const signedPkg: JfxPackage = {
    ...pkg,
    signatures: {
      content_hash: contentHash,
      signature_format: "ed25519",
      platform: {
        signer,
        signature: sigHex,
        certificate: "",
      },
    },
  };

  const destination = outPath ? resolve(outPath) : inputPath;
  try {
    try {
      const destStats = lstatSync(destination);
      if (destStats.isSymbolicLink() || !destStats.isFile()) {
        stderr(`Error: Refusing to write signed package to symlink or non-regular path '${destination}'`);
        return 1;
      }
    } catch (statErr) {
      if ((statErr as NodeJS.ErrnoException).code !== "ENOENT") {
        throw statErr;
      }
    }
    mkdirSync(dirname(destination), { recursive: true });
    writeFileSync(destination, `${JSON.stringify(signedPkg, null, 2)}\n`, "utf-8");
  } catch (err) {
    stderr(
      `Error: Failed to write signed package '${destination}': ${err instanceof Error ? err.message : String(err)}`,
    );
    return 1;
  }

  stdout(`Signed JFX package: ${destination}`);
  stdout(`  Package:      ${signedPkg.package_id} v${signedPkg.version}`);
  stdout(`  Signer:       ${signer}`);
  stdout(`  Content hash: ${contentHash}`);
  return 0;
}

function runVerifySubcommand(
  argv: readonly string[],
  deps: CliDeps,
  stdout: (line: string) => void,
  stderr: (line: string) => void,
): number {
  let trustedKey: string | undefined;
  const files: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--trusted-key") {
      const next = argv[i + 1];
      if (!next || !next.trim() || next.startsWith("-")) {
        stderr("Error: --trusted-key requires a 64-hex public key or file path");
        return 1;
      }
      trustedKey = next.trim();
      i += 1;
    } else if (arg.startsWith("--trusted-key=")) {
      const val = arg.slice("--trusted-key=".length).trim();
      if (!val) {
        stderr("Error: --trusted-key requires a non-empty 64-hex public key or file path");
        return 1;
      }
      trustedKey = val;
    } else if (arg === "--help" || arg === "-h") {
      stdout("Usage: jfx verify <pkg.json> [--trusted-key <hex|path>]");
      return 0;
    } else if (arg.startsWith("-")) {
      stderr(`Error: Unknown flag for verify: ${arg}`);
      return 1;
    } else {
      files.push(arg);
    }
  }

  if (files.length !== 1) {
    stderr("Error: verify requires exactly one <pkg.json> path");
    return 1;
  }

  const inputPath = resolve(files[0]);
  let raw: string;
  try {
    raw = readFileSync(inputPath, "utf-8");
  } catch {
    stderr(`Error: Cannot read file: ${inputPath}`);
    return 1;
  }

  let pkg: JfxPackage;
  try {
    assertSafeJcsJsonText(raw);
    pkg = JSON.parse(raw) as JfxPackage;
  } catch (err) {
    stderr(
      `Error: Invalid JSON in ${inputPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
    return 1;
  }

  const validation = validatePackage(pkg);
  if (!validation.valid) {
    stderr("Validation errors:");
    for (const err of validation.errors) {
      stderr(`  - [${err.path}] ${err.message}`);
    }
    return 1;
  }

  let trustAnchor: ResolvedTrustAnchor;
  try {
    trustAnchor = resolveTrustAnchor({
      trustedKeyArg: trustedKey,
      env: deps.env ?? process.env,
      defaultTrustRootPaths: deps.defaultTrustRootPaths,
    });
  } catch (err) {
    stderr(`Signature verification failed: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }

  const verification = verifyPackageForExecution(pkg, trustAnchor);
  if (!verification.valid) {
    stderr(
      `Verification failed (${verification.scheme}): ${verification.error ?? "unverified package"}`,
    );
    return 1;
  }

  stdout(`Verified: ${pkg.package_id} v${pkg.version}`);
  stdout(`  Scheme: ${verification.detail ?? verification.scheme}`);
  stdout(`  Trust:  ${trustAnchor.source}`);
  return 0;
}

// ── Subcommand: convert ──────────────────────────────────────────

/**
 * Open and read an input script fail-closed without symlink TOCTOU:
 *   1. Pre-checks `lstatSync` (for platforms like Windows where `O_NOFOLLOW` is 0).
 *   2. Opens with `O_RDONLY | O_NOFOLLOW` on POSIX (atomic symlink rejection via `ELOOP`).
 *   3. Checks `fstatSync(fd).isFile()` and `size <= maxBytes`, then performs a
 *      strictly bounded `readSync` loop capped at `maxBytes + 1` bytes.
 */
function readRegularScriptFileBounded(
  inputPath: string,
  maxBytes: number,
): { ok: true; content: string } | { ok: false; error: string } {
  try {
    const preStats = lstatSync(inputPath);
    if (preStats.isSymbolicLink()) {
      return { ok: false, error: `Refusing to convert symbolic link input '${inputPath}'` };
    }
  } catch {
    return { ok: false, error: `Cannot read script file: ${inputPath}` };
  }

  const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = openSync(inputPath, openFlags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP") {
      return { ok: false, error: `Refusing to convert symbolic link input '${inputPath}'` };
    }
    return { ok: false, error: `Cannot read script file: ${inputPath}` };
  }

  try {
    const fdStats = fstatSync(fd);
    if (!fdStats.isFile()) {
      return { ok: false, error: `Script input '${inputPath}' is not a regular file` };
    }
    if (fdStats.size > maxBytes) {
      return {
        ok: false,
        error: `Script file '${inputPath}' exceeds maximum allowed size of ${maxBytes} bytes (${fdStats.size} bytes)`,
      };
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    const buf = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes + 1));
    while (true) {
      const remainingCap = maxBytes + 1 - totalBytes;
      const toRead = Math.min(buf.length, remainingCap);
      const bytesRead = readSync(fd, buf, 0, toRead, null);
      if (bytesRead === 0) {
        break;
      }
      totalBytes += bytesRead;
      if (totalBytes > maxBytes) {
        return {
          ok: false,
          error: `Script file '${inputPath}' exceeds maximum allowed size of ${maxBytes} bytes`,
        };
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }

    return { ok: true, content: Buffer.concat(chunks, totalBytes).toString("utf-8") };
  } catch {
    return { ok: false, error: `Cannot read script file: ${inputPath}` };
  } finally {
    closeSync(fd);
  }
}

function runConvertSubcommand(
  argv: readonly string[],
  defaultPlatform: DryRunPlatform,
  stdout: (line: string) => void,
  stderr: (line: string) => void,
): number {
  let platformArg: DryRunPlatform | undefined;
  let langArg: ScriptLanguage = "auto";
  let packageId: string | undefined;
  let name: string | undefined;
  let outPath: string | undefined;
  let strict = true;
  const files: string[] = [];

  const validPlatforms = new Set<DryRunPlatform>(["windows", "macos", "linux"]);
  const validLangs = new Set<ScriptLanguage>(["powershell", "bash", "auto"]);

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      stdout(
        "Usage: jfx convert <script.ps1|script.sh> [--platform windows|macos|linux] [--lang powershell|bash|auto] [--id <reverse.dns.id>] [--name <title>] [--out <pkg.json>] [--strict|--non-strict]",
      );
      return 0;
    } else if (arg === "--strict") {
      strict = true;
    } else if (arg === "--non-strict" || arg === "--no-strict") {
      strict = false;
    } else if (arg === "--platform" || arg.startsWith("--platform=")) {
      const val =
        arg === "--platform" ? argv[++i]?.trim() : arg.slice("--platform=".length).trim();
      if (!val || !validPlatforms.has(val as DryRunPlatform)) {
        stderr("Error: --platform must be one of: windows, macos, linux");
        return 1;
      }
      platformArg = val as DryRunPlatform;
    } else if (arg === "--lang" || arg.startsWith("--lang=")) {
      const val = arg === "--lang" ? argv[++i]?.trim() : arg.slice("--lang=".length).trim();
      if (!val || !validLangs.has(val as ScriptLanguage)) {
        stderr("Error: --lang must be one of: powershell, bash, auto");
        return 1;
      }
      langArg = val as ScriptLanguage;
    } else if (arg === "--id" || arg.startsWith("--id=")) {
      const val = arg === "--id" ? argv[++i]?.trim() : arg.slice("--id=".length).trim();
      if (!val || val.startsWith("-")) {
        stderr("Error: --id requires a non-empty reverse-DNS package identifier");
        return 1;
      }
      packageId = val;
    } else if (arg === "--name" || arg.startsWith("--name=")) {
      const val = arg === "--name" ? argv[++i]?.trim() : arg.slice("--name=".length).trim();
      if (!val || val.startsWith("-")) {
        stderr("Error: --name requires a non-empty package title");
        return 1;
      }
      name = val;
    } else if (arg === "--out" || arg.startsWith("--out=")) {
      const val = arg === "--out" ? argv[++i]?.trim() : arg.slice("--out=".length).trim();
      if (!val || val.startsWith("-")) {
        stderr("Error: --out requires an output file path");
        return 1;
      }
      outPath = val;
    } else if (arg.startsWith("-")) {
      stderr(`Error: Unknown flag for convert: ${arg}`);
      return 1;
    } else {
      files.push(arg);
    }
  }

  if (files.length !== 1) {
    stderr("Error: convert requires exactly one <script.ps1|script.sh> input file path");
    return 1;
  }

  const inputPath = resolve(files[0]);
  const readOutcome = readRegularScriptFileBounded(inputPath, MAX_CONVERTER_SCRIPT_BYTES);
  if (!readOutcome.ok) {
    stderr(`Error: ${readOutcome.error}`);
    return 1;
  }
  const scriptContent = readOutcome.content;

  // Infer language/platform from file extension when not explicitly specified.
  const ext = extname(inputPath).toLowerCase();
  const effectiveLang: ScriptLanguage =
    langArg !== "auto"
      ? langArg
      : ext === ".ps1"
        ? "powershell"
        : ext === ".sh" || ext === ".bash" || ext === ".zsh"
          ? "bash"
          : "auto";

  const effectivePlatform: DryRunPlatform =
    platformArg ??
    (effectiveLang === "powershell"
      ? "windows"
      : effectiveLang === "bash" && defaultPlatform === "windows"
        ? "linux"
        : defaultPlatform);

  const derivedName =
    name ??
    basename(inputPath, ext || undefined)
      .replace(/[-_]+/g, " ")
      .trim();

  const result = convertScriptToJfx(scriptContent, {
    language: effectiveLang,
    platform: effectivePlatform,
    packageId,
    name: derivedName || "Converted Remediation Package",
    strict,
  });

  // When `--out` is omitted, send the human conversion summary to `stderr` so
  // `jfx convert script.ps1 > pkg.json` pipes clean, parseable JSON to `stdout`.
  const reportOut = outPath ? stdout : stderr;

  reportOut("=".repeat(60));
  reportOut("  justfixit.AI — Script to JFX 1.0 Converter");
  reportOut("=".repeat(60));
  reportOut(`  Source:       ${inputPath}`);
  reportOut(`  Language:     ${result.language}`);
  reportOut(`  Platform:     ${result.platform}`);
  reportOut(`  Mapped steps: ${result.mappedSteps.length}`);
  reportOut(`  Rollback ops: ${result.package?.rollback.steps.length ?? 0}`);
  reportOut(`  Unsupported:  ${result.unsupportedLines.length}`);
  reportOut(`  Validation:   ${result.valid ? "PASS" : "FAIL"}`);
  if (result.contentHash) {
    reportOut(`  Content hash: ${result.contentHash}`);
  }
  reportOut("=".repeat(60));

  if (result.mappedSteps.length > 0) {
    reportOut("Mapped JFX 1.0 Steps:");
    result.mappedSteps.forEach((s, idx) => {
      reportOut(`  Step ${idx + 1} (line ${s.lineNumber}): ${s.op}`);
    });
  }

  if (result.package && result.package.rollback.steps.length > 0) {
    reportOut("Generated Rollback Steps:");
    for (const rb of result.package.rollback.steps) {
      reportOut(`  Rollback ${rb.step}: ${rb.op}`);
    }
  }

  if (result.unsupportedLines.length > 0) {
    stderr("Unsupported / Blocked Lines (NOT emitted as shell):");
    for (const u of result.unsupportedLines) {
      stderr(`  - Line ${u.lineNumber}: ${u.raw}`);
      stderr(`    Reason: ${u.reason}`);
      if (u.suggestion) {
        stderr(`    Suggestion: ${u.suggestion}`);
      }
    }
  }

  for (const w of result.warnings) {
    reportOut(`Warning: ${w}`);
  }

  if (!result.valid || !result.package) {
    for (const d of result.diagnostics) {
      stderr(`Error: ${d}`);
    }
    return 1;
  }

  if (outPath) {
    const destination = resolve(outPath);
    try {
      try {
        const destStats = lstatSync(destination);
        if (destStats.isSymbolicLink() || !destStats.isFile()) {
          stderr(
            `Error: Refusing to write converted package to symlink or non-regular path '${destination}'`,
          );
          return 1;
        }
      } catch (statErr) {
        if ((statErr as NodeJS.ErrnoException).code !== "ENOENT") {
          throw statErr;
        }
      }
      mkdirSync(dirname(destination), { recursive: true });
      writeFileSync(destination, `${JSON.stringify(result.package, null, 2)}\n`, "utf-8");
      stdout(`Wrote JFX 1.0 package: ${destination}`);
    } catch (err) {
      stderr(
        `Error: Failed to write converted package '${destination}': ${err instanceof Error ? err.message : String(err)}`,
      );
      return 1;
    }
  } else {
    stdout(JSON.stringify(result.package, null, 2));
  }

  return 0;
}

// ── Subcommand: draft (BYO-LLM / OSS-2) ──────────────────────────

/** Replace a file through a temp file and rename, which never writes through a symlink or hard link at `filePath`. */
function replaceFileAtomically(filePath: string, text: string): void {
  const tmp = `${filePath}.tmp-${randomBytes(6).toString("hex")}`;
  try {
    writeFileSync(tmp, text, { encoding: "utf8", flag: "wx" });
    renameSync(tmp, filePath);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
}

/** Write to an existing or new file, checking the opened file itself so a swapped path cannot redirect the write. */
function writeThroughCheckedHandle(filePath: string, text: string): void {
  let fd: number;
  try {
    fd = openSync(filePath, fsConstants.O_WRONLY | fsConstants.O_CREAT | (fsConstants.O_NOFOLLOW ?? 0), 0o666);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ELOOP") throw err;
    throw new Error(`refusing to write to symlink --out target: ${filePath}`, { cause: err });
  }
  try {
    const st = fstatSync(fd);
    // Windows has no O_NOFOLLOW, so the path is checked as well before anything is truncated.
    if (isSymlinkPath(filePath)) throw new Error(`refusing to write to symlink --out target: ${filePath}`);
    if (st.isFile() && st.nlink > 1) throw new Error(`refusing to overwrite hard-linked --out target: ${filePath}`);
    if (st.isFile()) ftruncateSync(fd, 0);
    writeFileSync(fd, text, "utf8");
  } finally {
    closeSync(fd);
  }
}

function isSymlinkPath(path: string): boolean {
  try {
    return lstatSync(path).isSymbolicLink();
  } catch {
    return false;
  }
}

async function runDraftSubcommand(
  argv: readonly string[],
  detectedPlatform: DryRunPlatform,
  env: NodeJS.ProcessEnv,
  stdout: (line: string) => void,
  stderr: (line: string) => void,
): Promise<number> {
  if (argv.includes("--help") || argv.includes("-h")) {
    stdout("Usage:");
    stdout("  jfx draft --symptom <text> [options]");
    stdout("");
    stdout("Options:");
    stdout("  --symptom <text>         Problem description to draft a JFX 1.0 fix for");
    stdout("  --symptom-file <path>    Read symptom description from a UTF-8 file");
    stdout("  --platform <os>          Target OS (windows|macos|linux; comma-separated or repeatable)");
    stdout("  --id <package_id>        Pin reverse-DNS package_id (e.g. com.community.dns-flush)");
    stdout("  --version <semver>       Pin version (default: 1.0.0)");
    stdout("  --provider <name>        ollama | openai | anthropic | gemini (default: ollama)");
    stdout("  --model <name>           Model override (default depends on provider)");
    stdout("  --endpoint <url>         Custom endpoint (HTTPS remote; HTTP loopback only)");
    stdout("  --api-key-env <VAR>      Environment variable holding provider API key");
    stdout("  --allow-key-to-custom-endpoint  Send the API key to a non-default endpoint host (trusted hosts only)");
    stdout("  --max-retries <0..5>     Self-repair retries on validation error (default: 2)");
    stdout("  --timeout-ms <ms>        HTTP request timeout (default: 120000)");
    stdout("  --out <file>             Write unsigned draft JSON to exact file path");
    stdout("  --out-dir <dir>          Write to <dir>/<package_id>/<version>.jfx");
    stdout("  --print-prompt           Print system + user prompts with zero network calls");
    stdout("  --json                   Emit machine-readable result JSON");
    return 0;
  }

  let symptom = "";
  let symptomFile = "";
  const platforms: DryRunPlatform[] = [];
  let packageId: string | undefined;
  let version = "1.0.0";
  let provider: DraftProvider = "ollama";
  let model: string | undefined;
  let endpoint: string | undefined;
  let apiKeyEnv: string | undefined;
  let allowKeyToCustomEndpoint = false;
  let maxRetries = DEFAULT_DRAFT_MAX_RETRIES;
  let timeoutMs = DEFAULT_DRAFT_TIMEOUT_MS;
  let outFile: string | undefined;
  let outDir: string | undefined;
  let printPrompt = false;
  let jsonMode = false;

  const validProviders = new Set<DraftProvider>(["ollama", "openai", "anthropic", "gemini"]);
  const validPlatforms = new Set<DryRunPlatform>(["windows", "macos", "linux"]);

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      const v = argv[i + 1];
      if (v === undefined) throw new Error(`Flag ${arg} requires a value.`);
      i += 1;
      return v;
    };
    try {
      if (arg === "--symptom") symptom = next();
      else if (arg === "--symptom-file") symptomFile = next();
      else if (arg === "--platform") {
        for (const piece of next().split(",")) {
          const clean = piece.trim().toLowerCase() as DryRunPlatform;
          if (!validPlatforms.has(clean)) {
            throw new Error(`Invalid --platform "${piece}" (expected windows, macos, or linux).`);
          }
          if (!platforms.includes(clean)) platforms.push(clean);
        }
      } else if (arg === "--id") packageId = next();
      else if (arg === "--version") version = next();
      else if (arg === "--provider") {
        const p = next().trim().toLowerCase() as DraftProvider;
        if (!validProviders.has(p)) {
          throw new Error(`Invalid --provider "${p}" (expected ollama, openai, anthropic, or gemini).`);
        }
        provider = p;
      } else if (arg === "--model") model = next();
      else if (arg === "--endpoint") endpoint = next();
      else if (arg === "--api-key-env") apiKeyEnv = next();
      else if (arg === "--allow-key-to-custom-endpoint") allowKeyToCustomEndpoint = true;
      else if (arg === "--max-retries") {
        const raw = next().trim();
        const n = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
        if (!Number.isInteger(n) || n < 0 || n > 5) {
          throw new Error("--max-retries must be an integer between 0 and 5.");
        }
        maxRetries = n;
      } else if (arg === "--timeout-ms") {
        const raw = next().trim();
        const n = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
        if (!Number.isSafeInteger(n) || n < 1000 || n > 600_000) {
          throw new Error("--timeout-ms must be an integer between 1000 and 600000.");
        }
        timeoutMs = n;
      } else if (arg === "--out") outFile = next();
      else if (arg === "--out-dir") outDir = next();
      else if (arg === "--print-prompt") printPrompt = true;
      else if (arg === "--json") jsonMode = true;
      else throw new Error(`Unknown flag for draft: ${arg}`);
    } catch (err) {
      stderr(`Error: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  }

  if (outFile && outDir) {
    stderr("Error: specify either --out or --out-dir, not both.");
    return 1;
  }

  if (symptomFile) {
    if (isSymlinkPath(symptomFile)) {
      stderr(`Error: refusing to read symlink --symptom-file: ${symptomFile}`);
      return 1;
    }
    try {
      symptom = readFileSync(symptomFile, "utf8").trim();
    } catch (err) {
      stderr(`Error reading --symptom-file: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  }

  if (!symptom.trim()) {
    stderr("Error: missing required --symptom <text> (or --symptom-file <path>).");
    return 1;
  }

  const targetPlatforms: DryRunPlatform[] = platforms.length > 0 ? platforms : [detectedPlatform];

  // Zero-network prompt output for pasting into any chat UI or local frontend.
  if (printPrompt) {
    const prompts = buildDraftPrompts({
      symptom,
      platforms: targetPlatforms,
      packageId,
      version,
    });
    if (jsonMode) {
      stdout(JSON.stringify(prompts, null, 2));
    } else {
      stdout("=== SYSTEM PROMPT ===");
      stdout(prompts.system);
      stdout("");
      stdout("=== USER PROMPT ===");
      stdout(prompts.user);
    }
    return 0;
  }

  // Fail closed on symlink output target BEFORE making any network call.
  if (outFile && isSymlinkPath(outFile)) {
    stderr(`Error: refusing to write to symlink --out target: ${outFile}`);
    return 1;
  }
  if (outDir && isSymlinkPath(outDir)) {
    stderr(`Error: refusing to write into symlink --out-dir: ${outDir}`);
    return 1;
  }

  const resolvedModel = model?.trim() || DEFAULT_PROVIDER_MODELS[provider];
  const resolvedEndpoint = endpoint?.trim() || DEFAULT_PROVIDER_ENDPOINTS[provider];

  if (allowKeyToCustomEndpoint && endpoint) {
    try {
      const customHost = new URL(resolvedEndpoint).hostname;
      const defaultHost = new URL(DEFAULT_PROVIDER_ENDPOINTS[provider]).hostname;
      if (customHost !== defaultHost) {
        stderr(
          `Warning: the API key from the environment will be sent to a non-default endpoint host (${customHost}). Only continue if you trust it.`,
        );
      }
    } catch {
      // endpoint validity is enforced by createByoLlmCompleter below
    }
  }

  let complete;
  try {
    complete = createByoLlmCompleter({
      provider,
      model: resolvedModel,
      endpoint: resolvedEndpoint,
      apiKeyEnv,
      allowKeyToCustomEndpoint,
      timeoutMs,
      env,
    });
  } catch (err) {
    stderr(`Error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }

  const result = await draftJfxWithLlm({
    symptom,
    platforms: targetPlatforms,
    packageId,
    version,
    modelLabel: resolvedModel,
    maxRetries,
    complete,
  });

  if (!result.ok || !result.package || !result.jsonText) {
    if (jsonMode) {
      stdout(JSON.stringify(result, null, 2));
    } else {
      stderr(`Draft failed after ${result.attempts} attempt(s):`);
      for (const e of result.errors) {
        stderr(`  - ${e}`);
      }
    }
    return 1;
  }

  let writtenPath: string | undefined;
  if (outFile) {
    mkdirSync(dirname(resolve(outFile)), { recursive: true });
    try {
      writeThroughCheckedHandle(outFile, result.jsonText);
    } catch (err) {
      stderr(`Error: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
    writtenPath = outFile;
  } else if (outDir) {
    const rootDir = resolve(outDir);
    const destDir = join(rootDir, result.package.package_id);
    try {
      mkdirSync(rootDir, { recursive: true });
      if (isSymlinkPath(rootDir)) {
        throw new Error(`refusing to write into symlink --out-dir: ${outDir}`);
      }
      if (existsSync(destDir) || isSymlinkPath(destDir)) {
        const st = lstatSync(destDir);
        if (st.isSymbolicLink() || !st.isDirectory()) {
          throw new Error(`refusing to write through symlink or non-directory path: ${destDir}`);
        }
      } else {
        mkdirSync(destDir);
      }
      const destFile = join(destDir, `${result.package.version}.jfx`);
      try {
        writeFileSync(destFile, result.jsonText, { encoding: "utf8", flag: "wx" });
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
        throw new Error(`refusing to overwrite existing target (remove it first): ${destFile}`, { cause: err });
      }
      writtenPath = destFile;
    } catch (err) {
      stderr(`Error: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  }

  if (jsonMode) {
    stdout(JSON.stringify({ ...result, outputPath: writtenPath }, null, 2));
    return 0;
  }

  if (writtenPath) {
    stdout(`Draft validated and written (unsigned CC-BY-SA-4.0) to: ${writtenPath}`);
    stdout(`  Attempts: ${result.attempts}`);
    stdout(`  Platforms verified: ${result.platforms.join(", ")}`);
    stdout(`  content_hash: ${result.package.signatures?.content_hash ?? ""}`);
    stdout("");
    stdout("Next steps:");
    stdout(`  1. Review every step carefully in ${writtenPath}`);
    stdout(`  2. Submit unsigned PR under fixtures/community/${result.package.package_id}/${result.package.version}.jfx`);
    stdout("  3. Commit with DCO sign-off: git commit -s");
  } else {
    stdout(result.jsonText.trimEnd());
  }
  return 0;
}

// ── Subcommand: import ───────────────────────────────────────────

const MAX_IMPORT_FILES = 500;
const IMPORT_SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "target",
  ".next",
  ".turbo",
]);
const IMPORT_SCRIPT_EXTS = new Set([".ps1", ".sh", ".bash"]);

interface ImportFileResult {
  file: string;
  packageId: string | null;
  status: "converted" | "partial" | "failed";
  outputPath: string | null;
  language: string | null;
  platform: string | null;
  mappedSteps: number;
  rollbackSteps: number;
  unsupportedCount: number;
  contentHash: string | null;
  errors: string[];
}

function deriveImportSlug(relPath: string, ext: string): string {
  const withoutExt = relPath.slice(0, relPath.length - ext.length);
  const cleaned = withoutExt
    .toLowerCase()
    .replace(/[\\/]+/g, "-")
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned.slice(0, 64).replace(/-+$/g, "") || "fix";
}

function normalizeNamespacePrefix(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase().replace(/\.+$/g, "");
  if (!trimmed || !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(trimmed)) {
    return null;
  }
  if (trimmed.includes("..") || trimmed.includes("//")) {
    return null;
  }
  if (trimmed.split(".").some((segment) => segment.startsWith("-") || segment.endsWith("-"))) {
    return null;
  }
  return trimmed;
}

function collectImportScripts(
  rootDir: string,
  maxFiles: number,
): { files: string[]; skippedSymlinks: string[]; unreadableDirs: string[]; truncated: boolean } {
  const files: string[] = [];
  const skippedSymlinks: string[] = [];
  const unreadableDirs: string[] = [];
  let truncated = false;

  const walk = (currentDir: string): void => {
    if (truncated) return;
    let entries;
    try {
      entries = readdirSync(currentDir, { withFileTypes: true });
    } catch {
      unreadableDirs.push(relative(rootDir, currentDir) || ".");
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (truncated) return;
      const fullPath = join(currentDir, entry.name);
      if (entry.isSymbolicLink()) {
        skippedSymlinks.push(relative(rootDir, fullPath));
        continue;
      }
      if (entry.isDirectory()) {
        if (!IMPORT_SKIP_DIRS.has(entry.name)) {
          walk(fullPath);
        }
        continue;
      }
      if (!entry.isFile()) {
        continue;
      }
      const ext = extname(entry.name).toLowerCase();
      if (!IMPORT_SCRIPT_EXTS.has(ext)) {
        continue;
      }
      if (files.length >= maxFiles) {
        truncated = true;
        return;
      }
      files.push(fullPath);
    }
  };

  walk(rootDir);
  return { files, skippedSymlinks, unreadableDirs, truncated };
}

function runImportSubcommand(
  argv: readonly string[],
  defaultPlatform: DryRunPlatform,
  stdout: (line: string) => void,
  stderr: (line: string) => void,
): number {
  let outDirArg: string | undefined;
  let platformArg: DryRunPlatform | undefined;
  let langArg: ScriptLanguage = "auto";
  let prefix = "com.community";
  let strict = false;
  let jsonOutput = false;
  let force = false;
  const dirs: string[] = [];

  const validPlatforms = new Set<DryRunPlatform>(["windows", "macos", "linux"]);
  const validLangs = new Set<ScriptLanguage>(["powershell", "bash", "auto"]);

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      stdout(
        "Usage: jfx import <dir> --out <dir> [--platform windows|macos|linux] [--lang powershell|bash|auto] [--prefix <namespace>] [--strict|--non-strict] [--force] [--json]",
      );
      return 0;
    } else if (arg === "--strict") {
      strict = true;
    } else if (arg === "--non-strict" || arg === "--no-strict") {
      strict = false;
    } else if (arg === "--json") {
      jsonOutput = true;
    } else if (arg === "--force") {
      force = true;
    } else if (arg === "--out" || arg.startsWith("--out=")) {
      const val = arg === "--out" ? argv[++i]?.trim() : arg.slice("--out=".length).trim();
      if (!val || val.startsWith("-")) {
        stderr("Error: --out requires an output directory path");
        return 1;
      }
      outDirArg = val;
    } else if (arg === "--platform" || arg.startsWith("--platform=")) {
      const val =
        arg === "--platform" ? argv[++i]?.trim() : arg.slice("--platform=".length).trim();
      if (!val || !validPlatforms.has(val as DryRunPlatform)) {
        stderr("Error: --platform must be one of: windows, macos, linux");
        return 1;
      }
      platformArg = val as DryRunPlatform;
    } else if (arg === "--lang" || arg.startsWith("--lang=")) {
      const val = arg === "--lang" ? argv[++i]?.trim() : arg.slice("--lang=".length).trim();
      if (!val || !validLangs.has(val as ScriptLanguage)) {
        stderr("Error: --lang must be one of: powershell, bash, auto");
        return 1;
      }
      langArg = val as ScriptLanguage;
    } else if (arg === "--prefix" || arg.startsWith("--prefix=")) {
      const val = arg === "--prefix" ? argv[++i]?.trim() : arg.slice("--prefix=".length).trim();
      const normalized = val ? normalizeNamespacePrefix(val) : null;
      if (!normalized) {
        stderr("Error: --prefix must be a valid reverse-DNS namespace (e.g. com.community)");
        return 1;
      }
      prefix = normalized;
    } else if (arg.startsWith("-")) {
      stderr(`Error: Unknown flag for import: ${arg}`);
      return 1;
    } else {
      dirs.push(arg);
    }
  }

  if (dirs.length !== 1) {
    stderr("Error: import requires exactly one input directory path");
    return 1;
  }
  if (!outDirArg) {
    stderr("Error: import requires --out <dir>");
    return 1;
  }

  const rootDir = resolve(dirs[0]);
  try {
    const rootStats = lstatSync(rootDir);
    if (rootStats.isSymbolicLink() || !rootStats.isDirectory()) {
      stderr(`Error: Import source '${rootDir}' must be a regular directory (not a symlink)`);
      return 1;
    }
  } catch {
    stderr(`Error: Cannot access import directory: ${rootDir}`);
    return 1;
  }

  const outDir = resolve(outDirArg);
  try {
    const outStats = lstatSync(outDir);
    if (outStats.isSymbolicLink() || !outStats.isDirectory()) {
      stderr(`Error: Output path '${outDir}' must be a regular directory (not a symlink)`);
      return 1;
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      stderr(`Error: Cannot access output directory: ${outDir}`);
      return 1;
    }
    mkdirSync(outDir, { recursive: true });
  }

  const { files, skippedSymlinks, unreadableDirs, truncated } = collectImportScripts(rootDir, MAX_IMPORT_FILES);
  const usedIds = new Set<string>();
  const results: ImportFileResult[] = [];
  let converted = 0;
  let partial = 0;
  let failed = 0;

  for (const scriptPath of files) {
    const rel = relative(rootDir, scriptPath);
    const ext = extname(scriptPath).toLowerCase();
    const readOutcome = readRegularScriptFileBounded(scriptPath, MAX_CONVERTER_SCRIPT_BYTES);
    if (!readOutcome.ok) {
      failed += 1;
      results.push({
        file: rel,
        packageId: null,
        status: "failed",
        outputPath: null,
        language: null,
        platform: null,
        mappedSteps: 0,
        rollbackSteps: 0,
        unsupportedCount: 0,
        contentHash: null,
        errors: [readOutcome.error],
      });
      continue;
    }

    const effectiveLang: ScriptLanguage =
      langArg !== "auto"
        ? langArg
        : ext === ".ps1"
          ? "powershell"
          : "bash";

    const effectivePlatform: DryRunPlatform =
      platformArg ??
      (effectiveLang === "powershell"
        ? "windows"
        : defaultPlatform === "windows"
          ? "linux"
          : defaultPlatform);

    const baseSlug = deriveImportSlug(rel, ext);
    let candidateId = `${prefix}.${baseSlug}`;
    let suffix = 2;
    while (usedIds.has(candidateId)) {
      candidateId = `${prefix}.${baseSlug}-${suffix}`;
      suffix += 1;
    }
    usedIds.add(candidateId);

    const derivedName = basename(scriptPath, ext).replace(/[-_]+/g, " ").trim() || baseSlug;

    const conv = convertScriptToJfx(readOutcome.content, {
      language: effectiveLang,
      platform: effectivePlatform,
      packageId: candidateId,
      name: derivedName,
      strict,
    });

    if (!conv.valid || !conv.package) {
      failed += 1;
      const errors = [
        ...conv.diagnostics,
        ...conv.unsupportedLines.map((u) => `Line ${u.lineNumber}: ${u.reason}`),
      ];
      results.push({
        file: rel,
        packageId: candidateId,
        status: "failed",
        outputPath: null,
        language: conv.language,
        platform: conv.platform,
        mappedSteps: conv.mappedSteps.length,
        rollbackSteps: 0,
        unsupportedCount: conv.unsupportedLines.length,
        contentHash: null,
        errors: errors.length > 0 ? errors : ["No supported JFX 1.0 remediation steps found"],
      });
      continue;
    }

    const pkgDir = join(outDir, candidateId);
    const destFile = join(pkgDir, `${conv.package.version}.jfx`);
    try {
      try {
        const dirStats = lstatSync(pkgDir);
        if (dirStats.isSymbolicLink() || !dirStats.isDirectory()) {
          throw new Error(`Refusing to write through symlink or non-directory path '${pkgDir}'`);
        }
      } catch (dirErr) {
        if ((dirErr as NodeJS.ErrnoException).code !== "ENOENT") {
          throw dirErr;
        }
        mkdirSync(pkgDir);
      }
      const text = `${JSON.stringify(conv.package, null, 2)}\n`;
      if (force) {
        try {
          const destStats = lstatSync(destFile);
          if (destStats.isSymbolicLink() || !destStats.isFile()) {
            throw new Error(`Refusing to overwrite symlink or non-regular path '${destFile}'`);
          }
        } catch (statErr) {
          if ((statErr as NodeJS.ErrnoException).code !== "ENOENT") throw statErr;
        }
        replaceFileAtomically(destFile, text);
      } else {
        try {
          writeFileSync(destFile, text, { encoding: "utf8", flag: "wx" });
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
          throw new Error(`Refusing to overwrite existing '${destFile}' (pass --force to replace)`, { cause: err });
        }
      }
    } catch (err) {
      failed += 1;
      results.push({
        file: rel,
        packageId: candidateId,
        status: "failed",
        outputPath: null,
        language: conv.language,
        platform: conv.platform,
        mappedSteps: conv.mappedSteps.length,
        rollbackSteps: conv.package.rollback.steps.length,
        unsupportedCount: conv.unsupportedLines.length,
        contentHash: null,
        errors: [err instanceof Error ? err.message : String(err)],
      });
      continue;
    }

    const isPartial = conv.unsupportedLines.length > 0;
    if (isPartial) {
      partial += 1;
    } else {
      converted += 1;
    }

    results.push({
      file: rel,
      packageId: candidateId,
      status: isPartial ? "partial" : "converted",
      outputPath: relative(outDir, destFile),
      language: conv.language,
      platform: conv.platform,
      mappedSteps: conv.mappedSteps.length,
      rollbackSteps: conv.package.rollback.steps.length,
      unsupportedCount: conv.unsupportedLines.length,
      contentHash: conv.contentHash ?? null,
      errors: conv.unsupportedLines.map((u) => `Skipped line ${u.lineNumber}: ${u.reason}`),
    });
  }

  if (jsonOutput) {
    stdout(
      JSON.stringify(
        {
          sourceDir: rootDir,
          outputDir: outDir,
          total: files.length,
          converted,
          partial,
          failed,
          skippedSymlinks,
          unreadableDirs,
          truncated,
          results,
        },
        null,
        2,
      ),
    );
  } else {
    stdout("=".repeat(60));
    stdout("  justfixit.AI — Bulk Script Importer (JFX 1.0)");
    stdout("=".repeat(60));
    stdout(`  Source:     ${rootDir}`);
    stdout(`  Output:     ${outDir}`);
    stdout(`  Scripts:    ${files.length}${truncated ? ` (capped at ${MAX_IMPORT_FILES})` : ""}`);
    stdout(`  Converted:  ${converted}`);
    stdout(`  Partial:    ${partial} (skipped unsupported lines)`);
    stdout(`  Failed:     ${failed}`);
    if (skippedSymlinks.length > 0) {
      stdout(`  Symlinks skipped: ${skippedSymlinks.length}`);
    }
    for (const dir of unreadableDirs) {
      stdout(`  Unreadable: ${dir} (its scripts were not imported)`);
    }
    stdout("=".repeat(60));
    for (const r of results) {
      const label = r.status === "converted" ? "OK" : r.status === "partial" ? "PARTIAL" : "FAIL";
      const target = r.outputPath ? ` -> ${r.outputPath}` : "";
      stdout(`  [${label}] ${r.file}${target} (${r.mappedSteps} steps, ${r.rollbackSteps} rollback)`);
      for (const err of r.errors.slice(0, 3)) {
        stdout(`         ${err}`);
      }
      if (r.errors.length > 3) {
        stdout(`         ... and ${r.errors.length - 3} more`);
      }
    }
    stdout("");
    stdout("Next step: submit unsigned packages at fixtures/community/<package_id>/<version>.jfx under CC BY-SA 4.0 to");
    stdout("  https://github.com/JustFixIt-AI/justfixit-jfx/tree/main/fixtures/community");
    stdout("Validate first with: node scripts/validate-community-jfx.mjs fixtures/community/<package_id>/<version>.jfx");
    stdout("or convert single scripts in the browser at https://justfixit.ai/convert");
  }

  return failed > 0 || truncated || unreadableDirs.length > 0 ? 1 : 0;
}

// ── Subcommand: restore ──────────────────────────────────────────

async function runRestoreSubcommand(
  argv: readonly string[],
  deps: CliDeps,
  stdout: (line: string) => void,
  stderr: (line: string) => void,
): Promise<number> {
  let explicitDryRun = false;
  let execute = false;
  const targets: string[] = [];

  for (const arg of argv) {
    if (arg === "--dry-run") {
      explicitDryRun = true;
    } else if (arg === "--execute") {
      execute = true;
    } else if (arg === "--help" || arg === "-h") {
      stdout("Usage: jfx restore <snapshot-dir> [--dry-run] [--execute]");
      return 0;
    } else if (arg.startsWith("-")) {
      stderr(`Error: Unknown flag for restore: ${arg}`);
      return 1;
    } else {
      targets.push(arg);
    }
  }

  if (explicitDryRun && execute) {
    stderr("Error: Conflicting flags: --dry-run and --execute cannot be combined");
    return 1;
  }
  if (targets.length !== 1) {
    stderr("Error: restore requires exactly one <snapshot-dir> path");
    return 1;
  }

  const dryRun = !execute;
  const snapshotDir = resolve(targets[0]);
  const restoreFn = deps.restoreSnapshot ?? restorePreExecutionSnapshot;

  let result: RestoreSnapshotResult;
  try {
    result = await restoreFn(snapshotDir, {
      dryRun,
      stateRestorer: deps.stateRestorer,
    });
  } catch (err) {
    stderr(`Error: Snapshot restore failed: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }

  stdout("=".repeat(60));
  stdout("  justfixit.AI — JFX Snapshot Restore");
  stdout("=".repeat(60));
  stdout(`  Snapshot:       ${result.snapshotId}`);
  stdout(`  Directory:      ${result.backupDir}`);
  stdout(`  Platform:       ${result.platform}`);
  stdout(`  Mode:           ${result.dryRun ? "DRY RUN" : "EXECUTE"}`);
  stdout(`  Verified files: ${result.verifiedFiles}`);
  stdout(`  Actions:        ${result.actions.length}`);
  stdout("=".repeat(60));

  for (const item of result.actions) {
    const tag = item.executed ? "RESTORED" : "PLANNED";
    stdout(`  [${tag}] (${item.kind}) ${item.target} -> ${item.action}`);
  }

  if (result.packageRestorePlan.length > 0) {
    stdout("");
    stdout("Package Restore Commands:");
    for (const plan of result.packageRestorePlan) {
      const status = plan.executed ? "executed" : "manual";
      stdout(`  - [${status}] ${plan.commandText}${plan.note ? ` (${plan.note})` : ""}`);
    }
  }

  if (result.uncapturableOps.length > 0) {
    stdout("");
    stdout("Uncapturable Operations (not reversible by snapshot):");
    for (const op of result.uncapturableOps) {
      stdout(`  - [${op.section} #${op.step}] ${op.op} (${op.reason})`);
    }
  }

  return 0;
}

// ── Interactive Confirmation ─────────────────────────────────────

/**
 * Prompt a human operator on an interactive TTY to explicitly type `"yes"`.
 * Fails closed when stdin is not a TTY so non-interactive invocations can
 * never silently execute system-mutating fixes.
 */
async function promptInteractiveConfirmation(
  pkg: JfxPackage,
  stderr: (line: string) => void,
): Promise<boolean> {
  if (!process.stdin.isTTY) {
    stderr(
      "Execution rejected: interactive TTY confirmation is required to run with --execute (stdin is not a TTY).",
    );
    return false;
  }

  const rl = createInterface({
    input: process.stdin,
    output: process.stderr,
  });
  try {
    const answer = await rl.question(
      `Type "yes" to execute ${pkg.package_id} v${pkg.version} (risk: ${pkg.metadata.risk_level}, ${pkg.execution.steps.length} step(s)): `,
    );
    return answer.trim().toLowerCase() === "yes";
  } finally {
    rl.close();
  }
}

// ── Main CLI Runner ──────────────────────────────────────────────

function detectPlatform(): DryRunPlatform {
  return process.platform === "win32"
    ? "windows"
    : process.platform === "darwin"
      ? "macos"
      : "linux";
}

function printPackageHeader(
  stdout: (line: string) => void,
  pkg: JfxPackage,
  modeLabel: string,
): void {
  stdout("");
  stdout("=".repeat(60));
  stdout("  justfixit.AI — JFX Executor");
  stdout("=".repeat(60));
  stdout(`  Package:  ${pkg.package_id}`);
  stdout(`  Name:     ${pkg.metadata.name}`);
  stdout(`  Version:  ${pkg.version}`);
  stdout(`  Platform: ${pkg.metadata.platform.join(", ")}`);
  stdout(`  Risk:     ${pkg.metadata.risk_level}`);
  stdout(`  Steps:    ${pkg.execution.steps.length}`);
  stdout(`  Mode:     ${modeLabel}`);
  stdout("=".repeat(60));
  stdout("");
}

/**
 * Execute the JFX CLI workflow and return the process exit code (`0` or `1`).
 *
 * Subcommands: `keygen`, `sign`, `verify`.
 * Default mode is dry-run and never mutates the host (verifying any declared
 * `signatures.content_hash` against the canonical body). Real execution
 * (`--execute`) enforces package validation, fail-closed signature verification,
 * explicit interactive human confirmation, and a fail-closed pre-execution
 * snapshot before printing `Mode: REAL` or invoking any executor.
 */
export async function runCli(
  argv: readonly string[],
  deps: CliDeps = {},
): Promise<number> {
  const stdout = deps.stdout ?? ((line: string) => console.log(line));
  const stderr = deps.stderr ?? ((line: string) => console.error(line));
  const env = deps.env ?? process.env;
  const detectedPlatform = deps.platform ?? detectPlatform();

  // Handle top-level help & signing subcommands (`justfixit-jfx#12`)
  if (argv[0] === "--help" || argv[0] === "-h") {
    printUsage(stdout);
    return 0;
  }
  if (argv[0] === "keygen") {
    return runKeygenSubcommand(argv.slice(1), stdout, stderr);
  }
  if (argv[0] === "sign") {
    return runSignSubcommand(argv.slice(1), deps, stdout, stderr);
  }
  if (argv[0] === "verify") {
    return runVerifySubcommand(argv.slice(1), deps, stdout, stderr);
  }
  if (argv[0] === "convert") {
    return runConvertSubcommand(argv.slice(1), detectedPlatform, stdout, stderr);
  }
  if (argv[0] === "draft") {
    return runDraftSubcommand(argv.slice(1), detectedPlatform, env, stdout, stderr);
  }
  if (argv[0] === "import") {
    return runImportSubcommand(argv.slice(1), detectedPlatform, stdout, stderr);
  }
  if (argv[0] === "restore") {
    return runRestoreSubcommand(argv.slice(1), deps, stdout, stderr);
  }

  let parsedArgs: ParsedCliArgs;
  try {
    parsedArgs = parseCliArgs(argv);
  } catch (err) {
    stderr(`Error: ${err instanceof Error ? err.message : String(err)}`);
    stderr("");
    printUsage(stderr);
    return 1;
  }

  const { dryRun, noSudo, verbose, trustedKey } = parsedArgs;
  const fixturePath = resolve(parsedArgs.fixturePath);

  // ── Load fixture ──

  let raw: string;
  try {
    raw = readFileSync(fixturePath, "utf-8");
  } catch {
    stderr(`Error: Cannot read file: ${fixturePath}`);
    return 1;
  }

  let pkg: JfxPackage;
  try {
    assertSafeJcsJsonText(raw);
    pkg = JSON.parse(raw) as JfxPackage;
  } catch (err) {
    stderr(
      `Error: Invalid JSON in ${fixturePath}: ${err instanceof Error ? err.message : String(err)}`,
    );
    return 1;
  }

  // ── Validate schema & zero-shell JFX constraints ──

  const validation = validatePackage(pkg);
  if (!validation.valid) {
    stderr("Validation errors:");
    for (const err of validation.errors) {
      stderr(`  - [${err.path}] ${err.message}`);
    }
    return 1;
  }

  const dryRunResult = dryRunPackage(pkg, detectedPlatform);

  // ── Dry-run mode (default) ──

  if (dryRun) {
    printPackageHeader(stdout, pkg, "DRY RUN");

    if (dryRunResult.validation_errors.length > 0) {
      stdout("Validation warnings:");
      for (const err of dryRunResult.validation_errors) {
        stdout(`  ! ${err}`);
      }
      stdout("");
    }
    stdout("Execution Plan:");
    stdout("-".repeat(40));
    for (const step of dryRunResult.plan) {
      const risk = step.risk_level.toUpperCase().padEnd(8);
      stdout(`  Step ${step.step_number}: [${risk}] ${step.action_raw}`);
      stdout(`           -> ${step.platform_command.executable} ${step.platform_command.args.join(" ")}`);
      stdout(`           -> ${step.human_description}`);
    }
    stdout("-".repeat(40));
    stdout(`Total steps: ${dryRunResult.plan.length}`);
    stdout(`Risk score: ${dryRunResult.risk_score}/100`);
    stdout(`Estimated time: ${dryRunResult.estimated_time_seconds}s`);
    stdout("");

    // Verify canonical content_hash integrity whenever declared (`justfixit-jfx#13`)
    const declaredHash = pkg.signatures?.content_hash;
    if (typeof declaredHash === "string" && declaredHash.length > 0) {
      const computedHash = computeContentHash(pkg);
      if (computedHash !== declaredHash) {
        stderr(
          "Error: signatures.content_hash mismatch (package body was modified after hashing).",
        );
        stderr(`  Declared: ${declaredHash}`);
        stderr(`  Computed: ${computedHash}`);
        return 1;
      }
    }

    return 0;
  }

  // ── Real execution gate 1: Step-level validation ──

  if (!dryRunResult.valid) {
    stderr("Execution rejected: package failed step validation:");
    for (const err of dryRunResult.validation_errors) {
      stderr(`  - ${err}`);
    }
    return 1;
  }

  // ── Real execution gate 2: Cryptographic signature verification (fail-closed) ──

  let trustAnchor: ResolvedTrustAnchor;
  try {
    trustAnchor = resolveTrustAnchor({
      trustedKeyArg: trustedKey,
      env,
      defaultTrustRootPaths: deps.defaultTrustRootPaths,
    });
  } catch (err) {
    stderr(`Signature verification failed: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }

  const verification = verifyPackageForExecution(pkg, trustAnchor);
  if (!verification.valid) {
    stderr(
      `Execution rejected: cryptographic signature verification failed (${verification.scheme}): ${verification.error ?? "unverified package"}`,
    );
    return 1;
  }

  stdout(`Signature verified: ${verification.detail ?? verification.scheme}`);
  stdout("");

  // ── Real execution gate 3: Explicit human confirmation (fail-closed) ──

  let confirmed = false;
  try {
    confirmed = deps.confirm
      ? Boolean(await deps.confirm(pkg))
      : await promptInteractiveConfirmation(pkg, stderr);
  } catch (err) {
    stderr(
      `Execution rejected: confirmation prompt failed (${err instanceof Error ? err.message : "unknown error"})`,
    );
    return 1;
  }

  if (!confirmed) {
    stderr("Execution cancelled: explicit human confirmation was not granted.");
    return 1;
  }

  // ── Real execution gate 4: Mandatory pre-execution snapshot (fail-closed) ──

  const snapshotProvider: SnapshotProvider =
    deps.createSnapshot ??
    ((targetPkg: JfxPackage) =>
      createPreExecutionSnapshot(targetPkg, { platform: detectedPlatform }));

  let snapshot: PreExecutionSnapshot;
  try {
    snapshot = await snapshotProvider(pkg);
  } catch (err) {
    stderr(
      `Execution rejected: pre-execution snapshot failed (${err instanceof Error ? err.message : String(err)})`,
    );
    return 1;
  }

  if (
    !snapshot ||
    typeof snapshot.id !== "string" ||
    snapshot.id.trim().length === 0 ||
    typeof snapshot.backupDir !== "string" ||
    snapshot.backupDir.trim().length === 0
  ) {
    stderr("Execution rejected: pre-execution snapshot returned an invalid snapshot record.");
    return 1;
  }

  stdout(`Snapshot created: ${snapshot.id} (${snapshot.method}, ${snapshot.backupDir})`);
  stdout("");

  // ── Real execution (print Mode: REAL ONLY AFTER all gates pass — `justfixit-jfx#14`) ──

  printPackageHeader(stdout, pkg, noSudo ? "REAL (no sudo)" : "REAL");

  const executor = deps.createExecutor
    ? deps.createExecutor({ verbose, skipElevated: noSudo })
    : createRealExecutor({ verbose, skipElevated: noSudo });

  const interpreter = createInterpreter({
    platform: detectedPlatform,
    executor,
    createSnapshot: async () => snapshot,
    onStep: (event: StepEvent) => {
      const icon = {
        start: "->",
        success: "OK",
        fail: "FAIL",
        skip: "SKIP",
        rollback: "ROLLBACK",
      }[event.kind];

      const prefix = `  [${icon.padEnd(8)}]`;

      if (event.kind === "start") {
        stdout(`${prefix} Step ${event.stepNumber}: ${event.op}`);
      } else if (event.kind === "success") {
        stdout(`${prefix} Step ${event.stepNumber}: done`);
      } else if (event.kind === "fail") {
        stdout(`${prefix} Step ${event.stepNumber}: ${event.error}`);
      } else if (event.kind === "skip") {
        stdout(`${prefix} Step ${event.stepNumber}: skipped`);
      } else if (event.kind === "rollback") {
        stdout(`${prefix} Rolling back: ${event.op}`);
      }
    },
  });

  stdout("Executing...");
  stdout("");

  const result = await interpreter.execute(pkg);

  stdout("");
  stdout("=".repeat(60));
  stdout(`  Result: ${result.outcome.toUpperCase()}`);
  stdout(`  Steps completed: ${result.steps_completed}/${result.steps_total}`);
  stdout(`  Time: ${result.execution_time_seconds.toFixed(1)}s`);
  if (result.rollback_performed) {
    stdout("  Rollback: performed");
  }
  if (result.error) {
    stdout(`  Error: ${result.error}`);
  }
  stdout("=".repeat(60));
  stdout("");

  return result.outcome === "success" ? 0 : 1;
}

// ── Direct CLI Entrypoint Guard ──────────────────────────────────

function isMainModule(argv1: string | undefined, metaUrl: string): boolean {
  if (!argv1) {
    return false;
  }
  const canonical = (p: string): string => {
    try {
      return realpathSync(p);
    } catch {
      return resolve(p);
    }
  };
  const a = canonical(argv1);
  const b = canonical(fileURLToPath(metaUrl));
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

if (isMainModule(process.argv[1], import.meta.url)) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      process.exit(code);
    },
    (err) => {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    },
  );
}
