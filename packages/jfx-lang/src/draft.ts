/**
 * BYO-LLM JFX 1.0 Fix-Drafting Engine (`jfx draft` / OSS-2 / ADR-030).
 *
 * Lets any contributor with a local Ollama/vLLM GPU or their own OpenAI,
 * Anthropic, or Gemini API key draft schema-valid, dry-run-verified, unsigned
 * JFX 1.0 community fix packages — with ZERO maintainer credentials, ZERO
 * extra runtime dependencies, and fail-closed security invariants:
 *
 *   1. Env-only API keys (never passed in CLI flags, URLs, or logs).
 *      Gemini uses the `x-goog-api-key` header (never `?key=`).
 *   2. Fail-closed SSRF guard on custom endpoints: HTTPS required for remote
 *      hosts; HTTP permitted strictly on loopback (`127.0.0.1`, `localhost`,
 *      `::1`, `[::1]`); rejects userinfo and cloud metadata/link-local hosts.
 *   3. Bounded HTTP responses (512 KiB), `redirect: "error"`, timeout guard.
 *   4. Raw-text RFC 8785 JCS guard BEFORE `JSON.parse`.
 *   5. Strips any hallucinated `signatures.platform`/`vendor`, sets
 *      `metadata.license = "CC-BY-SA-4.0"`, records `provenance`, and
 *      recomputes canonical `signatures.content_hash`.
 *   6. Enforces `validatePackage()`, Rust-parity non-empty `rollback.steps`,
 *      `ed25519`-only `signature_format`, and `dryRunPackage()` on every
 *      declared platform, retrying with structured feedback up to
 *      `maxRetries` (0–5) before failing closed.
 */

import type { JfxPackage } from "@justfixit/shared-types";
import { dryRunPackage, type DryRunPlatform } from "./dry-run.js";
import { operationNames } from "./operations/index.js";
import { assertSafeJcsJsonText, computeContentHash } from "./signature.js";
import { validatePackage } from "./validator.js";

export type DraftProvider = "ollama" | "openai" | "anthropic" | "gemini";

export interface DraftChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

export type DraftCompleter = (
  messages: readonly DraftChatMessage[],
) => Promise<{ content: string; model?: string }>;

export interface ByoLlmProviderConfig {
  provider: DraftProvider;
  model?: string;
  endpoint?: string;
  apiKeyEnv?: string;
  /** Explicit opt-in to attach the resolved API key to a non-default, non-loopback endpoint host. */
  allowKeyToCustomEndpoint?: boolean;
  timeoutMs?: number;
  maxTokens?: number;
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
}

export interface DraftPromptRequest {
  symptom: string;
  platforms: readonly DryRunPlatform[];
  packageId?: string;
  version?: string;
}

export interface DraftJfxOptions {
  symptom: string;
  platforms: readonly DryRunPlatform[];
  packageId?: string;
  version?: string;
  modelLabel?: string;
  maxRetries?: number;
  complete: DraftCompleter;
}

export interface DraftDryRunSummary {
  platform: DryRunPlatform;
  step_count: number;
  risk_score: number;
  estimated_time_seconds: number;
}

export interface DraftJfxResult {
  ok: boolean;
  attempts: number;
  package?: JfxPackage;
  jsonText?: string;
  platforms: DryRunPlatform[];
  dryRunSummary: DraftDryRunSummary[];
  errors: string[];
}

export const MAX_DRAFT_RESPONSE_BYTES = 512 * 1024; // 512 KiB
export const DEFAULT_DRAFT_TIMEOUT_MS = 120_000;
export const DEFAULT_DRAFT_MAX_RETRIES = 2;
export const MAX_DRAFT_RETRIES = 5;

export const DEFAULT_PROVIDER_MODELS: Readonly<Record<DraftProvider, string>> = {
  ollama: "qwen2.5-coder:14b",
  openai: "gpt-4.1-mini",
  anthropic: "claude-sonnet-4-20250514",
  gemini: "gemini-2.5-flash",
};

export const DEFAULT_PROVIDER_ENDPOINTS: Readonly<Record<DraftProvider, string>> = {
  ollama: "http://127.0.0.1:11434",
  openai: "https://api.openai.com/v1",
  anthropic: "https://api.anthropic.com",
  gemini: "https://generativelanguage.googleapis.com",
};

export const DEFAULT_PROVIDER_API_KEY_ENV: Readonly<Record<DraftProvider, string | null>> = {
  ollama: null,
  openai: "OPENAI_API_KEY",
  anthropic: "ANTHROPIC_API_KEY",
  gemini: "GEMINI_API_KEY",
};

const MISSING_KEY_MESSAGES: Readonly<Record<DraftProvider, string>> = {
  ollama: "",
  openai: 'Missing API key for provider "openai": set environment variable OPENAI_API_KEY (never pass secrets as CLI flags).',
  anthropic:
    'Missing API key for provider "anthropic": set environment variable ANTHROPIC_API_KEY (never pass secrets as CLI flags).',
  gemini: 'Missing API key for provider "gemini": set environment variable GEMINI_API_KEY (never pass secrets as CLI flags).',
};

function missingKeyMessage(provider: DraftProvider, customVariable: boolean): string {
  if (customVariable) {
    return `Missing API key for provider "${provider}": the environment variable named by --api-key-env is not set (never pass secrets as CLI flags).`;
  }
  return MISSING_KEY_MESSAGES[provider];
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
const BLOCKED_METADATA_HOSTS = new Set([
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "0.0.0.0",
  "[::]",
  "::",
]);
const PACKAGE_ID_RE = /^[a-z0-9][a-z0-9._-]{2,127}$/i;
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

function stripTrailing(value: string, char: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === char) end -= 1;
  return value.slice(0, end);
}

function unmapIpv4InIpv6(host: string): string {
  const dotted = /^(?:0{0,4}:){0,5}:?ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(host);
  if (dotted) return dotted[1];
  const hex = /^(?:0{0,4}:){0,5}:?ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(host);
  if (hex) {
    const hi = Number.parseInt(hex[1], 16);
    const lo = Number.parseInt(hex[2], 16);
    return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  }
  return host;
}

function isPrivateLinkLocalOrMetadataHost(hostname: string): boolean {
  const lower = unmapIpv4InIpv6(stripTrailing(hostname.toLowerCase().replace(/^\[|\]$/g, ""), "."));
  if (BLOCKED_METADATA_HOSTS.has(lower) || BLOCKED_METADATA_HOSTS.has(hostname.toLowerCase())) {
    return true;
  }
  // IPv4 link-local (includes AWS/GCP/Azure 169.254.169.254 & ECS 169.254.170.2)
  if (/^169\.254\./.test(lower)) return true;
  // IPv6 link-local (fe80::/10) and AWS EC2 metadata (fd00:ec2::254)
  if (/^fe[89ab][0-9a-f]?:/i.test(lower)) return true;
  if (/^fd00:ec2:/i.test(lower)) return true;
  return false;
}

export function isLoopbackEndpointHost(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.toLowerCase());
}

/**
 * Validate a custom or default BYO-LLM endpoint URL fail-closed against SSRF:
 *   - Rejects embedded username/password credentials.
 *   - Rejects cloud metadata / link-local hosts (IPv4 & IPv6).
 *   - Requires `https:` for all non-loopback hosts; permits `http:` strictly on
 *     loopback (`localhost`, `127.0.0.1`, `::1`, `[::1]`).
 */
export function validateDraftEndpointUrl(rawUrl: string): URL {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error("Endpoint URL cannot be empty.");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Invalid endpoint URL.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Endpoint URL must not contain embedded credentials.");
  }
  // Checked on the raw text: a bare trailing `?` or `#` parses to an empty search/hash
  if (/[?#]/.test(trimmed)) {
    throw new Error("Endpoint URL must not contain a query string or fragment.");
  }
  const hostLower = parsed.hostname.toLowerCase();
  if (!hostLower) {
    throw new Error("Endpoint URL is missing a host.");
  }
  if (isPrivateLinkLocalOrMetadataHost(hostLower)) {
    throw new Error(`Endpoint host is blocked by SSRF policy: ${parsed.hostname}`);
  }
  if (parsed.protocol === "https:") {
    return parsed;
  }
  if (parsed.protocol === "http:" && LOOPBACK_HOSTS.has(hostLower)) {
    return parsed;
  }
  throw new Error(
    "Endpoint URL must use https:// for remote hosts (http:// is allowed only on loopback).",
  );
}

/** Build the strict JFX 1.0 drafting prompts embedding the live operation list. */
export function buildDraftPrompts(req: DraftPromptRequest): { system: string; user: string } {
  const ops = [...operationNames()].sort();
  const platforms = req.platforms.length > 0 ? [...req.platforms] : ["windows"];
  const targetId = req.packageId?.trim() || "com.community.<slug>";
  const targetVersion = req.version?.trim() || "1.0.0";

  const system = [
    "You are an expert cross-platform IT remediation engineer generating strict JFX 1.0 JSON packages for JustFixIt.AI.",
    "Respond with ONLY a single valid JSON object (no prose, no markdown fences, no comments).",
    "",
    `Allowed JFX operations (${ops.length} total — NEVER emit arbitrary bash, PowerShell, cmd, or shell pipelines):`,
    ops.join(", "),
    "",
    "Required JFX 1.0 JSON structure:",
    "- jfx_version: \"1.0\"",
    "- package_id: reverse-DNS string (lowercase, dots/hyphens)",
    "- version: semver string (e.g. \"1.0.0\")",
    "- metadata: { name, description, author, platform: [...], category, risk_level, license: \"CC-BY-SA-4.0\", estimated_time_minutes, requires_reboot, tags: [...] }",
    "- diagnostics: { detection_rules: [...], applies_when: \"ALL\" | \"ANY\" }",
    "- prerequisites: []",
    "- execution: { steps: [{ step: 1, op: \"...\", on_fail: \"ABORT\" | \"CONTINUE\" | \"ROLLBACK\" | \"SKIP\" | \"RETRY\" }] }",
    "- rollback: { steps: [{ step: 1, op: \"...\", on_fail: \"CONTINUE\" }] } (MUST be non-empty even for low-risk fixes — use restorative ops or LOG)",
    "- verification: { success_criteria: [...] }",
    "- provenance: { generated_by: \"human\", model: \"<model>\" }",
    "- signatures: { content_hash: \"sha256:0000000000000000000000000000000000000000000000000000000000000000\" } (NO platform or vendor signatures!)",
    "",
    "Safety rules:",
    "- Never use legacy 'action' property; always use 'op'.",
    "- Never target denied system paths, critical OS services, or sensitive registry hives.",
    "- Every mutating step must have a restorative rollback step whenever possible.",
    "- Use honest risk_level and realistic estimated_time_minutes.",
  ].join("\n");

  const user = [
    `Draft a valid unsigned JFX 1.0 community fix package for:`,
    `Symptom: ${req.symptom.trim()}`,
    `Target platforms: ${platforms.join(", ")}`,
    `Target package_id: ${targetId}`,
    `Target version: ${targetVersion}`,
    "",
    "Return ONLY the JSON object.",
  ].join("\n");

  return { system, user };
}

/**
 * Linear-time replacement for a lazy `/```(?:json)?\s*([\s\S]*?)```/i` match:
 * that pattern backtracks polynomially on hostile model output.
 */
function unwrapMarkdownFence(text: string): string {
  const open = text.indexOf("```");
  if (open === -1) return text;
  let start = open + 3;
  if (text.slice(start, start + 4).toLowerCase() === "json") start += 4;
  const close = text.indexOf("```", start);
  if (close === -1) return text;
  return text.slice(start, close).trim();
}

/**
 * Unwrap optional markdown ```json fences and extract the raw JSON object text
 * before passing it to `assertSafeJcsJsonText`.
 */
export function extractJsonObject(text: string): string {
  const trimmed = text.trim();
  const candidate = unwrapMarkdownFence(trimmed);
  if (candidate.startsWith("{") && candidate.endsWith("}")) {
    return candidate;
  }
  const firstBrace = candidate.indexOf("{");
  const lastBrace = candidate.lastIndexOf("}");
  if (firstBrace !== -1 && lastBrace > firstBrace) {
    return candidate.slice(firstBrace, lastBrace + 1);
  }
  return candidate;
}

async function readBoundedText(resp: Response, maxBytes: number): Promise<string> {
  const lenHeader = Number(resp.headers.get("content-length") ?? "0");
  if (Number.isFinite(lenHeader) && lenHeader > maxBytes) {
    await resp.body?.cancel().catch(() => {});
    throw new Error(`LLM response exceeded ${maxBytes} byte safety limit.`);
  }
  const reader = resp.body?.getReader();
  if (!reader) {
    const ab = await resp.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw new Error(`LLM response exceeded ${maxBytes} byte safety limit.`);
    }
    return Buffer.from(ab).toString("utf8");
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error(`LLM response exceeded ${maxBytes} byte safety limit.`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

/**
 * Create a built-in `fetch` completer for Ollama, OpenAI (or any OpenAI-compatible
 * endpoint such as vLLM / LM Studio / OpenRouter), Anthropic, or Gemini.
 *
 * API keys are read strictly from environment variables (never CLI args or URLs).
 */
export function createByoLlmCompleter(config: ByoLlmProviderConfig): DraftCompleter {
  const provider = config.provider;
  const model = (config.model?.trim() || DEFAULT_PROVIDER_MODELS[provider]).trim();
  const endpointUrl = validateDraftEndpointUrl(
    config.endpoint?.trim() || DEFAULT_PROVIDER_ENDPOINTS[provider],
  );
  const baseEndpoint = stripTrailing(endpointUrl.toString(), "/");
  const keyOptional =
    provider === "ollama" || (provider === "openai" && isLoopbackEndpointHost(endpointUrl.hostname));
  const timeoutMs = config.timeoutMs ?? DEFAULT_DRAFT_TIMEOUT_MS;
  const maxTokens = config.maxTokens ?? 4096;
  const env = config.env ?? process.env;
  const fetchFn = config.fetchImpl ?? fetch;

  const keyEnvName =
    config.apiKeyEnv?.trim() || DEFAULT_PROVIDER_API_KEY_ENV[provider] || null;
  const apiKey = keyEnvName ? env[keyEnvName]?.trim() || "" : "";

  if (!keyOptional && keyEnvName && !apiKey) {
    throw new Error(missingKeyMessage(provider, Boolean(config.apiKeyEnv?.trim())));
  }

  if (provider !== "ollama" && apiKey) {
    const host = endpointUrl.hostname.toLowerCase();
    const defaultHost = new URL(DEFAULT_PROVIDER_ENDPOINTS[provider]).hostname.toLowerCase();
    if (host !== defaultHost && !isLoopbackEndpointHost(host) && config.allowKeyToCustomEndpoint !== true) {
      throw new Error(
        `Refusing to send the ${provider} API key to custom endpoint host "${endpointUrl.hostname}". Pass --allow-key-to-custom-endpoint only if you trust that host.`,
      );
    }
  }

  const redactKey = (text: string): string =>
    apiKey ? text.replaceAll(apiKey, "[REDACTED]") : text;

  return async (messages) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      let url: string;
      let headers: Record<string, string> = { "Content-Type": "application/json" };
      let body: unknown;

      if (provider === "ollama") {
        url = `${baseEndpoint}/api/chat`;
        body = {
          model,
          messages,
          stream: false,
          format: "json",
          options: { temperature: 0.2 },
        };
      } else if (provider === "openai") {
        url = `${baseEndpoint}/chat/completions`;
        if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
        body = {
          model,
          messages,
          temperature: 0.2,
          max_tokens: maxTokens,
          response_format: { type: "json_object" },
        };
      } else if (provider === "anthropic") {
        url = `${baseEndpoint}/v1/messages`;
        headers = {
          "Content-Type": "application/json",
          "x-api-key": apiKey,
          "anthropic-version": "2023-06-01",
        };
        const system = messages
          .filter((m) => m.role === "system")
          .map((m) => m.content)
          .join("\n\n");
        const chatMsgs = messages
          .filter((m) => m.role !== "system")
          .map((m) => ({ role: m.role, content: m.content }));
        body = {
          model,
          system,
          messages: chatMsgs,
          max_tokens: maxTokens,
          temperature: 0.2,
        };
      } else {
        // Gemini: send API key strictly in `x-goog-api-key` header (never query param)
        const encodedModel = encodeURIComponent(model);
        url = `${baseEndpoint}/v1beta/models/${encodedModel}:generateContent`;
        headers["x-goog-api-key"] = apiKey;
        const systemText = messages
          .filter((m) => m.role === "system")
          .map((m) => m.content)
          .join("\n\n");
        const contents = messages
          .filter((m) => m.role !== "system")
          .map((m) => ({
            role: m.role === "assistant" ? "model" : "user",
            parts: [{ text: m.content }],
          }));
        body = {
          systemInstruction: systemText ? { parts: [{ text: systemText }] } : undefined,
          contents,
          generationConfig: {
            temperature: 0.2,
            maxOutputTokens: maxTokens,
            responseMimeType: "application/json",
          },
        };
      }

      const resp = await fetchFn(url, {
        method: "POST",
        redirect: "error",
        headers,
        body: JSON.stringify(body),
        signal: controller.signal,
      });

      const rawText = await readBoundedText(resp, MAX_DRAFT_RESPONSE_BYTES);
      if (!resp.ok) {
        const snippet = redactKey(rawText).replace(/\s+/g, " ").slice(0, 240);
        throw new Error(`Provider "${provider}" returned HTTP ${resp.status}: ${snippet}`);
      }

      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(rawText) as Record<string, unknown>;
      } catch {
        // The engine's message quotes the body, which could cut an echoed key in half.
        throw new Error(`Provider "${provider}" returned invalid JSON.`);
      }
      let content = "";

      if (provider === "ollama") {
        const msg = parsed.message as { content?: string } | undefined;
        content = typeof msg?.content === "string" ? msg.content : "";
      } else if (provider === "openai") {
        const choices = parsed.choices as Array<{ message?: { content?: string } }> | undefined;
        content = typeof choices?.[0]?.message?.content === "string"
          ? choices[0].message.content
          : "";
      } else if (provider === "anthropic") {
        const blocks = parsed.content as Array<{ type?: string; text?: string }> | undefined;
        content = (blocks ?? [])
          .filter((b) => b.type === "text" && typeof b.text === "string")
          .map((b) => b.text)
          .join("");
      } else {
        const candidates = parsed.candidates as
          | Array<{ content?: { parts?: Array<{ text?: string }> } }>
          | undefined;
        content = (candidates?.[0]?.content?.parts ?? [])
          .map((p) => (typeof p.text === "string" ? p.text : ""))
          .join("");
      }

      if (!content.trim()) {
        throw new Error(`Provider "${provider}" returned an empty completion.`);
      }
      return { content, model };
    } catch (err) {
      // fetch() quotes a header value it rejects, so transport errors can carry the key too.
      const message = err instanceof Error ? err.message : String(err);
      const safe = redactKey(message);
      throw safe === message ? err : new Error(safe);
    } finally {
      clearTimeout(timer);
    }
  };
}

function normalizeUnsignedCommunityDraft(
  rawObj: Record<string, unknown>,
  options: { packageId?: string; version?: string; modelLabel?: string },
): JfxPackage {
  const pkg = structuredClone(rawObj) as Record<string, unknown>;

  if (options.packageId?.trim()) {
    pkg.package_id = options.packageId.trim();
  }
  if (options.version?.trim()) {
    pkg.version = options.version.trim();
  }

  const meta =
    pkg.metadata && typeof pkg.metadata === "object" && !Array.isArray(pkg.metadata)
      ? { ...(pkg.metadata as Record<string, unknown>) }
      : {};
  meta.license = "CC-BY-SA-4.0";
  if (typeof meta.author !== "string" || !meta.author.trim()) {
    meta.author = "Community Contributor";
  }
  pkg.metadata = meta;

  const prov =
    pkg.provenance && typeof pkg.provenance === "object" && !Array.isArray(pkg.provenance)
      ? { ...(pkg.provenance as Record<string, unknown>) }
      : {};
  prov.generated_by = "pipeline";
  if (options.modelLabel?.trim()) {
    prov.model = options.modelLabel.trim();
  }
  pkg.provenance = prov;

  // Strip any hallucinated platform/vendor signatures; unsigned community draft only.
  const cleanSigs: Record<string, unknown> = {};
  pkg.signatures = cleanSigs;

  // Reject rsa-sha256 only during validation (do not silently rewrite if model set it).
  const typed = pkg as unknown as JfxPackage;
  cleanSigs.content_hash = computeContentHash(typed);
  return typed;
}

function validateRustParityAndDryRun(
  pkg: JfxPackage,
  requestedPlatforms: readonly DryRunPlatform[],
): { errors: string[]; platforms: DryRunPlatform[]; dryRunSummary: DraftDryRunSummary[] } {
  const errors: string[] = [];

  if (
    typeof pkg.package_id === "string" &&
    !PACKAGE_ID_RE.test(pkg.package_id)
  ) {
    errors.push(`package_id: "${pkg.package_id}" must be a valid reverse-DNS identifier.`);
  }
  if (typeof pkg.version === "string" && !SEMVER_RE.test(pkg.version)) {
    errors.push(`version: "${pkg.version}" must be valid semver (e.g. "1.0.0").`);
  }

  const val = validatePackage(pkg);
  if (!val.valid) {
    for (const e of val.errors) {
      errors.push(`${e.path ? `${e.path}: ` : ""}${e.message}`);
    }
  }

  // Rust validator.rs parity: rollback.steps MUST be non-empty for ALL packages
  if (!Array.isArray(pkg.rollback?.steps) || pkg.rollback.steps.length === 0) {
    errors.push(
      "rollback.steps: must be a non-empty array (Rust jfx-validate parity — include restorative steps or a LOG step).",
    );
  }

  // Verifier parity: only ed25519 signature_format is allowed
  const topFmt = (pkg as unknown as Record<string, unknown>).signature_format;
  if (topFmt !== undefined && topFmt !== null && topFmt !== "ed25519") {
    errors.push(`signature_format: unsupported value "${String(topFmt)}" (only "ed25519" is allowed).`);
  }

  const rawPlats = pkg.metadata?.platform;
  const validSet = new Set<DryRunPlatform>(["windows", "macos", "linux"]);
  const resolvedPlats: DryRunPlatform[] = [];
  if (Array.isArray(rawPlats) && rawPlats.length > 0) {
    for (const p of rawPlats) {
      if (typeof p === "string") {
        const lower = p.toLowerCase();
        if (lower === "all" || lower === "any") {
          resolvedPlats.splice(0, resolvedPlats.length, "windows", "macos", "linux");
          break;
        }
        if (validSet.has(lower as DryRunPlatform) && !resolvedPlats.includes(lower as DryRunPlatform)) {
          resolvedPlats.push(lower as DryRunPlatform);
        }
      }
    }
  }
  const platforms: DryRunPlatform[] =
    resolvedPlats.length > 0
      ? resolvedPlats
      : requestedPlatforms.length > 0
        ? [...requestedPlatforms]
        : ["windows"];

  if (Array.isArray(rawPlats) && rawPlats.length > 0) {
    const missing = requestedPlatforms.filter((p) => !resolvedPlats.includes(p));
    if (missing.length > 0) {
      errors.push(
        `metadata.platform: draft must cover the requested platform(s) ${missing.join(", ")} (declared: ${resolvedPlats.join(", ") || "none valid"}).`,
      );
    }
  } else if (requestedPlatforms.length > 0) {
    errors.push(
      `metadata.platform: must be declared and include the requested platform(s) ${requestedPlatforms.join(", ")}.`,
    );
  }

  const dryRunSummary: DraftDryRunSummary[] = [];
  for (const plat of platforms) {
    const dr = dryRunPackage(pkg, plat);
    if (!dr.valid) {
      for (const err of dr.validation_errors) {
        const formatted = `[dry-run:${plat}] ${err}`;
        if (!errors.includes(formatted)) errors.push(formatted);
      }
    } else {
      dryRunSummary.push({
        platform: plat,
        step_count: dr.plan.length,
        risk_score: dr.risk_score,
        estimated_time_seconds: dr.estimated_time_seconds,
      });
    }
  }

  return { errors, platforms, dryRunSummary };
}

/**
 * Draft, harden, validate, and dry-run an unsigned JFX 1.0 community package
 * using a contributor-supplied LLM completer with bounded self-repair retries.
 */
export async function draftJfxWithLlm(options: DraftJfxOptions): Promise<DraftJfxResult> {
  if (Number.isNaN(options.maxRetries)) {
    throw new Error("maxRetries must be a number.");
  }
  const maxRetries = Math.max(
    0,
    Math.min(MAX_DRAFT_RETRIES, Math.floor(options.maxRetries ?? DEFAULT_DRAFT_MAX_RETRIES)),
  );
  const { system, user } = buildDraftPrompts({
    symptom: options.symptom,
    platforms: options.platforms,
    packageId: options.packageId,
    version: options.version,
  });

  const messages: DraftChatMessage[] = [
    { role: "system", content: system },
    { role: "user", content: user },
  ];

  let lastErrors: string[] = [];
  let attempts = 0;

  for (let i = 0; i <= maxRetries; i += 1) {
    attempts = i + 1;
    let completionText: string;
    let usedModel = options.modelLabel;
    try {
      const res = await options.complete(messages);
      completionText = res.content;
      if (res.model) usedModel = res.model;
    } catch (err) {
      lastErrors = [err instanceof Error ? err.message : String(err)];
      return {
        ok: false,
        attempts,
        platforms: [...options.platforms],
        dryRunSummary: [],
        errors: lastErrors,
      };
    }

    const extracted = extractJsonObject(completionText);
    let parsed: Record<string, unknown> | null = null;
    try {
      assertSafeJcsJsonText(extracted);
      const val = JSON.parse(extracted) as unknown;
      if (!val || typeof val !== "object" || Array.isArray(val)) {
        lastErrors = ["Root JSON value must be an object."];
      } else {
        parsed = val as Record<string, unknown>;
      }
    } catch (err) {
      lastErrors = [`Invalid JSON: ${err instanceof Error ? err.message : String(err)}`];
    }

    if (parsed) {
      let pkg: JfxPackage | null = null;
      try {
        pkg = normalizeUnsignedCommunityDraft(parsed, {
          packageId: options.packageId,
          version: options.version,
          modelLabel: usedModel,
        });
      } catch (err) {
        lastErrors = [`Canonical hash failed: ${err instanceof Error ? err.message : String(err)}`];
      }

      if (pkg) {
        const check = validateRustParityAndDryRun(pkg, options.platforms);
        if (check.errors.length === 0) {
          return {
            ok: true,
            attempts,
            package: pkg,
            jsonText: `${JSON.stringify(pkg, null, 2)}\n`,
            platforms: check.platforms,
            dryRunSummary: check.dryRunSummary,
            errors: [],
          };
        }
        lastErrors = check.errors;
      }
    }

    if (i < maxRetries) {
      messages.push({ role: "assistant", content: completionText });
      messages.push({
        role: "user",
        content: [
          "Your previous draft failed JFX 1.0 validation / dry-run:",
          ...lastErrors.slice(0, 12).map((e) => `- ${e}`),
          "",
          "Fix EVERY error above and return ONLY the corrected JSON object.",
        ].join("\n"),
      });
    }
  }

  return {
    ok: false,
    attempts,
    platforms: [...options.platforms],
    dryRunSummary: [],
    errors: lastErrors,
  };
}
