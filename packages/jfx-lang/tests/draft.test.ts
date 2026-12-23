import { describe, it, expect, afterEach } from "vitest";
import { createServer, type Server } from "node:http";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildDraftPrompts,
  createByoLlmCompleter,
  draftJfxWithLlm,
  extractJsonObject,
  validateDraftEndpointUrl,
  computeContentHash,
} from "../src/index.js";
import { runCli } from "../src/cli.js";

function makeValidDraftJson(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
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
    // Intentionally supply bogus signatures to verify stripping
    signatures: {
      platform: "deadbeef",
      vendor: "cafebabe",
      content_hash: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    },
    ...overrides,
  });
}

const tempDirs: string[] = [];
const servers: Server[] = [];

afterEach(async () => {
  for (const s of servers.splice(0)) {
    await new Promise<void>((res, rej) => s.close((err) => (err ? rej(err) : res())));
  }
  for (const d of tempDirs.splice(0)) {
    rmSync(d, { recursive: true, force: true });
  }
});

describe("BYO-LLM fix-drafting engine (OSS-2 / jfx draft)", () => {
  it("validates endpoint URLs fail-closed against SSRF, metadata IPs, creds, and non-loopback HTTP", () => {
    expect(validateDraftEndpointUrl("http://127.0.0.1:11434").hostname).toBe("127.0.0.1");
    expect(validateDraftEndpointUrl("http://localhost:11434").hostname).toBe("localhost");
    expect(validateDraftEndpointUrl("https://api.openai.com/v1").protocol).toBe("https:");

    expect(() => validateDraftEndpointUrl("http://api.openai.com/v1")).toThrow(/https/i);
    expect(() => validateDraftEndpointUrl("https://user:pass@api.openai.com/v1")).toThrow(/credential/i);
    expect(() => validateDraftEndpointUrl("http://169.254.169.254/latest/meta-data")).toThrow(/SSRF/i);
    expect(() => validateDraftEndpointUrl("https://metadata.google.internal/computeMetadata")).toThrow(/SSRF/i);
    expect(() => validateDraftEndpointUrl("https://[fe80::1]/v1")).toThrow(/SSRF/i);
    expect(() => validateDraftEndpointUrl("https://[fd00:ec2::254]/v1")).toThrow(/SSRF/i);
    expect(() => validateDraftEndpointUrl("https://[::ffff:169.254.169.254]/v1")).toThrow(/SSRF/i);
    expect(() => validateDraftEndpointUrl("https://[::ffff:a9fe:a9fe]/v1")).toThrow(/SSRF/i);
    expect(() => validateDraftEndpointUrl("https://[::ffff:fe80:1]/v1")).not.toThrow();
  });

  it("builds strict prompts embedding live 52-op vocabulary and strips fences", () => {
    const { system, user } = buildDraftPrompts({
      symptom: "Print spooler hangs",
      platforms: ["windows"],
      packageId: "com.community.spooler-fix",
      version: "1.2.0",
    });
    expect(system).toContain("FLUSH_DNS");
    expect(system).toContain("RESTART_SERVICE");
    expect(system).toContain("CC-BY-SA-4.0");
    expect(user).toContain("Print spooler hangs");
    expect(user).toContain("com.community.spooler-fix");

    expect(extractJsonObject("```json\n{\"a\":1}\n```")).toBe('{"a":1}');
    expect(extractJsonObject("Here is your JSON: {\"a\":2} done.")).toBe('{"a":2}');
  });

  it("strips forged signatures, stamps CC-BY-SA-4.0 + provenance + canonical content_hash", async () => {
    const res = await draftJfxWithLlm({
      symptom: "Check OS version",
      platforms: ["windows", "macos", "linux"],
      packageId: "com.community.os-check",
      modelLabel: "qwen2.5-coder:14b",
      complete: async () => ({ content: makeValidDraftJson() }),
    });

    expect(res.ok).toBe(true);
    expect(res.attempts).toBe(1);
    expect(res.package?.package_id).toBe("com.community.os-check");
    expect(res.package?.metadata.license).toBe("CC-BY-SA-4.0");
    expect(res.package?.provenance).toEqual({
      generated_by: "pipeline",
      model: "qwen2.5-coder:14b",
    });
    expect(res.package?.signatures?.platform).toBeUndefined();
    expect(res.package?.signatures?.vendor).toBeUndefined();
    expect(res.package?.signatures?.content_hash).toBe(computeContentHash(res.package!));
    expect(res.dryRunSummary.length).toBe(3);
  });

  it("retries with validation feedback when attempt 1 fails (empty rollback / bad op)", async () => {
    let calls = 0;
    const seenMessages: string[] = [];
    const res = await draftJfxWithLlm({
      symptom: "OS check",
      platforms: ["windows"],
      maxRetries: 2,
      complete: async (messages) => {
        calls += 1;
        seenMessages.push(messages[messages.length - 1].content);
        if (calls === 1) {
          return {
            content: makeValidDraftJson({ rollback: { steps: [] } }),
          };
        }
        return { content: makeValidDraftJson() };
      },
    });

    expect(res.ok).toBe(true);
    expect(res.attempts).toBe(2);
    expect(seenMessages[1]).toContain("rollback.steps");
  });

  it("fails closed when retries are exhausted", async () => {
    const res = await draftJfxWithLlm({
      symptom: "Bad draft",
      platforms: ["windows"],
      maxRetries: 1,
      complete: async () => ({
        content: makeValidDraftJson({ rollback: { steps: [] } }),
      }),
    });

    expect(res.ok).toBe(false);
    expect(res.attempts).toBe(2);
    expect(res.errors.some((e) => e.includes("rollback.steps"))).toBe(true);
  });

  it("calls mock Ollama and OpenAI HTTP servers with expected headers and parses JSON", async () => {
    let sawAuth = "";
    const srv = createServer((req, res) => {
      sawAuth = String(req.headers.authorization ?? "");
      let body = "";
      req.on("data", (chunk) => {
        body += chunk;
      });
      req.on("end", () => {
        if (req.url === "/api/chat") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ message: { content: makeValidDraftJson() } }));
          return;
        }
        if (req.url === "/v1/chat/completions") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              choices: [{ message: { content: makeValidDraftJson() } }],
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end(body);
      });
    });
    servers.push(srv);
    await new Promise<void>((res) => srv.listen(0, "127.0.0.1", res));
    const addr = srv.address();
    if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
    const base = `http://127.0.0.1:${addr.port}`;

    const ollama = createByoLlmCompleter({
      provider: "ollama",
      endpoint: base,
      model: "llama3.2",
    });
    const oRes = await ollama([{ role: "user", content: "hi" }]);
    expect(JSON.parse(oRes.content).jfx_version).toBe("1.0");

    const openai = createByoLlmCompleter({
      provider: "openai",
      endpoint: `${base}/v1`,
      model: "gpt-4.1-mini",
      env: { OPENAI_API_KEY: "test-key-123" },
    });
    const aRes = await openai([{ role: "user", content: "hi" }]);
    expect(JSON.parse(aRes.content).jfx_version).toBe("1.0");
    expect(sawAuth).toBe("Bearer test-key-123");

    // Missing API key fails closed
    expect(() =>
      createByoLlmCompleter({ provider: "anthropic", env: {} }),
    ).toThrow(/ANTHROPIC_API_KEY/);

    // A custom variable name is never echoed back into output
    expect(() =>
      createByoLlmCompleter({ provider: "openai", apiKeyEnv: "MY_SECRET_NAME_XYZ", env: {} }),
    ).toThrow(/named by --api-key-env/);
    try {
      createByoLlmCompleter({ provider: "openai", apiKeyEnv: "MY_SECRET_NAME_XYZ", env: {} });
    } catch (e) {
      expect(String((e as Error).message)).not.toContain("MY_SECRET_NAME_XYZ");
    }
  });

  it("extracts fenced JSON in linear time on hostile model output", () => {
    expect(extractJsonObject("```JSON\n{\"a\":3}\n```")).toBe('{"a":3}');
    expect(extractJsonObject("```\n{\"a\":4}```")).toBe('{"a":4}');
    expect(extractJsonObject("text ```json {\"a\":5} ``` tail")).toBe('{"a":5}');
    const hostile = "```" + " \n".repeat(200_000) + "{";
    const started = Date.now();
    extractJsonObject(hostile);
    expect(Date.now() - started).toBeLessThan(500);
  });

  it("supports CLI --print-prompt with zero network and refuses symlink --out", async () => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runCli(
      [
        "draft",
        "--symptom",
        "DNS cache stale",
        "--platform",
        "windows",
        "--id",
        "com.community.dns-stale",
        "--print-prompt",
      ],
      { stdout: (l) => out.push(l), stderr: (l) => err.push(l) },
    );
    expect(code).toBe(0);
    expect(err).toEqual([]);
    const combined = out.join("\n");
    expect(combined).toContain("FLUSH_DNS");
    expect(combined).toContain("com.community.dns-stale");

    // Symlink --out target fails closed
    const dir = mkdtempSync(join(tmpdir(), "jfx-draft-sym-"));
    tempDirs.push(dir);
    const target = join(dir, "target.txt");
    const link = join(dir, "link.jfx");
    writeFileSync(target, "keep-me", "utf8");
    symlinkSync(target, link);

    const err2: string[] = [];
    const code2 = await runCli(
      ["draft", "--symptom", "DNS stale", "--out", link, "--provider", "ollama"],
      { stdout: () => {}, stderr: (l) => err2.push(l) },
    );
    expect(code2).toBe(1);
    expect(err2.join("\n")).toMatch(/symlink/i);
    expect(readFileSync(target, "utf8")).toBe("keep-me");
  });

  it("refuses to send an API key to a non-default endpoint host unless explicitly allowed", () => {
    const env = { OPENAI_API_KEY: "test-key" };
    expect(() =>
      createByoLlmCompleter({ provider: "openai", endpoint: "https://evil.example.com/v1", env }),
    ).toThrow(/Refusing to send/);
    expect(() =>
      createByoLlmCompleter({ provider: "openai", endpoint: "https://evil.example.com/v1", env, allowKeyToCustomEndpoint: true }),
    ).not.toThrow();
    expect(() => createByoLlmCompleter({ provider: "openai", env })).not.toThrow();
    expect(() => createByoLlmCompleter({ provider: "openai", endpoint: "http://127.0.0.1:4000/v1", env })).not.toThrow();
  });
});
