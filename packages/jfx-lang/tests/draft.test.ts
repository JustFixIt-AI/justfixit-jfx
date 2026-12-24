import { describe, it, expect, afterEach } from "vitest";
import { createServer, type Server } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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

    for (const url of ["https://x.example/?", "https://x.example/v1?", "https://x.example/#", "https://x.example/v1?a=b"]) {
      expect(() => validateDraftEndpointUrl(url), url).toThrow(/query string or fragment/);
    }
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

  it("supports CLI --print-prompt with zero network", async () => {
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
  });

  it.skipIf(process.platform === "win32")("refuses a symlink --out and leaves its target untouched", async () => {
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

  it("SSRF table: rejects IPv4-mapped IPv6, trailing-dot metadata hosts, query strings and fragments", () => {
    for (const bad of [
      "https://[::ffff:169.254.169.254]/v1",
      "https://[::ffff:a9fe:a9fe]/v1",
      "https://metadata.google.internal./computeMetadata",
      "https://169.254.169.254./latest",
      "https://api.openai.com/v1?x=1",
      "https://api.openai.com/v1#frag",
      "http://[::ffff:7f00:1]/v1",
    ]) {
      expect(() => validateDraftEndpointUrl(bad), bad).toThrow();
    }
    expect(validateDraftEndpointUrl("https://api.openai.com/v1").hostname).toBe("api.openai.com");
  });

  it("does not echo raw endpoint URLs in validation errors", () => {
    expect(() => validateDraftEndpointUrl("http://example.com/secret-path")).toThrow(/^(?!.*secret-path)/s);
  });

  it("local OpenAI-compatible loopback endpoints do not require an API key", () => {
    expect(() =>
      createByoLlmCompleter({ provider: "openai", endpoint: "http://127.0.0.1:8000/v1", env: {} }),
    ).not.toThrow();
    expect(() => createByoLlmCompleter({ provider: "openai", env: {} })).toThrow(/OPENAI_API_KEY/);
  });

  it("enforces requested platforms instead of trusting the LLM's metadata.platform", async () => {
    const linuxOnly = makeValidDraftJson({
      metadata: {
        name: "Check OS Version",
        description: "Reads the local OS version for diagnostics.",
        author: "Contributor",
        platform: ["linux"],
        category: "other",
        risk_level: "low",
        estimated_time_minutes: 1,
        requires_reboot: false,
        tags: ["diagnostics"],
      },
    });
    const res = await draftJfxWithLlm({
      symptom: "x",
      platforms: ["windows"],
      maxRetries: 0,
      complete: async () => ({ content: linuxOnly }),
    });
    expect(res.ok).toBe(false);
    expect(res.errors.join(";")).toMatch(/requested platform/);
  });

  async function startMockOllama(): Promise<string> {
    const srv = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ message: { content: makeValidDraftJson() } }));
      });
    });
    servers.push(srv);
    await new Promise<void>((res) => srv.listen(0, "127.0.0.1", res));
    const addr = srv.address();
    if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
    return `http://127.0.0.1:${addr.port}`;
  }

  it("--out-dir refuses a pre-planted symlinked package_id directory and never writes outside", async () => {
    const base = await startMockOllama();
    const dir = mkdtempSync(join(tmpdir(), "jfx-draft-outdir-"));
    tempDirs.push(dir);
    const outRoot = join(dir, "out");
    const outside = join(dir, "outside");
    mkdirSync(outRoot);
    mkdirSync(outside);
    symlinkSync(outside, join(outRoot, "com.community.os-version-check"), process.platform === "win32" ? "junction" : "dir");

    const err: string[] = [];
    const code = await runCli(
      ["draft", "--symptom", "x", "--provider", "ollama", "--endpoint", base, "--platform", "windows", "--out-dir", outRoot],
      { stdout: () => {}, stderr: (l) => err.push(l) },
    );
    expect(code).toBe(1);
    expect(err.join("\n")).toMatch(/symlink/i);
    expect(existsSync(join(outside, "1.0.0.jfx"))).toBe(false);
  });

  it("--out-dir refuses to overwrite an existing target and rejects malformed numeric flags", async () => {
    const base = await startMockOllama();
    const dir = mkdtempSync(join(tmpdir(), "jfx-draft-outdir2-"));
    tempDirs.push(dir);
    const args = ["draft", "--symptom", "x", "--provider", "ollama", "--endpoint", base, "--platform", "windows", "--out-dir", dir];
    expect(await runCli(args, { stdout: () => {}, stderr: () => {} })).toBe(0);
    const err: string[] = [];
    expect(await runCli(args, { stdout: () => {}, stderr: (l) => err.push(l) })).toBe(1);
    expect(err.join("\n")).toMatch(/overwrite/i);

    for (const bad of [["--timeout-ms", "5000abc"], ["--timeout-ms", "99999999999"], ["--max-retries", "2x"]]) {
      const e: string[] = [];
      expect(await runCli([...args, ...bad], { stdout: () => {}, stderr: (l) => e.push(l) })).toBe(1);
      expect(e.join("\n")).toMatch(/must be an integer/);
    }
  });

  it("never attaches an API key to a custom non-loopback host without --allow-key-to-custom-endpoint", async () => {
    let calls = 0;
    const fetchImpl = (async () => {
      calls += 1;
      return new Response("{}");
    }) as unknown as typeof fetch;

    // default env fallback (OPENAI_API_KEY) + custom host
    expect(() =>
      createByoLlmCompleter({
        provider: "openai",
        endpoint: "https://llm.example.org/v1",
        env: { OPENAI_API_KEY: "sk-test-aaaaaaaaaaaa" },
        fetchImpl,
      }),
    ).toThrow(/allow-key-to-custom-endpoint/);
    // explicit --api-key-env + custom host
    expect(() =>
      createByoLlmCompleter({
        provider: "anthropic",
        endpoint: "https://proxy.example.org",
        apiKeyEnv: "MY_KEY",
        env: { MY_KEY: "sk-test-bbbbbbbbbbbb" },
        fetchImpl,
      }),
    ).toThrow(/allow-key-to-custom-endpoint/);
    expect(calls).toBe(0);

    // explicit opt-in, default host, and loopback all work
    const sent: string[] = [];
    const spy = (async (_u: unknown, init?: RequestInit) => {
      sent.push(String((init?.headers as Record<string, string>)?.Authorization ?? ""));
      return new Response(JSON.stringify({ choices: [{ message: { content: "{}" } }] }));
    }) as unknown as typeof fetch;
    const allowed = createByoLlmCompleter({
      provider: "openai",
      endpoint: "https://llm.example.org/v1",
      allowKeyToCustomEndpoint: true,
      env: { OPENAI_API_KEY: "sk-test-aaaaaaaaaaaa" },
      fetchImpl: spy,
    });
    await allowed([{ role: "user", content: "hi" }]);
    expect(sent).toEqual(["Bearer sk-test-aaaaaaaaaaaa"]);
    expect(() =>
      createByoLlmCompleter({ provider: "openai", env: { OPENAI_API_KEY: "sk-test-aaaaaaaaaaaa" }, fetchImpl }),
    ).not.toThrow();
    expect(() =>
      createByoLlmCompleter({
        provider: "openai",
        endpoint: "http://127.0.0.1:8000/v1",
        env: { OPENAI_API_KEY: "sk-test-aaaaaaaaaaaa" },
        fetchImpl,
      }),
    ).not.toThrow();
  });

  it("CLI refuses a key-bearing custom endpoint without the flag before any network call", async () => {
    const err: string[] = [];
    const code = await runCli(
      ["draft", "--symptom", "x", "--provider", "openai", "--endpoint", "https://llm.example.org/v1", "--platform", "windows"],
      { stdout: () => {}, stderr: (l) => err.push(l), env: { OPENAI_API_KEY: "sk-test-aaaaaaaaaaaa" } },
    );
    expect(code).toBe(1);
    expect(err.join("\n")).toMatch(/allow-key-to-custom-endpoint/);
  });
});

describe("draft provider error handling", () => {
  const KEY = "sk-test-cccccccccccc";
  const completer = (fetchImpl: unknown) =>
    createByoLlmCompleter({
      provider: "openai",
      env: { OPENAI_API_KEY: KEY },
      fetchImpl: fetchImpl as typeof fetch,
    });
  const failure = async (fetchImpl: unknown): Promise<string> => {
    try {
      await completer(fetchImpl)([{ role: "user", content: "hi" }]);
    } catch (err) {
      return (err as Error).message;
    }
    throw new Error("expected the completer to fail");
  };

  it("redacts the API key from an HTTP error body, also across the 240 character cut", async () => {
    const plain = await failure(async () => new Response(`Incorrect API key: ${KEY}`, { status: 401 }));
    expect(plain).toContain("HTTP 401: Incorrect API key: [REDACTED]");
    const cut = await failure(async () => new Response(`${"x".repeat(230)}${KEY}`, { status: 401 }));
    expect(cut).not.toContain("sk-test");
  });

  it("does not quote the key from a malformed body or a transport error", async () => {
    const malformed = await failure(async () => new Response(KEY));
    expect(malformed).toBe('Provider "openai" returned invalid JSON.');
    const transport = await failure(async () => {
      throw new TypeError(`Headers.append: "Bearer ${KEY}" is an invalid header value.`);
    });
    expect(transport).toContain("Bearer [REDACTED]");
  });

  it("cancels the body when content-length is over the cap", async () => {
    let cancelled = false;
    const body = new ReadableStream({ cancel: () => { cancelled = true; } });
    const message = await failure(
      async () => new Response(body, { headers: { "content-length": String(1024 * 1024) } }),
    );
    expect(message).toMatch(/byte safety limit/);
    expect(cancelled).toBe(true);
  });

  it("rejects a NaN maxRetries", async () => {
    await expect(
      draftJfxWithLlm({
        symptom: "x",
        platforms: ["windows"],
        maxRetries: Number.NaN,
        complete: async () => ({ content: makeValidDraftJson() }),
      }),
    ).rejects.toThrow(/maxRetries/);
  });
});
