import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  loadFixtureCatalog,
  loadFixtureCatalogWithReport,
} from "../src/fixture-catalog.js";
import type { JfxPackage } from "@justfixit/shared-types";

function makeValidPackage(id: string): JfxPackage {
  return {
    jfx_version: "1.0",
    package_id: id,
    version: "1.0.0",
    metadata: {
      name: "Test Fix",
      description: "A test repair package",
      author: "Test Author",
      platform: ["windows"],
      category: "software-repair",
      risk_level: "low",
      estimated_time_minutes: 5,
      requires_reboot: false,
      tags: ["test"],
    },
    signatures: { content_hash: "abc123" },
    diagnostics: { detection_rules: ["CHECK_SERVICE status Spooler"], applies_when: "ALL" },
    prerequisites: ["CHECK_DISK space C: 1"],
    execution: { steps: [{ op: "CHECK_SERVICE status Spooler" }] as JfxPackage["execution"]["steps"] },
  } as JfxPackage;
}

describe("fixture-catalog failure reporting (VAL-06)", () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "jfx-fixtures-"));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it("loads valid fixtures and surfaces malformed ones in a failure report", () => {
    writeFileSync(join(dir, "good.json"), JSON.stringify(makeValidPackage("com.vendor.good")));
    writeFileSync(join(dir, "bad-json.json"), "{ this is not valid json ");
    writeFileSync(join(dir, "bad-shape.json"), JSON.stringify({ package_id: "com.vendor.broken" }));

    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    const { catalog, failures } = loadFixtureCatalogWithReport(dir);

    // (a) valid ones still load
    expect(catalog.map((c) => c.package_id)).toEqual(["com.vendor.good"]);

    // (b) failures are surfaced with file + reason + error
    expect(failures).toHaveLength(2);
    const byFile = Object.fromEntries(failures.map((f) => [f.file, f]));
    expect(byFile["bad-json.json"].reason).toBe("parse");
    expect(byFile["bad-shape.json"].reason).toBe("schema");
    for (const f of failures) {
      expect(typeof f.error).toBe("string");
      expect(f.error.length).toBeGreaterThan(0);
    }

    // failures are logged (not silently swallowed)
    expect(errorSpy).toHaveBeenCalled();
    errorSpy.mockRestore();
  });

  it("loadFixtureCatalog stays backward-compatible (returns FixtureSummary[])", () => {
    writeFileSync(join(dir, "good.json"), JSON.stringify(makeValidPackage("com.vendor.good")));
    writeFileSync(join(dir, "bad.json"), "not json");
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    const catalog = loadFixtureCatalog(dir);

    expect(Array.isArray(catalog)).toBe(true);
    expect(catalog.map((c) => c.package_id)).toEqual(["com.vendor.good"]);
    expect(errorSpy).toHaveBeenCalled(); // failure still logged even in array path
    errorSpy.mockRestore();
  });

  it("reports unreadable directory as a directory-level failure", () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const { catalog, failures } = loadFixtureCatalogWithReport(join(dir, "does-not-exist"));
    expect(catalog).toEqual([]);
    expect(failures).toHaveLength(1);
    expect(failures[0].reason).toBe("directory");
    expect(errorSpy).toHaveBeenCalled();
    errorSpy.mockRestore();
  });
});
