import { describe, it, expect } from "vitest";
import { createSign, generateKeyPairSync } from "node:crypto";
import { verifyPlatformCoSignature, loadKmsConfig } from "../src/platform-cosign.js";
import { computePackageDigest } from "../src/sigstore.js";
import type { JfxPackage } from "@justfixit/shared-types";

const SAMPLE_PACKAGE: JfxPackage = {
  jfx_version: "1.0",
  package_id: "com.test.cosign",
  version: "1.0.0",
  metadata: {
    name: "CoSign Test",
    description: "Testing platform co-signing",
    author: "test@example.com",
    platform: ["windows"],
    category: "software-repair",
    risk_level: "low",
    estimated_time_minutes: 1,
    requires_reboot: false,
    tags: ["test"],
  },
  signatures: { content_hash: "" },
  diagnostics: { detection_rules: [], applies_when: "ALL" },
  prerequisites: [],
  execution: { pre_flight: [], steps: [], post_flight: [] },
  rollback: { steps: [] },
  verification: { success_criteria: [], timeout_minutes: 5 },
};

// Generate test EC P-256 keypair (matches Cloud KMS ec-sign-p256-sha256)
const { publicKey, privateKey } = generateKeyPairSync("ec", {
  namedCurve: "P-256",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

describe("Platform co-signing", () => {
  it("verifies a valid co-signature", async () => {
    const digest = computePackageDigest(SAMPLE_PACKAGE);
    const signer = createSign("SHA256");
    signer.update(digest);
    const signature = signer.sign(privateKey, "base64");

    const valid = await verifyPlatformCoSignature(SAMPLE_PACKAGE, signature, publicKey);
    expect(valid).toBe(true);
  });

  it("rejects a tampered co-signature", async () => {
    const valid = await verifyPlatformCoSignature(
      SAMPLE_PACKAGE,
      "dGFtcGVyZWQ=",
      publicKey,
    );
    expect(valid).toBe(false);
  });

  it("rejects with wrong public key", async () => {
    const { publicKey: otherKey } = generateKeyPairSync("ec", {
      namedCurve: "P-256",
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    const digest = computePackageDigest(SAMPLE_PACKAGE);
    const signer = createSign("SHA256");
    signer.update(digest);
    const signature = signer.sign(privateKey, "base64");

    const valid = await verifyPlatformCoSignature(SAMPLE_PACKAGE, signature, otherKey);
    expect(valid).toBe(false);
  });

  describe("loadKmsConfig", () => {
    it("loads defaults when env vars not set", () => {
      const config = loadKmsConfig();
      expect(config.keyring).toBe("justfixit-signing");
      expect(config.key).toBe("platform-cosign");
      expect(config.location).toBe("us-central1");
    });
  });
});
