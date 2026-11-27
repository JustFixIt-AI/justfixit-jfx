import { describe, it, expect } from "vitest";
import { createHash, createSign, generateKeyPairSync } from "node:crypto";
import { verifyVendorNativeSignature } from "../src/vendor-formats.js";

// Generate a test RSA keypair
const { publicKey, privateKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

function signData(data: string, key: string): string {
  const signer = createSign("SHA256");
  signer.update(data);
  return signer.sign(key, "base64");
}

describe("Vendor native signatures", () => {
  const digest = createHash("sha256").update("test-artifact").digest("hex");

  describe("Authenticode", () => {
    it("verifies a valid Authenticode signature", async () => {
      const signature = signData(digest, privateKey);
      const result = await verifyVendorNativeSignature({
        format: "authenticode",
        signature,
        certificate: publicKey,
        artifactDigest: digest,
      });
      expect(result.valid).toBe(true);
      expect(result.format).toBe("authenticode");
    });

    it("rejects without certificate", async () => {
      const result = await verifyVendorNativeSignature({
        format: "authenticode",
        signature: "invalid",
        artifactDigest: digest,
      });
      expect(result.valid).toBe(false);
      expect(result.error).toContain("certificate");
    });

    it("rejects tampered signature", async () => {
      const result = await verifyVendorNativeSignature({
        format: "authenticode",
        signature: "dGFtcGVyZWQ=",
        certificate: publicKey,
        artifactDigest: digest,
      });
      expect(result.valid).toBe(false);
    });
  });

  describe("Apple notarization", () => {
    it("verifies a valid Apple signature", async () => {
      const signature = signData(digest, privateKey);
      const result = await verifyVendorNativeSignature({
        format: "apple-notarization",
        signature,
        certificate: publicKey,
        artifactDigest: digest,
      });
      expect(result.valid).toBe(true);
      expect(result.format).toBe("apple-notarization");
    });
  });

  describe("GPG", () => {
    it("verifies a valid GPG signature", async () => {
      const signature = signData(digest, privateKey);
      const result = await verifyVendorNativeSignature({
        format: "gpg",
        signature,
        publicKey,
        artifactDigest: digest,
      });
      expect(result.valid).toBe(true);
      expect(result.format).toBe("gpg");
    });

    it("rejects without public key", async () => {
      const result = await verifyVendorNativeSignature({
        format: "gpg",
        signature: "invalid",
        artifactDigest: digest,
      });
      expect(result.valid).toBe(false);
      expect(result.error).toContain("public key");
    });
  });

  describe("Sigstore passthrough", () => {
    it("redirects to sigstore module", async () => {
      const result = await verifyVendorNativeSignature({
        format: "sigstore",
        signature: "any",
        artifactDigest: digest,
      });
      expect(result.valid).toBe(false);
      expect(result.error).toContain("signPackage/verifyPackage");
    });
  });
});
