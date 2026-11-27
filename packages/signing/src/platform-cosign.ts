/**
 * Platform co-signing via GCP Cloud KMS.
 *
 * After automated review (sandbox testing, static analysis), the platform
 * adds its own signature using a Cloud KMS-managed key. This provides
 * a second layer of trust: vendor signed + platform approved.
 */

import { createHash } from "node:crypto";
import type { JfxPackage } from "@justfixit/shared-types";
import { computePackageDigest } from "./sigstore.js";

export interface PlatformCoSignResult {
  success: boolean;
  signature?: string;
  keyVersion?: string;
  timestamp?: number;
  error?: string;
}

export interface KmsConfig {
  projectId: string;
  location: string;
  keyring: string;
  key: string;
  keyVersion: string;
}

/**
 * Load KMS config from environment variables.
 */
export function loadKmsConfig(): KmsConfig {
  return {
    projectId: process.env.GCP_PROJECT_ID || "",
    location: process.env.KMS_LOCATION || "us-central1",
    keyring: process.env.KMS_KEYRING || "justfixit-signing",
    key: process.env.KMS_KEY || "platform-cosign",
    keyVersion: process.env.KMS_KEY_VERSION || "1",
  };
}

/**
 * Co-sign a JFX package using the platform's Cloud KMS key.
 *
 * This is called after:
 *   1. Vendor/community Sigstore signature is verified
 *   2. Package passes sandbox testing
 *   3. Package passes static analysis checks
 */
export async function platformCoSign(
  pkg: JfxPackage,
  kmsConfig?: KmsConfig,
): Promise<PlatformCoSignResult> {
  const config = kmsConfig || loadKmsConfig();

  if (!config.projectId) {
    return {
      success: false,
      error: "GCP_PROJECT_ID not configured",
    };
  }

  const digest = computePackageDigest(pkg);
  const digestBuffer = Buffer.from(
    createHash("sha256").update(digest).digest(),
  );

  try {
    const { KeyManagementServiceClient } = await import("@google-cloud/kms");
    const client = new KeyManagementServiceClient();

    const keyVersionName = client.cryptoKeyVersionPath(
      config.projectId,
      config.location,
      config.keyring,
      config.key,
      config.keyVersion,
    );

    const [signResponse] = await client.asymmetricSign({
      name: keyVersionName,
      digest: {
        sha256: digestBuffer,
      },
    });

    if (!signResponse.signature) {
      return {
        success: false,
        error: "KMS returned empty signature",
      };
    }

    const signatureBase64 = Buffer.from(signResponse.signature).toString("base64");

    return {
      success: true,
      signature: signatureBase64,
      keyVersion: config.keyVersion,
      timestamp: Math.floor(Date.now() / 1000),
    };
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : "Platform co-signing failed",
    };
  }
}

/**
 * Verify a platform co-signature against a JFX package.
 *
 * Uses the platform's public key (distributed via TUF root metadata)
 * to verify the signature without needing Cloud KMS access.
 */
export async function verifyPlatformCoSignature(
  pkg: JfxPackage,
  signature: string,
  publicKeyPem: string,
): Promise<boolean> {
  const { createVerify } = await import("node:crypto");

  const digest = computePackageDigest(pkg);

  try {
    const verifier = createVerify("SHA256");
    verifier.update(digest);
    return verifier.verify(publicKeyPem, signature, "base64");
  } catch {
    return false;
  }
}
