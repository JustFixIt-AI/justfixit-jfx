/**
 * @justfixit/signing
 *
 * Sigstore-based package signing and verification for justfixit.AI.
 *
 * Provides:
 *   - Keyless signing via Sigstore (OIDC → Fulcio certificate → Rekor log)
 *   - Signature verification with Rekor inclusion proofs
 *   - Platform co-signing via GCP Cloud KMS
 *   - TUF repository metadata for delegated vendor trust
 *   - Content integrity via SHA-256 Merkle trees
 *   - Vendor-native signature acceptance (Authenticode, Apple notarization, GPG)
 *   - Signature revocation checking
 */

export {
  signPackage,
  verifyPackage,
  type SigstoreSignResult,
  type SigstoreVerifyResult,
} from "./sigstore.js";

export {
  submitToRekor,
  verifyRekorInclusion,
  searchRekorByHash,
  type RekorEntry,
} from "./rekor.js";

export {
  requestFulcioCert,
  type FulcioCertificate,
} from "./fulcio.js";

export {
  initTufRepo,
  addDelegation,
  verifyDelegation,
  type TufDelegation,
  type TufRepoConfig,
} from "./tuf.js";

export {
  platformCoSign,
  verifyPlatformCoSignature,
  type PlatformCoSignResult,
} from "./platform-cosign.js";

export {
  computeMerkleRoot,
  verifyMerkleProof,
  buildMerkleTree,
  type MerkleTree,
  type MerkleProof,
} from "./merkle.js";

export {
  verifyVendorNativeSignature,
  type VendorSignatureFormat,
  type VendorNativeVerifyResult,
} from "./vendor-formats.js";

export {
  checkRevocation,
  type RevocationStatus,
} from "./revocation.js";
