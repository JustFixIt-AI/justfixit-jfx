# Build `justfixit-jfx` from source

Anyone can clone, build, test, and preview JFX packages on their own machine.
No maintainer credential, cloud account, API key, signing key, or worker-farm
access is needed. See [release status](RELEASE_STATUS.md#how-changes-are-checked)
for how public CI checks this repository.

> The maintainers' worker farm and hardware labs are private and are not part of
> the open-source release. See
> [the guide hub](README.md#worker-farm-and-labs-are-not-part-of-the-open-source-release).

What was verified on which platform is recorded in
[release status](RELEASE_STATUS.md#what-the-build-guide-was-verified-on).

## Components in this repository

| Package | Path | What you get |
| --- | --- | --- |
| `@justfixit/shared-types` | `packages/shared-types` | Shared JFX and protocol TypeScript types |
| `@justfixit/signing` | `packages/signing` | Ed25519 v1 + Hybrid PQC v2 (`ML-DSA-87 + ECDSA P-384`) signing & verification |
| `@justfixit/ai-providers` | `packages/ai-providers` | Provider-agnostic router (`OssFallbackRouter`, JFX-only guard, `local_only` mode) |
| `@justfixit/jfx-lang` | `packages/jfx-lang` | JFX 1.0 JSON schema, 52-op parser/validator, OS translators, dry-run-by-default CLI |

## Supported build machines

- **Node.js:** **Node 22–26** (`engines`: `node >= 22`).
- **Package manager:** Standalone **`pnpm` 10** (`packageManager`: `pnpm@10.34.5`).
  Corepack was removed in Node 25+; install standalone `pnpm` once with
  `npm install -g pnpm@10` (standalone `pnpm` honors `packageManager`
  automatically).
- **RAM / Disk:** 4 GB RAM, ~1 GB free disk.

| Platform | Status |
| --- | --- |
| macOS arm64 | **Verified** |
| Linux x86_64 | **Verified** (CI) |
| Windows x86_64 | Unverified locally (standard Node/pnpm commands) |

## 1. Install prerequisites

Install Git and **Node 22–26** from [nodejs.org](https://nodejs.org) (or your
OS package manager), then install standalone `pnpm`:

```sh
npm install -g pnpm@10
node --version   # v22.x through v26.x
pnpm --version   # 10.34.5
```

## 2. Clone, build, and test

```sh
git clone https://github.com/JustFixIt-AI/justfixit-jfx.git
cd justfixit-jfx
pnpm install --frozen-lockfile
pnpm build
pnpm test
```

`pnpm test` runs `@justfixit/jfx-lang`, `@justfixit/signing`, and
`@justfixit/ai-providers` offline with zero API keys or network calls.

## 3. Preview a JFX package (dry-run default)

Run the bundled example checker and CLI from the repository root:

```sh
pnpm --filter @justfixit/jfx-lang exec node --import tsx/esm ../../docs/public/examples/check-jfx-example.mjs --dry-run
pnpm --filter @justfixit/jfx-lang cli ../../docs/public/examples/preview.jfx.json
```

The CLI defaults to **dry-run preview** (`Mode: DRY RUN`) and makes zero system
changes. Real execution requires explicit `--execute`, full JFX schema and
zero-shell validation, cryptographic signature verification against a configured
trusted public key (`--trusted-key <hex|path>`,
`JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`, or `config/trust/jfx-production-public-key.hex`),
and interactive human confirmation on a TTY.

## 4. Generate a developer Ed25519 key, sign, and verify a package (cross-platform)

Stock macOS ships LibreSSL, which lacks Ed25519 `openssl` keygen support.
Use Node's built-in `node:crypto` module (works identically on macOS, Linux,
and Windows) together with `@justfixit/jfx-lang`'s `computeContentHash`,
`signContentHash`, and `verifyPackage`:

```sh
# 1. Generate a 64-hex Ed25519 seed + public key outside the repository:
umask 077
mkdir -p "${HOME}/.config"
JFX_KEY_DIR="$(mktemp -d "${HOME}/.config/justfixit-dev-key.XXXXXXXX")"
node -e '
const fs = require("node:fs");
const crypto = require("node:crypto");
const dir = process.argv[1];
const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
const privDer = privateKey.export({ format: "der", type: "pkcs8" });
const pubDer = publicKey.export({ format: "der", type: "spki" });
const seedHex = privDer.subarray(privDer.length - 32).toString("hex");
const pubHex = pubDer.subarray(pubDer.length - 32).toString("hex");
fs.writeFileSync(`${dir}/dev-seed.hex`, seedHex + "\n", { mode: 0o600 });
fs.writeFileSync(`${dir}/dev-pubkey.hex`, pubHex + "\n", { mode: 0o644 });
console.log("Public key (64 hex):", pubHex);
' "$JFX_KEY_DIR"

# 2. Sign a copy of preview.jfx.json and verify it against your public key:
cp docs/public/examples/preview.jfx.json "$JFX_KEY_DIR/signed-preview.jfx.json"
node --input-type=module -e '
import fs from "node:fs";
import { computeContentHash, signContentHash, verifyPackage } from "./packages/jfx-lang/dist/index.js";
const [pkgPath, seedPath, pubPath] = process.argv.slice(1);
const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
const seedHex = fs.readFileSync(seedPath, "utf8").trim();
const pubHex = fs.readFileSync(pubPath, "utf8").trim();
const contentHash = computeContentHash(pkg);
const sig = signContentHash(contentHash, seedHex);
pkg.signatures = {
  content_hash: contentHash,
  vendor: { signer: "local-dev", signature: sig, timestamp: new Date().toISOString() },
};
fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n");
const result = verifyPackage(pkg, pubHex);
console.log("Verification result:", result);
if (!result.valid) process.exit(1);
' "$JFX_KEY_DIR/signed-preview.jfx.json" "$JFX_KEY_DIR/dev-seed.hex" "$JFX_KEY_DIR/dev-pubkey.hex"
```

Never commit `dev-seed.hex` or submit self-signed packages as official fixes;
submit community catalog PRs unsigned (`content_hash` only). See
[DEVELOP_JFX.md](DEVELOP_JFX.md) and [release status](RELEASE_STATUS.md).

## Troubleshooting

- `env: corepack: No such file or directory`: Node 25+ removed Corepack. Run
  `npm install -g pnpm@10` instead.
- Missing workspace `dist/` exports: run `pnpm build` from the repository root
  before running individual package scripts.
- Do not hand-edit `pnpm-lock.yaml` to make setup pass; open an issue with the
  full command output.
