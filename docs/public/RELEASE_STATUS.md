# Release status (`justfixit-jfx`)

This is the public release status for **`JustFixIt-AI/justfixit-jfx`**
(`@justfixit/jfx-lang`, `@justfixit/signing`, `@justfixit/ai-providers`,
`@justfixit/shared-types`, and JFX test fixtures). Public Terms of Service,
Privacy Policy, and Legal FAQ are published at
[legal.justfixit.ai](https://legal.justfixit.ai).

## Wave 1 Public Preview (live) & Wave 2 GA roadmap

- **Source preview live:** `JustFixIt-AI/justfixit-jfx` is published as an
  Apache-2.0 curated snapshot (community catalog fixtures policy in
  [CATALOG_LICENSE_POLICY.md](CATALOG_LICENSE_POLICY.md)) with fork-safe public
  CI, automated secret scanning, private-reference checks, and CycloneDX SBOM /
  third-party notices.
- **Release tags:** `v0.1.0` was the initial Wave 1 preview tag; security fixes
  (including the dry-run-by-default CLI and fail-closed KMS config) landed on
  `main` afterwards. Build from `main` until the updated Wave 10 preview tag
  publishes.
- **Safety defaults active:** the JFX CLI defaults to dry-run preview; real
  execution requires explicit `--execute`, full JFX schema/zero-shell validation,
  cryptographic signature verification, and interactive TTY confirmation.

## How changes are checked

- **Public CI (active):** fork-safe GitHub Actions workflows run with zero
  secrets on pull requests and `main` pushes, checking DCO sign-off,
  `pnpm install --frozen-lockfile`, `pnpm build`, and `pnpm test` across
  `@justfixit/jfx-lang`, `@justfixit/signing`, and `@justfixit/ai-providers`.
  See [justfixit-jfx Actions](https://github.com/JustFixIt-AI/justfixit-jfx/actions)
  for live run status and current test counts.
- **Not in public CI:** real destructive repair-effect tests on physical
  machines remain private maintainer pre-release checks. The maintainers'
  worker farm and hardware labs are not part of the open-source release (see
  the [guide hub](README.md#worker-farm-and-labs-are-not-part-of-the-open-source-release)).

## What the build guide was verified on

For current test counts on any commit, inspect the live workflow logs in
[justfixit-jfx Actions](https://github.com/JustFixIt-AI/justfixit-jfx/actions).

Dated functional-readiness baseline observed on **2026-12-09** (macOS arm64,
Node 26.8, standalone pnpm 10.34.5; Linux x86_64 verified in CI):

| Package in `justfixit-jfx` | Verification Scope | Platforms |
| --- | --- | --- |
| `@justfixit/jfx-lang` | Vitest suite (schema, 52-op parser/validator, OS translators, dry-run default, `--execute` signature/TTY gates, Ed25519 v1 + Hybrid PQC v2) + `check-jfx-example.mjs --dry-run` | macOS arm64, Linux x86_64 CI |
| `@justfixit/signing` | Vitest suite (Ed25519 v1, Hybrid PQC v2 `ML-DSA-87 + ECDSA P-384` / `SHA-384`, fail-closed KMS config) | macOS arm64, Linux x86_64 CI |
| `@justfixit/ai-providers` | Vitest suite (`OssFallbackRouter`, JFX-only output guard, SSRF protection, circuit breakers, `local_only` mode) | macOS arm64, Linux x86_64 CI |
| `@justfixit/shared-types` | Strict TypeScript compilation (`tsc`) | macOS arm64, Linux x86_64 CI |

npm package publication remains pending until the Wave 10 release cycle; install
and run from source per [SETUP.md](SETUP.md).
