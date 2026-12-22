# Governance

This document describes how **`JustFixIt-AI/justfixit-jfx`** is governed as a
canonical, public-first open-source repository.

## Project Scope

`JustFixIt-AI/justfixit-jfx` hosts the TypeScript JFX toolkit:

- `@justfixit/jfx-lang` — JFX schema, validator, 52-operation registry,
  converter, dry-run planner, reference interpreter, executor, and `jfx` /
  `justfix` CLIs
- `@justfixit/signing` — Ed25519 v1, Hybrid v2 (`ML-DSA-87 + ECDSA P-384`),
  Sigstore, KMS co-signing, TUF, Merkle, and revocation tooling
- `@justfixit/shared-types` — shared TypeScript interfaces
- `@justfixit/ai-providers` — optional multi-provider AI router
- `fixtures/` — Apache-2.0 test fixtures and golden signing vectors

## Licensing

- **Source code, schemas, documentation, and `fixtures/` test data:**
  [Apache License 2.0](LICENSE) ([NOTICE](NOTICE)).
- **Community JFX fix catalog data:**
  [Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)](LICENSE-CC-BY-SA-4.0).
  See [docs/public/CATALOG_LICENSE_POLICY.md](docs/public/CATALOG_LICENSE_POLICY.md)
  for `metadata.license` rules.
- **Trademarks and brand assets:** reserved under [TRADEMARKS.md](TRADEMARKS.md).
- **Legal terms, Privacy Policy, and Legal FAQ:**
  [legal.justfixit.ai](https://legal.justfixit.ai).

## Contribution and Review Process

All changes land on `main` through public pull requests:

1. **DCO sign-off:** Every commit must include a
   [Developer Certificate of Origin 1.1](https://developercertificate.org/)
   `Signed-off-by:` trailer (`git commit -s`). No CLA is required.
2. **Public CI gates:** Pull requests must pass fork-safe public CI checks
   defined in `.github/workflows/ci.yml` (cross-OS build, unit tests, dry-run
   fixture verification, secret scanning, markdown link validation, and
   dependency review).
3. **Maintainer review:** Changes require review and approval from a maintainer
   listed in [MAINTAINERS.md](MAINTAINERS.md) (and matching `.github/CODEOWNERS`
   rules for protected paths such as `/.github/`, `/config/trust/`, `/LICENSE`,
   `/NOTICE`, and `/TRADEMARKS.md`).
4. **Direct pushes:** Direct pushes to `main` are not used for development.

## Releases and Supply Chain

Tagged releases (`v*`) are built from `main` via
[`.github/workflows/release.yml`](.github/workflows/release.yml), which produces
a versioned release tarball, `SHA256SUMS.txt`, and GitHub build provenance
attestations (`actions/attest-build-provenance`). Official signing keys are
managed exclusively by maintainers and are never committed to this repository.

## Code of Conduct

All participants are expected to follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Security Reporting

Do not open public issues for security vulnerabilities. Follow
[SECURITY.md](SECURITY.md) to use GitHub Private Vulnerability Reporting or
email [security@justfixit.ai](mailto:security@justfixit.ai).
