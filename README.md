<div align="center">

<h1>JustFixIt JFX Toolkit</h1>

<p><em>Zero-shell, cryptographically signed declarative computer repair language — 52 typed operations.</em></p>

<p>
  <a href="https://github.com/JustFixIt-AI/justfixit-jfx/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/JustFixIt-AI/justfixit-jfx/ci.yml?branch=main&amp;style=flat-square&amp;label=CI" alt="CI Status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg?style=flat-square" alt="License: Apache-2.0" /></a>
  <a href="LICENSE-CC-BY-SA-4.0"><img src="https://img.shields.io/badge/Catalog_Data-CC_BY--SA_4.0-lightgrey.svg?style=flat-square" alt="Catalog Data: CC-BY-SA-4.0" /></a>
  <a href="https://github.com/JustFixIt-AI/justfixit-jfx/releases"><img src="https://img.shields.io/badge/Release-v0.3.0--preview-orange.svg?style=flat-square" alt="Release v0.3.0-preview" /></a>
  <a href="#operations"><img src="https://img.shields.io/badge/Vocabulary-52_Typed_Ops-success.svg?style=flat-square" alt="52 Typed Operations" /></a>
  <a href="#signing-and-trust-model"><img src="https://img.shields.io/badge/Signatures-Ed25519_%2B_ML--DSA--87_PQC_v2-blueviolet.svg?style=flat-square" alt="Ed25519 + ML-DSA-87 PQC v2" /></a>
</p>

<p>
  <a href="#quick-start">Quick Start</a> ·
  <a href="#writing-and-submitting-a-jfx-fix">Write a Fix</a> ·
  <a href="#signing-and-trust-model">Validate &amp; Sign</a> ·
  <a href="#what-justfixit-is">Architecture</a> ·
  <a href="#contributing">Submit a PR</a> ·
  <a href="#published-licenses-and-governance">Licenses</a>
</p>

</div>

**JFX** is the JSON format JustFixIt uses to describe a computer fix: a short,
reviewable list of operations taken from a fixed vocabulary, plus how to tell
whether the fix applies, how to undo it, and how to prove it worked. This
repository holds the TypeScript tools for **writing, converting, validating,
previewing, and signing** JFX packages.

> **Status: canonical open-source repository.** `JustFixIt-AI/justfixit-jfx`
> is the canonical, public-first open-source repository for the JFX toolkit.
> See [GOVERNANCE.md](GOVERNANCE.md), [MAINTAINERS.md](MAINTAINERS.md),
> [docs/public/RELEASE_STATUS.md](docs/public/RELEASE_STATUS.md), and legal
> policies at [legal.justfixit.ai](https://legal.justfixit.ai). No package is
> on npm yet.

> **Safety first.** Both `jfx` (`cli`) and `justfix` default to **dry-run**
> (`--dry-run` is implicit; zero host changes). Real execution requires
> `--execute`, schema + step validation, cryptographic signature verification
> against a trusted key (`--trusted-key <hex|path>`,
> `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`, or bundled
> `config/trust/jfx-production-public-key.hex` — never the test dev key by
> default), a verified pre-execution system snapshot, and interactive TTY
> confirmation typing `"yes"`. Only run `--execute` on a disposable machine or VM.

## Contents

- [Quick start](#quick-start)
- [3-minute walkthrough: write, validate, and submit a JFX fix package](#3-minute-walkthrough-write-validate-and-submit-a-jfx-fix-package)
- [What JustFixIt is](#what-justfixit-is)
- [How to download and use](#how-to-download-and-use)
- [How you can help](#how-you-can-help)
- [What this repository is](#what-this-repository-is)
- [Who it is for](#who-it-is-for)
- [Status and known gaps](#status-and-known-gaps)
- [Requirements per OS](#requirements-per-os)
- [Repository layout](#repository-layout)
- [Build and test](#build-and-test)
- [Configuration (environment variables)](#configuration-environment-variables)
- [The JFX language](#the-jfx-language)
- [Writing and submitting a JFX fix](#writing-and-submitting-a-jfx-fix)
- [Signing and trust model](#signing-and-trust-model)
- [How it talks to the rest of JustFixIt](#how-it-talks-to-the-rest-of-justfixit)
- [OSS Author & Volunteer Guides](#oss-author--volunteer-guides)
- [Contributing](#contributing)
- [Security reporting](#security-reporting)
- [Which licenses you submit under](#which-licenses-you-submit-under)
- [Open source](#open-source)
- [Published licenses and governance](#published-licenses-and-governance)
- [License](#license)

## Quick start

**30-second quick start** — clone, build, and preview a JFX package **100%
offline** with **zero changes** to your computer (requires **Node.js 22–26**,
Node 24 LTS recommended, and standalone **pnpm 10.34.5+**):

```sh
git clone https://github.com/JustFixIt-AI/justfixit-jfx.git
cd justfixit-jfx
pnpm install --frozen-lockfile
pnpm build                            # shared-types → ai-providers → signing → jfx-lang
pnpm --filter @justfixit/jfx-lang cli --dry-run ../../docs/public/examples/preview.jfx.json
```

Expected: a header with `Mode: DRY RUN` and one step, `GET_OS_VERSION`,
translated into the command for your OS. Nothing is executed.

No keys, accounts, or paid services are needed to build, test, or preview.

## 3-minute walkthrough: write, validate, and submit a JFX fix package

Go from a fresh clone to a validated, DCO-signed pull request containing an
unsigned JFX fix package:

```sh
# 1. Clone and build (skip if you already ran the Quick Start above)
git clone https://github.com/JustFixIt-AI/justfixit-jfx.git
cd justfixit-jfx
pnpm install --frozen-lockfile
pnpm build

# 2. Create a branch and copy the minimal starter template to the canonical path
git checkout -b fix/my-wifi-reset
mkdir -p fixtures/community/org.example.wifi-reset
cp docs/public/examples/preview.jfx.json fixtures/community/org.example.wifi-reset/1.0.0.jfx

# 3. Edit fixtures/community/org.example.wifi-reset/1.0.0.jfx:
#    - Set a unique reverse-DNS "package_id" (e.g. "org.example.wifi-reset")
#    - Set "metadata.license": "CC-BY-SA-4.0"
#    - Update "version", "metadata", "diagnostics", "execution.steps",
#      "rollback.steps" (MUST be non-empty for Rust parity), and "verification.success_criteria"
#    - Add "provenance": { "generated_by": "human" }
#    - Leave "signatures" with ONLY "content_hash" (NO fake signatures!)

# 4. Recompute RFC 8785 signatures.content_hash and paste it into the file
PKG="fixtures/community/org.example.wifi-reset/1.0.0.jfx"
pnpm --filter @justfixit/jfx-lang exec node --import tsx/esm --input-type=module -e \
  "import {computeContentHash} from './src/signature-contract.ts'; import {readFileSync} from 'node:fs'; console.log(computeContentHash(JSON.parse(readFileSync(process.argv[1],'utf8'))))" \
  "$PWD/$PKG"

# 5. Validate schema, 52-op vocabulary, Rust-parity rollback/license rules, content_hash, and dry-run
node scripts/validate-community-jfx.mjs "$PWD/$PKG"

# 6. Run the bundled example checker and test suite to confirm everything stays green
pnpm --filter @justfixit/jfx-lang exec node --import tsx/esm ../../docs/public/examples/check-jfx-example.mjs --dry-run
pnpm test

# 7. Commit with DCO sign-off (unsigned package: content_hash only) and push your PR branch
git add "$PKG"
git commit -s -m "feat(jfx): add org.example.wifi-reset fix package"
git push -u origin fix/my-wifi-reset
```

Open a pull request against `JustFixIt-AI/justfixit-jfx` `main` describing the
symptom it fixes, the platforms you previewed, and how `rollback.steps` restores
the previous state. Maintainers review, test on real machines, and co-sign
accepted catalog packages with the official key. See
[Writing and submitting a JFX fix](#writing-and-submitting-a-jfx-fix) for
converting PowerShell/Bash scripts (`jfx convert`), AI-assisted drafting, and
local developer signing.

## What JustFixIt is

JustFixIt diagnoses and repairs problems on **Windows 10/11 (primary), macOS,
and Linux**. Four public Apache-2.0 GitHub repositories plus an optional managed cloud service:

| Piece | Repository | What it does |
| --- | --- | --- |
| Local agent and desktop app | [`JustFixIt-AI/justfixit-agent`](https://github.com/JustFixIt-AI/justfixit-agent) | Rust engine that scans the machine, picks a signed JFX fix first, verifies its signature, backs up, runs pure-Rust native actions, and rolls back on failure. Contains the **Rust JFX runtime** (`crates/justfixit-jfx`). |
| JFX toolkit (this repo) | [`JustFixIt-AI/justfixit-jfx`](https://github.com/JustFixIt-AI/justfixit-jfx) | TypeScript parser, validator, `--dry-run` planner, reference interpreter, CLI, signing helpers and optional AI-provider router. |
| MCP server | [`JustFixIt-AI/justfixit-mcp`](https://github.com/JustFixIt-AI/justfixit-mcp) | Lets AI assistants call JustFixIt over the Model Context Protocol. |
| Self-hostable Cloud CE & SDKs | [`JustFixIt-AI/justfixit-cloud-ce`](https://github.com/JustFixIt-AI/justfixit-cloud-ce) | Single-tenant Apache-2.0 `/api/v1/*` server (Docker & BYO-GCP Free Tier), BYO Ed25519 signing tools, and JS/TS & Python SDKs. |
| Managed Repair API & Console | not open source | Optional commercial cloud (`api.justfixit.ai`, `console.justfixit.ai`, `justfixit.ai/downloads`). |

![JustFixIt.AI Open-Core Ecosystem Architecture](docs/public/images/justfixit-ecosystem-architecture.jpg)

![JustFixIt.AI Zero-Shell Fix Execution and Safety Lifecycle](docs/public/images/justfixit-zero-shell-lifecycle.jpg)

## How to download and use

Requires **Node.js 22–26** (Node 24 LTS recommended) and standalone **pnpm 10.34.5+**.
(Node 25+ no longer ships Corepack; install standalone `pnpm` via `npm install -g pnpm` or your OS package manager — it honors `packageManager` automatically.)

```bash
git clone https://github.com/JustFixIt-AI/justfixit-jfx.git
cd justfixit-jfx
pnpm install --frozen-lockfile
pnpm build
pnpm --filter @justfixit/jfx-lang exec node --import tsx/esm \
  ../../docs/public/examples/check-jfx-example.mjs --dry-run
```

Everything above runs **100% offline** and makes **zero changes** to your computer.

## How you can help

1. **Author & submit `.jfx` fix packages** for common Windows and macOS issues
   (see [Writing and submitting a JFX fix](#writing-and-submitting-a-jfx-fix)).
2. **Improve the JFX schema, validator, and platform translators** (`packages/jfx-lang`).
3. **Add unit and cross-OS dry-run tests** that run offline without paid API keys.
4. **Review security boundaries** and report vulnerabilities privately — see [Security reporting](#security-reporting).

## What this repository is

Four TypeScript packages and the fixtures they are tested against:

| Package | npm name | What it gives you |
| --- | --- | --- |
| `packages/jfx-lang` | `@justfixit/jfx-lang` | JSON schema, validator, operation registry (**52** operations), parser for one-line operations, deterministic PowerShell / Bash -> JFX 1.0 converter (`jfx convert` / `convertScriptToJfx`), dry-run planner for Windows/macOS/Linux, reference interpreter and real executor, fail-closed `jfx` (`cli`) and `justfix` CLIs, pure `node:crypto` `jfx keygen` / `sign` / `verify` subcommands, Ed25519 + Hybrid v2 signature contract, GBNF grammar for constrained model output. |
| `packages/signing` | `@justfixit/signing` | Wider signing tooling for cloud/CI use: Hybrid v2 (`ML-DSA-87 + ECDSA P-384`), Sigstore keyless signing (Fulcio + Rekor), Google Cloud KMS platform co-signing, TUF delegations, Merkle trees, vendor-native signature checks, revocation. |
| `packages/shared-types` | `@justfixit/shared-types` | TypeScript interfaces shared across JustFixIt (`JfxPackage`, `SystemState`, …). |
| `packages/ai-providers` | `@justfixit/ai-providers` | Optional model router (Anthropic, OpenAI, Google, DeepSeek, Groq, xAI, Mistral, OpenRouter, Perplexity, Ollama) plus `createCommunityRouter`, which has inference **off** unless you pass a local Ollama model. Only needed for AI diagnosis. |

## Who it is for

- **Fix authors** who want to write a JFX package and preview it safely.
- **Tool builders** who need to validate, hash or verify JFX in JavaScript.
- **Contributors** to the language itself (operations, schema, translators).
- Reviewers who want to understand exactly what a fix can and cannot do.

## Status and known gaps

- Parsing, validation, hashing, Ed25519 + Hybrid v2 signature verification,
  `jfx keygen` / `sign` / `verify`, `jfx convert` (PowerShell / Bash -> JFX 1.0),
  and dry-run planning work and are covered
  by tests (`packages/jfx-lang/tests`, `packages/signing/tests`,
  `packages/ai-providers/tests`).
- **The Rust crate in `justfixit-agent` is the runtime users get.** The
  TypeScript interpreter here is a reference implementation and authoring
  toolkit enforcing the exact same 52-operation vocabulary.
- **Fail-closed CLI execution (`jfx` and `justfix`):** Both `cli` (`jfx` bin)
  and `justfix` default to dry-run (`--dry-run` is implicit), verify declared
  `signatures.content_hash` in dry-run (exiting non-zero on mismatch), and
  require `--execute`, schema/step validation, cryptographic signature
  verification (never falling back to `fixtures/dev-trusted-pubkey.hex`), a
  verified pre-execution snapshot, and explicit interactive TTY confirmation
  (`"yes"`) before printing `Mode: REAL` or invoking any executor.
  `--auto-approve` and default-yes `[Y/n]` are not supported.
- The bundled example checker (`docs/public/examples/check-jfx-example.mjs`)
  validates structure, content hash, all three OS plans, and in-memory signing
  with the optional `certificate` field omitted, printing `PASS` across all
  checks.
- **TODO:** `packages/jfx-lang/grammar/jfx.gbnf` (used by the agent to
  constrain model output) describes an older shape (`metadata`, `diagnose`,
  `steps`, `rollback`, `verify`) than the JSON schema (`diagnostics`,
  `execution.steps`, `verification`, …). Align them.
- **Note on Rust scripts:** `packages/jfx-lang/package.json` defines
  `build:rust`, `test:rust`, and `lint:rust` scripts that reference
  `../local-agent`; the Rust runtime lives in the separate
  [`JustFixIt-AI/justfixit-agent`](https://github.com/JustFixIt-AI/justfixit-agent)
  repository.
- **TODO:** add a standalone ESLint configuration for `pnpm lint` in this
  repository.
- **Publish status:** `@justfixit/jfx-lang` (`"private": false`, bin `jfx` ->
  `dist/cli.js`), `@justfixit/signing`, and `@justfixit/shared-types` are
  publishable, and `@justfixit/ai-providers` is `private`, **but no package is
  published to npm yet**. Build and run from source.

## Requirements per OS

| | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Node.js | 22–26 (24 LTS recommended; root `package.json`: ≥ 22) | same | same |
| pnpm | 10.34.5+ (standalone `pnpm`; Node 25+ no longer bundles Corepack) | same | same |
| Git | any recent | any recent | Git for Windows |
| Native toolchain | none | none | none |
| Disk / RAM | about 1 GB for `node_modules`; 4 GB RAM | same | same |
| Verified | yes (macOS arm64) | yes (Debian 13 x86_64) | not yet |

Prerequisite install steps: [docs/public/SETUP.md](docs/public/SETUP.md).
You do not need Rust, CMake or protoc for this repository.

## Repository layout

```text
justfixit-jfx/
├── README.md, CONTRIBUTING.md, GOVERNANCE.md, MAINTAINERS.md
├── CODE_OF_CONDUCT.md, SECURITY.md
├── LICENSE, LICENSE-CC-BY-SA-4.0, NOTICE, TRADEMARKS.md
├── THIRD_PARTY_NOTICES.md, sbom.cdx.json   dependency licenses, CycloneDX SBOM
├── EXPORT_MANIFEST.json               initial export provenance manifest
├── package.json, pnpm-workspace.yaml, pnpm-lock.yaml, tsconfig.base.json
├── config/
│   └── trust/
│       ├── jfx-production-public-key.hex   official JFX public key (64 hex)
│       └── README.md
├── docs/
│   ├── ARCHITECTURE.md                how the toolkit is put together
│   └── public/                        project-wide guides (shared by all repos)
│       ├── DEVELOP_JFX.md             step-by-step authoring walkthrough
│       ├── CATALOG_LICENSE_POLICY.md  CC BY-SA 4.0 catalog policy
│       ├── SETUP.md, INSTALL.md, USER_GUIDE.md, RELEASE_STATUS.md, CONTRIBUTING.md, README.md
│       └── examples/
│           ├── preview.jfx.json       minimal read-only package
│           └── check-jfx-example.mjs  end-to-end checker (validate, hash, plan ×3)
├── fixtures/                          test data (not an official catalog)
│   ├── dev-trusted-pubkey.hex         TEST-ONLY public key (all 34 fixtures signed with it; never trusted by default)
│   ├── packages/                      34 flat example packages (*.json)
│   ├── structured/                    catalog-shaped tree: <tier>/<namespace>/<id>/<version>.jfx
│   │   ├── community/                 community-tier examples (browser, diagnostics, partner, performance, recovery, security)
│   │   └── experimental/              experimental-tier examples (generic, Roblox, Skyrim, Steam)
│   ├── signing/                       golden test vectors (valid, tampered, body-tampered)
│   └── test/                          negative and provenance test packages
└── packages/
    ├── jfx-lang/
    │   ├── grammar/jfx.gbnf           grammar for constrained generation
    │   ├── src/
    │   │   ├── schema/jfx-package.schema.json   the package schema
    │   │   ├── validator.ts           schema + semantic validation
    │   │   ├── parser.ts              one-line operation parser, ON_FAIL, denied paths
    │   │   ├── operations/            registry by category (diagnostic, file, service, …)
    │   │   ├── platform/              windows.ts, macos.ts, linux.ts translators
    │   │   ├── dry-run.ts             plan without executing
    │   │   ├── interpreter.ts         step runner: on_fail, rollback, IF/END_IF, $vars
    │   │   ├── executor.ts            real executor (execFile, executable allowlist, sudo)
    │   │   ├── snapshot.ts            pre-execution system snapshot & restore
    │   │   ├── signature-contract.ts  content hash + Ed25519 sign/verify
    │   │   ├── signature.ts           re-exports + content-hash-only check
    │   │   ├── fixture-catalog.ts     loads fixtures/packages for `justfix`
    │   │   ├── ai-diagnose.ts         optional AI matching of a problem to a fixture
    │   │   ├── draft.ts               BYO-LLM fix-drafting engine (Ollama / OpenAI / Anthropic / Gemini)
    │   │   ├── converter-core.ts      browser-safe PowerShell / Bash -> JFX 1.0 converter core
    │   │   ├── converter.ts           Node converter API (validate + hash + dry-run)
    │   │   ├── config/denied-paths.ts sensitive paths no package may touch
    │   │   ├── cli.ts                 `pnpm … cli` (validate + dry-run, --execute, keygen/sign/verify/convert)
    │   │   ├── justfix.ts             `pnpm … justfix "<problem>"` (AI + verify + confirm)
    │   │   └── index.ts               public API
    │   └── tests/
    ├── signing/src/                   sigstore, fulcio, rekor, tuf, platform-cosign, merkle, vendor-formats, revocation
    ├── shared-types/src/              shared interfaces
    └── ai-providers/src/              router, registry, cost tracker, token stores, providers/*
```

## Build and test

Documented commands (from the `package.json` scripts):

```sh
pnpm install --frozen-lockfile
pnpm build                                 # tsc in every package, in dependency order
pnpm test                                  # vitest in every package that has tests
```

Per package:

```sh
pnpm --filter @justfixit/jfx-lang exec vitest run --pool=forks
pnpm --filter @justfixit/signing exec vitest run --pool=forks
pnpm --filter @justfixit/ai-providers exec vitest run --pool=forks
```

Preview, signing, and verification tools (dry-run is the default):

```sh
# Plan one package for your current OS (dry-run default; verifies content_hash)
pnpm --filter @justfixit/jfx-lang cli ../../fixtures/packages/com.generic.apt-fix.broken.json

# Full example check: validate, hash, unsigned-must-not-verify, plan for all 3 OSes, unknown op rejected
pnpm --filter @justfixit/jfx-lang exec node --import tsx/esm ../../docs/public/examples/check-jfx-example.mjs --dry-run

# Convert an existing PowerShell (.ps1) or Bash (.sh) remediation script into a validated JFX 1.0 package
pnpm --filter @justfixit/jfx-lang cli convert "$PWD/my-fix.ps1" \
  --platform windows \
  --id org.example.my-fix \
  --name "My Remediation Fix" \
  --out /tmp/my-fix.jfx.json \
  --strict

# Generate a local developer Ed25519 keypair, sign a package, and verify it (pure node:crypto — macOS, Linux, Windows)
pnpm --filter @justfixit/jfx-lang cli keygen --out /tmp/jfx-dev-keys
pnpm --filter @justfixit/jfx-lang cli sign ../../docs/public/examples/preview.jfx.json \
  --private-key /tmp/jfx-dev-keys/jfx-dev-private.pem \
  --out /tmp/preview.signed.json
pnpm --filter @justfixit/jfx-lang cli verify /tmp/preview.signed.json \
  --trusted-key /tmp/jfx-dev-keys/jfx-dev-public.hex

# Describe a problem in words (dry-run default; requires a configured model provider)
pnpm --filter @justfixit/jfx-lang justfix "dns is slow"

# Real execution (disposable machine/VM only): requires --execute, valid signature under
# --trusted-key / JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX / production key, snapshot, and TTY "yes" confirmation
pnpm --filter @justfixit/jfx-lang cli --execute \
  --trusted-key /tmp/jfx-dev-keys/jfx-dev-public.hex \
  /tmp/preview.signed.json
```

`pnpm --filter` runs inside the package directory, which is why relative paths
start with `../../`.

## Configuration (environment variables)

Nothing is needed to build, test or preview. Optional settings:

| Variable | Used by | Meaning | If unset |
| --- | --- | --- | --- |
| `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` | `jfx` (`cli`) and `justfix` | 64-hex Ed25519 public key that packages must verify against when `--execute` or `jfx verify` is used (overridden by `--trusted-key <hex\|path>`). | Falls back to bundled `config/trust/jfx-production-public-key.hex` (never `fixtures/dev-trusted-pubkey.hex`). If no trust root exists, verification fails closed. |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GOOGLE_AI_API_KEY`, `DEEPSEEK_API_KEY`, `GROQ_API_KEY`, `XAI_API_KEY`, `MISTRAL_API_KEY`, `OPENROUTER_API_KEY`, `PERPLEXITY_API_KEY` | `ai-providers` `createRouter` (used by `justfix` AI diagnosis) | Your own model account; you pay the provider. | That provider is skipped. |
| `OLLAMA_BASE_URL` | `ai-providers` | Local Ollama endpoint. | Loopback default in the legacy router; the community router requires an explicit model. |
| `JUSTFIXIT_AI_DEFAULT_STRATEGY` | `ai-providers` | Default routing strategy. | Built-in default. |
| `SIGSTORE_FULCIO_URL`, `SIGSTORE_REKOR_URL` | `signing` | Alternative Sigstore instances. | Public Sigstore. |
| `GCP_PROJECT_ID`, `KMS_LOCATION`, `KMS_KEYRING`, `KMS_KEY`, `KMS_KEY_VERSION` | `signing` platform co-sign | Maintainers' cloud KMS co-signing. Forks use their own project. | Co-signing returns "GCP_PROJECT_ID not configured"; local Ed25519 signing still works. |

Self-hosting: this repository talks to no JustFixIt service. The hosted Repair
API is optional for the whole project; the agent's self-hosting settings
(`JUSTFIXIT_API_URL`, `JUSTFIXIT_API_KEY`, `JUSTFIXIT_CATALOG_URL`,
`JUSTFIXIT_UPDATER_ENDPOINT`, `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`) are documented
in the `justfixit-agent` README. A catalog you host must contain packages
signed with the key your agents trust.

The full cross-repository key table, with what happens when each is absent,
is in [docs/public/README.md](docs/public/README.md#keys-and-credentials-you-may-need-to-create).
Never commit real values.

## The JFX language

### Why a constrained language

A fix must never be "run this arbitrary script". JFX only knows a fixed list
of operations, each with a declared risk level and the platforms it supports.
Anything outside the list cannot be expressed, so a reviewer can read a
package and know everything it can do.

### Package structure

Required keys (`packages/jfx-lang/src/schema/jfx-package.schema.json`):
`jfx_version`, `package_id`, `version`, `metadata`, `signatures`,
`diagnostics`, `prerequisites`, `execution`, `rollback`, `verification`.
Optional: `provenance`.

```json
{
  "jfx_version": "1.0",
  "package_id": "org.example.os-version-preview",
  "version": "0.1.0",
  "metadata": {
    "name": "OS version preview (authoring example)",
    "description": "Read-only demonstration; not a certified repair.",
    "author": "Example author",
    "platform": ["windows", "macos", "linux"],
    "category": "other",
    "risk_level": "low",
    "estimated_time_minutes": 1,
    "requires_reboot": false,
    "tags": ["example"]
  },
  "diagnostics": { "detection_rules": [], "applies_when": "ALL" },
  "prerequisites": [],
  "execution": {
    "steps": [
      { "step": 1, "op": "GET_OS_VERSION → $os_version", "on_fail": "ABORT", "timeout_seconds": 30 }
    ]
  },
  "rollback": { "steps": [] },
  "verification": { "success_criteria": [] },
  "signatures": { "content_hash": "sha256:…" }
}
```

| Part | Meaning |
| --- | --- |
| `diagnostics.detection_rules` + `applies_when` | Checks (for example `CHECK_FILE exists '/usr/bin/apt' == true`) that decide whether the fix applies; `ALL` or `ANY`. |
| `prerequisites` | Checks that must hold before running (OS version, free disk, connectivity). |
| `execution.pre_flight` (optional) and `execution.steps` | Numbered steps. Each has `op`, `on_fail` and optionally `timeout_seconds` (interpreter default 300 s). |
| `rollback.steps` | Steps that undo the change. |
| `verification.success_criteria` | Checks that prove the fix worked. |
| `signatures` | `content_hash` and, for official packages, a `platform` or `vendor` Ed25519 (or Hybrid PQC v2) signature. |
| `provenance.generated_by` | `"human"` for community packages. The other enum value marks packages produced by the maintainers' internal pipeline and is metadata only. |

### Operations

`op` is one line: `OPERATION arguments [→ $variable]`. The 52 operations, by
category (`packages/jfx-lang/src/operations/`):

| Category | Operations |
| --- | --- |
| diagnostic (low risk) | `CHECK_SERVICE`, `CHECK_PROCESS`, `CHECK_REGISTRY`*, `CHECK_FILE`, `CHECK_DISK`, `CHECK_NETWORK`, `CHECK_DNS`, `CHECK_PORT`, `CHECK_PERMISSION`, `READ_REGISTRY`*, `READ_FILE_CONTENT`, `LIST_INSTALLED_SOFTWARE`, `GET_OS_VERSION`, `GET_SYSTEM_INFO` |
| file | `BACKUP_FILE`, `CREATE_DIRECTORY` (low); `COPY_FILE`, `MOVE_FILE`, `RESTORE_FILE`, `MODIFY_CONFIG`, `SET_PERMISSIONS`, `SET_PERMISSION` (medium); `DELETE_FILE` (high, no wildcards) |
| service (medium) | `RESTART_SERVICE`, `START_SERVICE`, `STOP_SERVICE`, `ENABLE_SERVICE`, `DISABLE_SERVICE` |
| process | `WAIT_FOR_PROCESS` (low); `KILL_PROCESS`, `STOP_PROCESS` (medium) |
| network | `FLUSH_DNS` (low); `RESET_NETWORK_ADAPTER`, `SET_DNS_SERVER` (medium) |
| software | `INSTALL_PACKAGE`, `UPDATE_PACKAGE`, `REPAIR_PACKAGE` (medium); `UNINSTALL_PACKAGE` (high) |
| cache | `CLEAR_BROWSER_CACHE`, `CLEAR_TEMP_FILES`, `CLEAR_THUMBNAIL_CACHE` (low); `RESET_WINDOWS_UPDATE_CACHE`*, `CLEAR_PRINT_QUEUE`* (medium) |
| registry (high, Windows only) | `SET_REGISTRY`, `DELETE_REGISTRY` |
| system | `RUN_SYSTEM_TOOL` (high, allowlisted tools only: `sfc`, `dism`, `chkdsk`, `chkntfs`, `diskcleanup`, `ipconfig`, `netsh`, `mpcmdrun`, `officeclicktorun`, `dscacheutil`, `tmutil`, `diskutil`, `sw_vers`, …); `REBOOT` (critical) |
| flow (low) | `IF` / `END_IF`, `WAIT`, `LOG`, `VERIFY` |

\* Windows only. The Rust runtime in `justfixit-agent` adds Minecraft-specific
operations (`DETECT_MC_DIR`, `DETECT_MC_VERSION`, `DETECT_LOADER`,
`DETECT_CORRUPT_WORLD`) in `crates/justfixit-minecraft-core`.

`on_fail` is one of `CONTINUE`, `ROLLBACK`, `LOG_WARNING`, `ABORT`, `RETRY`.

Further safety rules enforced by validator, parser and executor:
sensitive paths are denied (`src/config/denied-paths.ts`), the real executor
only launches executables on an allowlist and rejects patterns such as
`curl … | sh`, and elevated commands are prefixed with `sudo` on macOS/Linux
(or skipped with `--no-sudo`).

## Writing and submitting a JFX fix

You can author a JFX package **right in your browser (zero clone)**, **by converting a single PowerShell/Bash script or an entire folder**, **by hand**, or **with any AI assistant (local Ollama, Claude, or ChatGPT)**.

> **Easiest path (30 seconds):** Open **[justfixit.ai/convert](https://justfixit.ai/convert)**, paste a PowerShell or Bash script, inspect the live JFX 1.0 JSON + rollback steps, and click **Submit Fix to GitHub** to open a pre-filled PR under **CC BY-SA 4.0**. Looking for a fix to submit? Grab an open [Good First Fix issue](https://github.com/JustFixIt-AI/justfixit-jfx/issues?q=is%3Aopen+label%3Afix-request).

### Option A: Convert a single script (`jfx convert`) or a whole folder (`jfx import`)

```sh
# Convert one PowerShell or Bash script
pnpm --filter @justfixit/jfx-lang cli convert "$PWD/my-fix.ps1" \
  --platform windows \
  --id org.example.my-fix \
  --name "My Remediation Fix" \
  --out "$PWD/fixtures/community/org.example.my-fix/1.0.0.jfx" \
  --strict

# Bulk-import an entire folder of .ps1 / .sh scripts into <id>/1.0.0.jfx packages
pnpm --filter @justfixit/jfx-lang cli import "$PWD/my-scripts" \
  --out "$PWD/jfx-pack" \
  --prefix com.community
```

Every pull request touching `fixtures/community/<package_id>/<version>.jfx` is automatically validated by our fork-safe [PR validation workflow](.github/workflows/community-jfx-pr.yml) (running `scripts/validate-community-jfx.mjs` with Rust-parity rollback/license/hash checks) and receives a pass/fail summary comment via [`community-jfx-pr-comment.yml`](.github/workflows/community-jfx-pr-comment.yml).

`jfx convert` deterministically maps safe remediation commands (services, DNS flush,
safe single-file operations, non-sensitive Windows registry edits, package installs/updates,
allowlisted `sfc`/`dism`/`netsh`/`mpcmdrun`, and logging) into JFX 1.0 steps, synthesizes
`rollback.steps`, `verification.success_criteria`, and RFC 8785 `signatures.content_hash`,
and fails closed on symlinks, oversized (>256 KiB) inputs, pipes, subshells, control flow,
arbitrary execution (`iex`, `curl | sh`, `Start-Process`), wildcards, recursive deletes,
or denied paths. Inspect the generated package with `jfx --dry-run` and proceed to step 5 below.

### Option B: Generate a draft with an AI assistant (recommended)

Paste the following prompt into Claude, ChatGPT, or a local Ollama model, along
with your specific OS symptom and `packages/jfx-lang/src/schema/jfx-package.schema.json`:

```text
Generate a valid JustFixIt JFX 1.0 JSON package for: <DESCRIBE SYMPTOM AND OS>.

Hard rules:
1. Conform strictly to jfx-package.schema.json (jfx_version "1.0", reverse-DNS
   package_id, semver version, metadata, diagnostics, prerequisites, execution.steps,
   rollback.steps, verification.success_criteria, signatures.content_hash).
2. Use ONLY operations from the 52-operation JFX vocabulary (never arbitrary
   bash, PowerShell, cmd, or chained shell commands).
3. Include real rollback.steps and verification.success_criteria.
4. Set "provenance": { "generated_by": "human", "model": "<model-name>" }.
5. Leave "signatures" with only a placeholder "content_hash" (NO fake vendor or
   platform signatures).
```

Save the generated JSON as `my-fix.jfx.json`, review every step yourself, and
run steps 4–8 below.

### Option C: Author from the bundled template

1. **Set up** with [Quick start](#quick-start).
2. **Copy the example:** `cp docs/public/examples/preview.jfx.json my-fix.jfx.json`
   (or inspect real multi-step examples in `fixtures/packages/`).
3. **Edit** `package_id` (a reverse-DNS name you control, e.g.
   `org.example.wifi-reset`), `version`, `metadata` (platforms, category,
   honest `risk_level`), detection rules, prerequisites, steps, rollback and
   verification. Add `"provenance": { "generated_by": "human" }`.
4. **Compute and update `signatures.content_hash`:**
   ```sh
   pnpm --filter @justfixit/jfx-lang exec node --import tsx/esm --input-type=module -e \
     "import {computeContentHash} from './src/signature-contract.ts'; import {readFileSync} from 'node:fs'; console.log(computeContentHash(JSON.parse(readFileSync(process.argv[1],'utf8'))))" \
     "$PWD/my-fix.jfx.json"
   ```
   Paste the returned `sha256:...` value into `signatures.content_hash`.
5. **Validate and preview** (dry-run is the default and also verifies `signatures.content_hash`):
   `pnpm --filter @justfixit/jfx-lang cli --dry-run "$PWD/my-fix.jfx.json"`.
   Fix every validation error and inspect the translated commands for your OS.
   For other OSes call `dryRunPackage(pkg, "windows" | "macos" | "linux")`.
6. **Sign and verify locally with your own developer key** (cross-platform pure
   `node:crypto`, zero `openssl` dependency):
   ```sh
   # Keys go OUTSIDE the repository. A relative --out would land in packages/jfx-lang/
   # (pnpm runs the CLI there), one `git add -A` away from committing a private key.
   KEYS="$HOME/.justfixit-dev/keys"
   mkdir -p "$KEYS" && chmod 700 "$KEYS"
   pnpm --filter @justfixit/jfx-lang cli keygen --out "$KEYS"
   pnpm --filter @justfixit/jfx-lang cli sign "$PWD/my-fix.jfx.json" \
     --private-key "$KEYS/jfx-dev-private.pem" \
     --out "$PWD/my-fix.signed.json"
   pnpm --filter @justfixit/jfx-lang cli verify "$PWD/my-fix.signed.json" \
     --trusted-key "$KEYS/jfx-dev-public.hex"
   ```
   Test `--execute` only on a disposable machine or VM with a backup:
   `pnpm --filter @justfixit/jfx-lang cli --execute --trusted-key "$KEYS/jfx-dev-public.hex" "$PWD/my-fix.signed.json"` (you will be prompted on an interactive TTY to type `"yes"`).
   To sign a full private catalog, use `buildSignedCatalog` in
   [`justfixit-cloud-ce`](https://github.com/JustFixIt-AI/justfixit-cloud-ce).
7. **Submit** a pull request (with `git commit -s` DCO sign-off) containing the
   **unsigned** package (`content_hash` only), the problem it fixes, the
   platforms you previewed, and how rollback restores the previous state. Do not
   add a `platform` or `vendor` signature, and do not describe it as certified.
8. **Maintainers** review, test on real machines, and if accepted co-sign it
   with the official Ed25519 key for the published catalog.

Full walkthrough with expected output: [docs/public/DEVELOP_JFX.md](docs/public/DEVELOP_JFX.md).

## Signing and trust model

**Signature contract v1** (`packages/jfx-lang/src/signature-contract.ts`; the
Rust runtime implements the same contract and both are checked against
`fixtures/signing/golden-vector.json`):

1. `content_hash = "sha256:" + hex(SHA-256(JCS(package without "signatures")))`,
   where JCS is RFC 8785 canonical JSON.
2. `signature = Ed25519(private_key, UTF-8 bytes of the content_hash string)`,
   written as 128 lowercase hex characters. Keys are raw 32-byte values as 64 hex.
3. Verification: reject any `signature_format` other than `ed25519`, recompute
   and compare the hash, then verify the `platform` signature (or, if absent,
   `vendor`) under the **trusted** key. Never trust a key the package names.

**Hybrid PQC v2 (`ML-DSA-87 + ECDSA P-384`):** `@justfixit/signing` and
`jfx` (`cli.ts` / `justfix.ts`) also support post-quantum hybrid v2 signature
verification with domain separation and anti-downgrade guards alongside
Ed25519 v1.

**Which key is trusted** is decided by whoever runs the package:

| Where | Trusted key |
| --- | --- |
| `jfx` (`cli.ts`) and `justfix` (`justfix.ts`) | `--trusted-key <hex\|path>` (.hex, SPKI .pem, or Hybrid v2 .json), else `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`, else bundled `config/trust/jfx-production-public-key.hex`. **Never** falls back to `fixtures/dev-trusted-pubkey.hex`. Both default to dry-run and require `--execute` + pre-execution snapshot + interactive TTY `"yes"` confirmation to run. |
| Local agent (`justfixit-agent`) | Compiled in at build time: `JUSTFIXIT_BUILD_TRUSTED_KEY`, `JUSTFIXIT_BUILD_TRUSTED_KEY_FILE`, else `config/trust/jfx-production-public-key.hex`. Release builds refuse the demo key. |

The official private key is held only by the maintainers and is never in this
repository. A package that verifies under the test key or your own key is
**not** an official JustFixIt package. To generate a developer keypair, sign,
and verify your own packages on stock macOS, Linux, or Windows (no `openssl`
required), use `jfx keygen`, `jfx sign`, and `jfx verify` shown above.

`@justfixit/signing` adds optional layers used by the maintainers' cloud and
CI tooling (Sigstore transparency log entries, KMS co-signing, TUF vendor
delegations, revocation). The local agent does not depend on them.

## How it talks to the rest of JustFixIt

- **Fully offline by default.** Parsing, validation, hashing, verification,
  dry-run, the `cli` tool and the tests make no network calls.
- **AI diagnosis is optional.** `justfix` loads `@justfixit/ai-providers`
  only when you use it, and only calls the providers you configured with your
  own keys (or a local Ollama). It matches your problem against
  `fixtures/packages`, not against the hosted catalog.
- **No hosted API calls.** Nothing in this repository calls the JustFixIt
  Repair API.
- **Agent:** the agent embeds `packages/jfx-lang/grammar/jfx.gbnf` (shipped
  in `justfixit-agent` at the same path) to constrain local model output, and
  shares the schema, operation vocabulary and signature contract.
- **MCP server:** forwards tool requests to a Repair API and reuses
  `@justfixit/shared-types`. The TypeScript `justfixit-mcp` server passes the
  `confirmation_token` and matching `agent_id` for API approval, though API
  approval does not dispatch a repair directly to a local agent. The agent's
  native Rust MCP handler still omits `confirmation_token` and forwards to the
  API rather than invoking its local executor. End-to-end remote execution is
  not implemented through either adapter.

Architecture details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## OSS Author & Volunteer Guides

Start at the **[OSS Ecosystem Guides Hub](docs/public/OSS_ECOSYSTEM_GUIDES.md)** — every role works with **zero official JustFixIt signing keys**:

| Guide | What It Covers | Status |
| --- | --- | --- |
| [Draft JFX 1.0 Fixes with Your Own LLM (`OSS-2`)](docs/public/BYO_LLM_FIX_DRAFTING.md) | Use Ollama, OpenAI, Anthropic, Gemini, or `--print-prompt` with `jfx draft` | PR open (`jfx#39`) |
| [Community Catalog Taps (`OSS-4`)](docs/public/COMMUNITY_TAPS.md) | Publish Homebrew-style signed niche fix catalogs (`org.yourgroup.*`) | Phase 1 PR open (`cloud-ce#23`) |
| [Ephemeral Sandbox PR Test Runners (`OSS-6`)](docs/public/SANDBOX_PR_RUNNERS_ROADMAP.md) | Open RFC / help-wanted 4-phase roadmap ([`cloud-ce#26`](https://github.com/JustFixIt-AI/justfixit-cloud-ce/issues/26)) | Help Wanted (RFC) |
| [Volunteer Signed Read-Only Mirror (`OSS-1`)](docs/public/VOLUNTEER_MIRROR.md) | Zero-trust static mirror (`@justfixit/mirror-node`, ~2.4 MB disk) | PR open (`cloud-ce#21`) |
| [Small Business Private Repair Hub (`OSS-3`)](docs/public/SMALL_BUSINESS.md) | Fleet-only hub with canary rollouts, `0600` audit logs & MDM scripts | PR open (`cloud-ce#22`) |
| [Independent Transparency Witness (`OSS-5`)](docs/public/TRANSPARENCY_WITNESS.md) | Hash-chained equivocation/rollback/parity watchdog (`@justfixit/witness-node`) | PR open (`cloud-ce#24`) |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md),
[MAINTAINERS.md](MAINTAINERS.md), and the full rules in
[docs/public/CONTRIBUTING.md](docs/public/CONTRIBUTING.md). Language changes
(new operations, schema fields) must land in the TypeScript toolkit, all three
platform translators and the Rust runtime in `justfixit-agent` together.

Every commit must carry a
[Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/)
`Signed-off-by:` trailer (`git commit -s`). **No CLA is required.**

## Security reporting

Please do **not** open a public GitHub issue for a security vulnerability (for
example, a way to make a package pass verification, escape the operation
vocabulary, or reach a denied path). Follow [SECURITY.md](SECURITY.md): use
GitHub's Private Vulnerability Reporting (**Security** tab → **Report a
vulnerability**) or email `security@justfixit.ai`.

## Which licenses you submit under

Every pull request must include a
[Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/)
`Signed-off-by:` trailer (`git commit -s`). **No Contributor License Agreement
(CLA) is required.**

| What you contribute | License you submit under | Notes |
| --- | --- | --- |
| JFX toolkit source code (`packages/*`), schema, docs, and unit test fixtures | **Apache License 2.0** | See [LICENSE](LICENSE) and [NOTICE](NOTICE). |
| Community JFX fix packages submitted for the curated fix catalog | **CC BY-SA 4.0** | Submit unsigned (`content_hash` only); see [LICENSE-CC-BY-SA-4.0](LICENSE-CC-BY-SA-4.0) and [CATALOG_LICENSE_POLICY.md](docs/public/CATALOG_LICENSE_POLICY.md). |
| Brand names, logos, and mascot artwork | **Reserved** ([TRADEMARKS.md](TRADEMARKS.md)) | Not licensed under Apache-2.0; forks must replace brand assets. |

## Open source

| Component | Path | License |
| --- | --- | --- |
| JFX language toolkit | `packages/jfx-lang` | Apache-2.0 |
| Signing tooling | `packages/signing` | Apache-2.0 |
| Shared types | `packages/shared-types` | Apache-2.0 |
| AI-provider router | `packages/ai-providers` | Apache-2.0 |
| Trust anchor (public key) | `config/trust` | Apache-2.0 |
| Test fixtures | `fixtures` | Apache-2.0 (test data) |
| Guides and examples | `docs` | Apache-2.0 |

## Published licenses and governance

| Document / Resource | Purpose |
| --- | --- |
| [LICENSE](LICENSE) | Apache License 2.0 — source code, schemas, docs, and `fixtures/` test data |
| [LICENSE-CC-BY-SA-4.0](LICENSE-CC-BY-SA-4.0) | Creative Commons Attribution-ShareAlike 4.0 — curated JFX fix catalog data |
| [NOTICE](NOTICE) | Attribution notices for Apache-2.0 distributions |
| [TRADEMARKS.md](TRADEMARKS.md) | Brand names, logos, and mascot trademark policy |
| [GOVERNANCE.md](GOVERNANCE.md) | Project scope, review workflow, DCO, and release supply-chain rules |
| [MAINTAINERS.md](MAINTAINERS.md) | Active repository maintainers and ownership |
| [SECURITY.md](SECURITY.md) | Private vulnerability reporting, SLA, and in-scope security boundaries |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Community participation standards |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) / [sbom.cdx.json](sbom.cdx.json) | Third-party dependency licenses and CycloneDX SBOM |
| [justfixit.ai/support](https://justfixit.ai/support) | Support channels and help resources |
| [legal.justfixit.ai](https://legal.justfixit.ai) | Published Terms of Service, Privacy Policy, and Legal FAQ |

## License

- **Code:** Apache License 2.0 — [LICENSE](LICENSE), [NOTICE](NOTICE).
  Copyright 2026 JustFixIt.AI LLC.
- **Fix catalog:** the official, signed JFX fix catalog is published
  separately under **CC BY-SA 4.0** ([LICENSE-CC-BY-SA-4.0](LICENSE-CC-BY-SA-4.0)).
  Packages under `fixtures/` in this repository are Apache-2.0 test data.
- **Brand:** the JustFixIt name, logo and mascot are reserved; see
  [TRADEMARKS.md](TRADEMARKS.md).
- **Third-party dependencies** keep their own licenses:
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [sbom.cdx.json](sbom.cdx.json).
- **Legal, Terms of Service, and Privacy Policy:**
  [legal.justfixit.ai](https://legal.justfixit.ai).

Copyright 2026 JustFixIt.AI LLC.
