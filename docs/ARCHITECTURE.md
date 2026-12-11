# Architecture: JFX toolkit

How the TypeScript JFX toolkit is organised, how a package moves from a draft
to an executed fix, and where the trust decisions are made. Grounded in the
code at export commit `9287c6a146e6`; unconfirmed points are marked
**TODO**.

## 1. Big picture

```mermaid
flowchart LR
  subgraph Author
    D[Draft package<br/>my-fix.jfx.json]
  end
  subgraph justfixit-jfx
    V[validator.ts<br/>schema + semantics]
    P[parser.ts<br/>op lines, denied paths]
    DR[dry-run.ts<br/>plan per OS]
    SC[signature-contract.ts<br/>content_hash, Ed25519]
    I[interpreter.ts + executor.ts<br/>reference runner]
    SG[packages/signing<br/>Sigstore, KMS, TUF]
    AI[packages/ai-providers<br/>optional]
  end
  subgraph Maintainers
    K[(official private key)]
    CAT[signed catalog]
  end
  subgraph justfixit-agent
    RJ[crates/justfixit-jfx<br/>Rust runtime]
    AG[agent: safety, snapshot,<br/>execute, rollback]
  end
  D --> V --> P
  V --> DR
  D --> SC
  K --> SC
  SC --> CAT
  CAT --> RJ --> AG
  I -.reference / authoring only.-> I
  AI -.optional diagnosis.-> I
```

The toolkit is where packages are **written and checked**. Users' machines run
packages through the **Rust runtime** in `justfixit-agent`, which implements
the same schema, vocabulary and signature contract.

## 2. Package map

| Package | Depends on (runtime) | Role |
| --- | --- | --- |
| `@justfixit/shared-types` | – | `JfxPackage`, `JfxMetadata`, `JfxSignatures`, `JfxProvenance`, `ExecutionResult`, … |
| `@justfixit/jfx-lang` | `shared-types`, `signing`, `canonicalize`, `zod` (dev: `ai-providers`, `tsx`) | Schema, validator, parser, 52 operations, translators, dry-run, interpreter, executor, Ed25519 + Hybrid v2 signature contract, fail-closed `jfx` (`cli`) & `justfix` CLIs, pure `node:crypto` `keygen`/`sign`/`verify`, grammar |
| `@justfixit/signing` | `shared-types`, `sigstore`, `tuf-js`, `@google-cloud/kms` | Cloud/CI signing: Hybrid v2 (`ML-DSA-87 + ECDSA P-384`), Sigstore keyless (Fulcio cert + Rekor log), KMS platform co-sign, TUF delegations, Merkle trees, vendor formats (Authenticode, Apple notarization, GPG), revocation |
| `@justfixit/ai-providers` | `zod`, `@opentelemetry/api` (peers: `@anthropic-ai/sdk`, `firebase-admin`) | Provider registry and router with cost tracking and circuit breaking; `createCommunityRouter` (inference disabled or loopback Ollama only); token stores (memory, Firestore) |

Build order (`pnpm build`): shared-types → ai-providers → signing → jfx-lang.

## 3. Inside `jfx-lang`

```mermaid
flowchart TB
  SCH[schema/jfx-package.schema.json]
  VAL[validator.ts]
  PAR[parser.ts]
  OPS[operations/*<br/>registry: 52 ops]
  DEN[config/denied-paths.ts]
  PLT[platform/windows.ts<br/>macos.ts linux.ts]
  DRY[dry-run.ts]
  INT[interpreter.ts]
  EXE[executor.ts]
  SIG[signature-contract.ts]
  CLI[cli.ts]
  JF[justfix.ts]
  FC[fixture-catalog.ts]
  AD[ai-diagnose.ts]
  VAL --> SCH
  VAL --> PAR
  PAR --> OPS
  PAR --> DEN
  DRY --> VAL
  DRY --> PLT
  INT --> PLT
  INT --> EXE
  CLI --> VAL
  CLI --> DRY
  CLI --> INT
  JF --> FC
  JF --> AD
  JF --> SIG
  JF --> DRY
  JF --> INT
```

| Module | What it does |
| --- | --- |
| `schema/jfx-package.schema.json` | JSON Schema: required top-level keys, metadata enums, step shape, provenance. |
| `validator.ts` | `validatePackage`: schema check plus semantic checks (every `op` is a known operation for the declared platforms, arguments match the operation's pattern, safety constraints). Returns `{ valid, errors[{path, message}] }`. |
| `parser.ts` | `parseOperation` / `parseAndValidate`: splits `OP args [→ $var] [ON_FAIL X]`, checks against the registry, rejects sensitive paths (`isSensitivePath`). |
| `operations/` | One file per category; each operation declares `category`, `riskLevel`, `platforms`, `argSchema` (min/max args + regex), `producesVariable`. `RUN_SYSTEM_TOOL` is limited to `WHITELISTED_SYSTEM_TOOLS`. Registry is frozen. |
| `platform/*.ts` | Translate an operation into a concrete `{executable, args, elevated}` for Windows, macOS or Linux. |
| `dry-run.ts` | `dryRunPackage(pkg, platform)`: plan with translated commands, human descriptions, per-step risk, overall risk score (0–100) and time estimate. Executes nothing. |
| `interpreter.ts` | Runs steps in order with `on_fail` semantics (`CONTINUE`, `ABORT`, `ROLLBACK`, `LOG_WARNING`, `RETRY`), rollback, `IF`/`END_IF`, `$variable` capture and substitution, per-step timeout (default 300 s), step events. |
| `executor.ts` | `createRealExecutor`: `child_process.execFile` (no shell), executable allowlist, dangerous-pattern rejection (`curl … | sh`), `sudo` for elevated steps on macOS/Linux, `skipElevated` for `--no-sudo`. |
| `signature-contract.ts` | `computeContentHash`, `signContentHash`, `verifyEd25519`, `verifyPackage`, `derivePublicKeyHex`. |
| `cli.ts` | Dry-run by default (verifying declared `content_hash`), pure `node:crypto` `keygen`/`sign`/`verify` subcommands, and fail-closed `--execute` requiring validation + cryptographic signature check (`--trusted-key` / `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` / production key) + interactive TTY `"yes"` confirmation before printing `Mode: REAL`. |
| `justfix.ts` | Natural-language front end with the exact same fail-closed contract as `cli.ts`: dry-run by default, no `--auto-approve`, no `[Y/n]` default-yes, no `dev-trusted-pubkey.hex` fallback; requires `--execute`, valid signature under a trusted key, and TTY `"yes"` confirmation. |
| `fixture-catalog.ts` | Loads and summarises fixture packages, with a failure report. |
| `grammar/jfx.gbnf` | GBNF grammar for llama.cpp-style constrained generation; embedded by the Rust agent's generator. **TODO:** older shape than the schema. |

## 4. Data flow: diagnose → fix → sign → apply

```mermaid
sequenceDiagram
  autonumber
  participant Au as Author
  participant TK as jfx-lang (this repo)
  participant Mt as Maintainers
  participant Cat as Signed catalog
  participant Ag as Local agent (Rust)
  Au->>TK: write package (unsigned, content_hash only)
  TK->>TK: validatePackage + parseAndValidate
  TK->>TK: dryRunPackage for each platform
  Au->>Mt: pull request
  Mt->>Mt: review, real-machine tests
  Mt->>TK: computeContentHash + signContentHash (official key, offline)
  Mt->>Cat: publish signed package + catalog index
  Ag->>Cat: periodic sync (hash check)
  Ag->>Ag: load_verified: Ed25519 under compiled-in key, else reject
  Ag->>Ag: diagnose: signature match → local model → hosted API (optional)
  Ag->>Ag: consent, safety pipeline, snapshot/backup
  Ag->>Ag: execute steps, verify, roll back on failure
```

Steps 1–4 happen in this repository. Steps 6–7 (signing and catalog release)
use maintainer-only tooling that is not part of this snapshot (**TODO:**
publish the catalog build format). Steps 8–12 are in `justfixit-agent`; see
its `docs/ARCHITECTURE.md`.

The `justfix` CLI here is a self-contained, local version of the same loop
for development: fixtures instead of the catalog, the TypeScript interpreter
instead of the Rust runtime.

## 5. Trust boundaries

| Boundary | Rule | Where |
| --- | --- | --- |
| Package content is untrusted until verified | Recompute `content_hash` from canonical JSON; never trust the declared hash alone. | `verifyPackage` |
| The package cannot choose its algorithm | Only `signature_format` `ed25519` (or absent) is accepted. | `verifyPackage` |
| The package cannot choose its key | The verifier passes the trusted key in; keys named in the package are ignored. | `verifyPackage(pkg, trustedPublicKeyHex)` |
| Operations are a closed set | Unknown operations, wrong platforms and bad arguments fail validation. | `validator.ts`, `parser.ts`, `operations/` |
| Sensitive paths | Denied for all file operations. | `config/denied-paths.ts`, `parser.ts` |
| Process launch | `execFile` with an executable allowlist, no shell. | `executor.ts` |
| Model output | Treated as a suggestion: `justfix` still verifies the chosen package and asks for confirmation; the Rust agent constrains generation with the grammar and re-validates. | `justfix.ts`, agent |
| Test vs official keys | `fixtures/dev-trusted-pubkey.hex` and demo keys are test-only and never trusted by default. Official key: `config/trust/jfx-production-public-key.hex` (public half only). | `config/trust/README.md` |
| `cli` and `justfix` | Dry-run by default (`content_hash` verified). Real execution requires `--execute`, cryptographic signature verification under a trusted key, and explicit interactive TTY `"yes"` confirmation. | `cli.ts`, `justfix.ts` |

## 6. Update and release flow

- **Today:** build from source; `@justfixit/jfx-lang` is `"private": false` with a `jfx` bin (`dist/cli.js`), not published to npm yet.
- Pull requests are checked by GitHub Actions CI on GitHub-hosted runners with no secrets; see [RELEASE_STATUS](public/RELEASE_STATUS.md).
- Official fix packages are released through the signed catalog, not through
  this repository. The agent's catalog sync and bootstrap are described in
  `justfixit-agent`.
- Source snapshots come from the maintainers' private monorepo through an
  allowlist export with a private-reference check and secret scan
  (`EXPORT_MANIFEST.json`). History is not published.

## 7. Extension points

| You want to | Touch |
| --- | --- |
| Add an operation | `operations/<category>.ts` (definition), all three `platform/*.ts` translators, `schema/jfx-package.schema.json` if the schema enumerates it, tests in `tests/operations/`, the Rust runtime (`justfixit-agent/.../justfixit-jfx/src/operations.rs` and platform translators) and `grammar/jfx.gbnf`. |
| Add a platform | A new translator in `platform/`, `Platform` type, schema enums, and every operation's `platforms` list. |
| Use your own trust root | Pass your public key to `verifyPackage`; set `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` for `justfix`; build the agent with `JUSTFIXIT_BUILD_TRUSTED_KEY_FILE`. |
| Plug in a model | Pass your own `DiagnoseComplete` function to `diagnoseWithAI`, or add a provider in `ai-providers/src/providers/` and register it in `registry.ts`. |
| Add a signing layer | `packages/signing` (Sigstore, TUF, KMS modules are independent). |

## 8. Testing

- `packages/jfx-lang/tests/`: parser, validator (and edge cases), interpreter,
  dry-run, signature and signature contract, golden vector, provenance,
  fixture catalog, AI diagnosis (mocked), end-to-end lifecycle, per-operation
  tests.
- `packages/signing/tests/`: Sigstore, TUF, Merkle, platform co-sign (mocked),
  vendor formats, revocation.
- `packages/ai-providers/tests/`: router, registry, circuit breaker,
  community router, cost tracker, token store, model ids.
- `fixtures/signing/golden-vector*.json` is shared with the Rust runtime's
  tests so both implementations agree byte for byte.

## 9. Glossary

| Term | Meaning |
| --- | --- |
| **JFX** | JustFixIt's constrained, JSON-based fix language. |
| **Package** | One fix: metadata, diagnostics, prerequisites, execution, rollback, verification, signatures, optional provenance. |
| **Operation (op)** | One allowed action, written as a single line, e.g. `RESTART_SERVICE 'dnscache'`. |
| **Translator** | Code that turns an operation into a concrete command for one OS. |
| **Dry run** | Producing the translated plan without running it. |
| **on_fail** | What to do if a step fails: `CONTINUE`, `ROLLBACK`, `LOG_WARNING`, `ABORT`, `RETRY`. |
| **content_hash** | `sha256:` over RFC 8785 canonical JSON of the package minus `signatures`. |
| **JCS** | JSON Canonicalization Scheme, RFC 8785. |
| **Platform signature** | Maintainers' Ed25519 signature over the `content_hash` string. |
| **Vendor signature** | A signature by a software or hardware vendor, used if no platform signature is present. |
| **Trust anchor** | The public key a runtime trusts; compiled into the agent. |
| **Tier** | `vendor`, `community`, `experimental` trust classes; mirrored in `fixtures/structured/<tier>/`. |
| **Provenance** | Who produced a package (`generated_by`). |
| **GBNF** | Grammar format used by llama.cpp to constrain model output. |
| **Sigstore / Fulcio / Rekor / TUF** | Keyless signing service, its certificate authority, its transparency log, and The Update Framework for delegated trust. |
