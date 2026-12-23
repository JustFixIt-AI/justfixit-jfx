# Community JFX Fix Submissions

This directory is the **single canonical submission path** for community JFX 1.0 fix packages in `JustFixIt-AI/justfixit-jfx`.

## File Layout

Place every new or updated package at:

```text
fixtures/community/<package_id>/<version>.jfx
```

Example:

```text
fixtures/community/com.community.windows-dns-flush/1.0.0.jfx
```

Use a reverse-DNS `package_id` (for example `com.community.<slug>` or `org.<you>.<slug>`) and a semver `<version>`.

## Submission Rules

Every file under `fixtures/community/` MUST:

1. Pass `@justfixit/jfx-lang` schema validation, 52-operation zero-shell vocabulary checks, and `--dry-run` translation for every declared platform (`windows`, `macos`, `linux`).
2. Pass Rust-parity rules enforced by `scripts/validate-community-jfx.mjs`:
   - `rollback.steps` is a **non-empty** array (even for low-risk or diagnostic fixes — include a restorative step or `LOG`).
   - `metadata.license` is `"CC-BY-SA-4.0"` (see [`docs/public/CATALOG_LICENSE_POLICY.md`](../../docs/public/CATALOG_LICENSE_POLICY.md)).
   - `signature_format`, if present, is `"ed25519"` (no `"rsa-sha256"`).
   - `signatures.platform` and `signatures.vendor` are **omitted** (community PRs submit unsigned drafts only — maintainers review, test, and sign accepted releases).
   - `signatures.content_hash` is present and matches the canonical RFC 8785 SHA-256 digest of the package payload.
3. Be committed with DCO sign-off (`git commit -s`).

## Validate Locally Before Opening a PR

```sh
pnpm build
node scripts/validate-community-jfx.mjs fixtures/community/<package_id>/<version>.jfx
```

You can also generate a compliant draft in the browser at <https://justfixit.ai/convert> or with `jfx convert` / `jfx import`.

## Automated PR Feedback

Pull requests touching `fixtures/community/**/*.jfx` trigger the fork-safe validation workflow ([`community-jfx-pr.yml`](../../.github/workflows/community-jfx-pr.yml)), which writes a summary to the GitHub Actions job summary and posts/updates a PR comment via the separate [`community-jfx-pr-comment.yml`](../../.github/workflows/community-jfx-pr-comment.yml) `workflow_run` workflow (no secrets are exposed to fork PRs).
