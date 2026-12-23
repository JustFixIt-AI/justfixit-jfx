## JFX 1.0 Fix Submission

- **Package ID:** `com.community.`
- **Submission Path:** `fixtures/community/<package_id>/<version>.jfx`
- **Target OS:** Windows / macOS / Linux
- **Closes Issue:** #
- **Generated via:** `[ ] justfixit.ai/convert` · `[ ] jfx convert` · `[ ] jfx import` · `[ ] Hand-authored`

### Checklist
- [ ] Placed at canonical path `fixtures/community/<package_id>/<version>.jfx`
- [ ] Unsigned submission (`signatures` contains only `content_hash` — maintainers sign upon approval)
- [ ] Validated locally with zero raw shell (`node scripts/validate-community-jfx.mjs fixtures/community/<package_id>/<version>.jfx` or <https://justfixit.ai/convert>)
- [ ] Non-empty restorative `rollback.steps` included (Rust `jfx-validate` parity)
- [ ] `metadata.license` set to `"CC-BY-SA-4.0"` with DCO sign-off (`git commit -s`)
