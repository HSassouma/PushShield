# Changelog

All notable changes to PushShield are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The engine version and the JSON `schemaVersion` are versioned independently.

## [Unreleased]

### Added

- Extension icon (`vscode-extension/icon.png`, 128×128 PNG), declared in `package.json`, copied by `scripts/package-vsix.sh`, and bundled into all seven packages.
- `docs/RELEASE-NOTES-v0.1.0.md`: the v0.1.0 release notes, including the per-target runtime table, hosted CI run URLs, integrity commands, and the full limitation disclosure set.
- `.github/workflows/publish.yml`: Marketplace publication via Trusted Publishing (OIDC, `id-token: write` on the publish job only, no GitHub environment, no stored credential). Manual `workflow_dispatch` only; `confirm_publish` defaults to false, so the default run validates and packages without publishing. It rebuilds and verifies all seven packages, then publishes the six platform-specific VSIXs with one `vsce publish --oidc --packagePath` call each (`--target` is invalid with `--packagePath`). The universal package is never published. Never run; it requires a Trusted Publishing policy. See `docs/MARKETPLACE-TRUSTED-PUBLISHING.md`.
- `docs/MARKETPLACE-TRUSTED-PUBLISHING.md`: the Trusted Publishing architecture, exact policy values, dry-run and release procedure, verification, and authentication troubleshooting.
- `scripts/verify-vsix.mjs`: verifies the release directory in one place — seven packages, a well-formed `SHA256SUMS`, matching checksums, every bundled engine against its per-package manifest, the engine count per package, and the target platform each VSIX declares in its identity. Used locally, by the CI packaging job, and by the publish workflow.
- Recorded the hosted CI evidence in `docs/VALIDATION-2026-12-03.md` §13 and `AUDIT.md` §11.
- `.gitattributes` pins `eol=lf`, so a Windows checkout can no longer rewrite the Go sources (breaking gofmt) or the POSIX shell scripts. The shell scripts are committed with the executable bit set.

- `docs/GITHUB-RELEASE-CHECKLIST.md`: exact manual steps for the first commit, repository creation, hosted CI verification, tag/release assets, signing, Marketplace publication, and rollback.
- Documented the absence of a hook wall-clock scan timeout, with its impact, recovery and deferred hardening task (`SECURITY.md` §7 item 18, `ARCHITECTURE.md` §14, `README.md`).
- Adversarial security suite (`internal/security`): hostile hook input, engine exit-code matrix, missing engine, chained-hook failures, concurrent pushes, concurrent hook installs, Unicode paths/refs, config-weakening attacks, oversized lines, binary credential containers, and end-to-end secret-leak checks across stdout, stderr and the report file.
- Reproducible performance harness (`internal/perf`, gated by `PUSHSHIELD_PERF=1`): small incremental, medium, 500-commit/62 MB, many-files-clean, many-files-secrets, large-files, and multi-ref workloads; reports p50/p95, MB/s, allocations, Git subprocess count, live heap, and peak RSS on Windows.
- Extension-host integration test improvements: consent buttons are now selected from the actual notification items, a single host can be run with `PUSHSHIELD_ONLY=corrupt`, and failures dump the observed notifications.
- CI jobs for the race detector (Ubuntu, cgo available), five fuzz targets, the labeled accuracy corpus, the adversarial suite, and packaging/checksum verification; the performance harness runs on `workflow_dispatch`. All of these have now passed on hosted runners.
- Labeled corpus expanded from 69 to 77 cases with PKCS#8, PGP and DSA key material, a GitHub PAT in a `.env` file, a JWT in a Cookie header, and digest/data-URI negatives.
- Planning baseline: `ARCHITECTURE.md`, `SECURITY.md`, `docs/JSON-CONTRACT.md`, `ROADMAP.md`.
- `TASKS.md` task board covering phases P0–P18 with task IDs, dependencies, acceptance criteria, and gates.
- `docs/OPEN-QUESTIONS.md` decision register for owner sign-off.
- `README.md` project overview and `CHANGELOG.md`.

### Changed

- `.gitignore` now refuses local agent state, `.env` files (except committed examples), key/certificate containers, npm/Go workspace scratch, and the generated `vscode-extension/engine/manifest.json`, on top of the existing build/package rules.
- The corpus test now enforces the stated product targets (recall ≥ 95%, FPR ≤ 5%) and per-rule recall, instead of looser 90%/10% regression floors.
- Overlap resolution in the scanner buckets findings by line instead of comparing every candidate against every accepted finding. The 3.2 MB large-file workload dropped from 19.1 s to 1.22 s with identical findings.
- `install-hook` and `uninstall-hook` serialize across processes with a lock file; concurrent installs no longer fail with an internal error on Windows.
- VS Code commands wait for extension initialization, so invoking one during provisioning no longer reports a spurious "scanner unavailable"; the provisioning failure reason is retained and shown.
- A deleted or corrupted engine-store copy is re-provisioned from the verified bundle, so hook removal is not blocked by a missing engine.
- P0 review (2026-11-30): owner approved the architecture direction and decisions Q2, Q3, Q4, Q6, Q7, Q14, Q21, Q22. Decisions folded into the architecture, security model, JSON contract, roadmap, and task board.
- Configuration merge is now asymmetric: repository config may only tighten policy; relaxations require user-level config. `failClosed` is no longer repo-controllable.
- Tag pushes are explicitly in scope for scanning.
- Engine distribution revised (2026-12-01): the Go engine is **bundled inside the extension** and provisioned by it, so installing PushShield is one step — no Go toolchain, separate CLI, manual download, or executable path. Per-target packaging, an engine store, integrity verification, and fail-closed degradation replace the earlier separate-install design. Supersedes the 2026-11-30 "not bundled" decision and settles the executable-discovery question.
- Detection-quality and performance targets are documented as targets gated on reproducible measurement, not as claims.
- Implemented the Go engine: CLI commands, push-range resolution (create/update/delete/tags/force-push/multi-ref), streaming per-commit diff extraction, pattern + entropy + context detection, allowlists, asymmetric config merge, policy, masking, deterministic JSON reports, and the managed pre-push hook lifecycle (install/refresh/status/uninstall, chained-hook preservation, linked-worktree support).
- Implemented the VS Code extension: bundled-engine provisioning with SHA-256 verification and executable-bit handling, engine client with timeout and sanitized stderr, findings tree, diagnostics, status bar, consent-gated hook setup, and last-report loading.
- Added Go unit, integration, CLI, and end-to-end tests (real bare remotes) plus Node tests for provisioning and the engine client; added a scanner benchmark.
- Added packaging automation for the six supported targets plus a universal fallback, with a generated per-package integrity manifest and `SHA256SUMS`.

### Fixed

- `--report-file` was rejected as "outside the git directory" when the same directory was reached through a symlink (macOS `/var` → `/private/var`) or a Windows 8.3 short name; containment is now decided by file identity. The corresponding `gitx` test compares directories the same way.
- Concurrent `install-hook` runs could still fail with an internal error on Windows when the exclusive lock create raced a lock delete and Windows reported access-denied instead of already-exists; that case is now treated as contention and retried within the bounded wait.
- A cloned repository could allowlist a high-severity rule (e.g. `aws-access-key-id`) through `.pushshield.json` or `.pushshieldignore` and let its own key leak. Repository-sourced rule, path and value suppressions are now refused for every blocking severity; only user-level configuration may suppress them.
- Binary credential containers (`.p12`, `.pfx`, `.jks`, `.keystore`, `.kdbx`, `.ppk`, `.gpg`, `.mobileprovision`, …) were skipped with only a warning and could be pushed. They are now marked unscanned, so `strictLargeFiles` (default true) blocks them.
- A corrupt-engine activation failure surfaced only a generic "scanner is unavailable" message; the SHA-256/provisioning cause is now included.
- The extension could report "scanner unavailable" when a command ran while initialization was still verifying the engine.
- Deletion pushes (`(delete)` stdin line) are accepted instead of rejected as malformed.
- `install-hook` works in linked worktrees while still refusing arbitrary `core.hooksPath` paths outside the repository.
- A managed hook with missing install state is no longer overwritten silently.
- Chained user hooks with non-`sh` shebangs run through their own interpreter.
- `scan --show-scope --json` emits exactly one JSON document; `version` rejects stray arguments.
- An explicit `--report-file` write failure is reported as an error rather than a silent success.
- Commit OIDs are verified with one `git cat-file --batch-check` process instead of one per commit.
- Detection now uses declared required-literal prefilters; the 20k-added-line benchmark dropped from ~870 ms to ~65 ms (~13x) with an equality test proving identical matches.

### Fixed (hosted CI)

- `gofmt` and the packaging job failed on `windows-latest` because the checkout rewrote Go sources with CRLF and dropped the scripts' executable bit; `.gitattributes` now pins `eol=lf` and the scripts are committed executable (`0894659`).
- The engine matrix failed on `macos-latest` and `windows-latest`: test and containment checks compared paths as strings, so macOS `/var` → `/private/var` and Windows 8.3 short names failed, and a Windows hook-lock create could race a delete. Containment now uses file identity and the lock treats access-denied as contention (`e263d54`).
- All five fuzz matrix jobs rendered as `Fuzz smoke (Object)` because the job name interpolated the whole matrix object; the name now uses `matrix.pkg` and `matrix.fn`.

### Security

- Verified fail-closed behavior for engine exit codes 1/2/5/10/42 and a vanished engine; only exit 0 allows a push.
- Verified that repository configuration cannot disable entropy, context analysis, `strictLargeFiles`, `failClosed`, or lower `minConfidence`/`blockSeverities`.
- Documented `git push --no-verify` as Git's own bypass (a test asserts the limitation) and recorded the absence of a wall-clock scan timeout as a liveness, not bypass, risk.
- Documented masking, fail-closed semantics, threat model, config trust rules, and accepted v1 limitations.
- Added objective O8: repository-supplied configuration cannot weaken protection.
- Added objective O9 and threat T8 for the bundled engine: only the hash-verified binary from the extension package is executed, never one discovered on `PATH`, in the workspace, or in a setting; same-user tampering of the engine store is documented as an accepted residual risk.
- Documented the bundled-engine limitations: unsigned v1 binary (signing still open), no independent engine update channel, and an explicit unsupported state for platforms outside the six-target matrix.

## Release history

- **v0.1.0 — 2026-12-04.** First public release: <https://github.com/HSassouma/PushShield/releases/tag/v0.1.0>, tagged on `1538d46`. Seven VSIX packages (six targets plus a universal sideload fallback) and `SHA256SUMS`, all unsigned, with verified per-package engine hashes. No Marketplace publication.
