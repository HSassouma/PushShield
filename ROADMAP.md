# PushShield — Development Roadmap

Status: **validation phase** (owner authorized 2026-12-01). P0-T07 is closed; the engine, extension, and packaging are implemented and Windows x64 runtime-verified. Detection accuracy, adversarial testing, fuzzing, performance, and the Extension Development Host have measured evidence in `docs/VALIDATION-2026-12-03.md`. Remaining gates: Linux/macOS runtime, the race detector on a cgo host, code signing, and hosted CI execution. Effort estimates are indicative, not commitments.

Companion documents: `ARCHITECTURE.md` (design), `SECURITY.md` (security model), `docs/JSON-CONTRACT.md` (interface), `TASKS.md` (live task board with IDs and statuses), `docs/OPEN-QUESTIONS.md` (decision register).

## Approved decisions carried through this roadmap

Owner-approved 2026-11-30 (full text and rationale in `docs/OPEN-QUESTIONS.md`):

| Decision | Effect on the plan |
|---|---|
| Fail-closed non-negotiable (Q3) | P8/P10 enforce it; only user-level config may relax it. |
| Repository config tightens only (Q4) | P2-T04 merges asymmetrically; P8-T04 tests rejected relaxations. |
| Tag pushes scanned (Q6) | P3-T04/P3-T08 cover tags; P10-T08 includes a tag push. |
| Existing hooks preserved byte-for-byte and run first (Q7) | P10-T02/P10-T08 chain and verify order. |
| MIT License (Q14) | P1-T01 and P17 artifacts. |
| 95% recall / ≤5% FPR as initial targets, gated on a reproducible dataset and methodology (Q2) | P6-T02/P6-T06/P6-T07. |
| Performance budgets 1.5 s / 30 s / 512 MB, gated on defined benchmark conditions (Q21) | P14-T01/T05/T06. |
| **Engine bundled in the extension** (Q22, revised 2026-12-01) | P11 provisions and verifies the bundled binary; P15 validates per-platform packaging and permissions; P17 cross-compiles, packages one target per `.vsix`, and tests the packaged extension per platform. Supersedes executable discovery (Q15) and manual path refresh (Q10). |

---

## How to read this roadmap

Each phase has a **single objective**, produces **verifiable deliverables**, and ends at a **gate** — no phase starts before its dependencies' gates pass. Acceptance criteria are testable statements, not descriptions. "Definition of Done" applies in addition to acceptance criteria.

Global working rules:

- One task = one reviewable change set, implemented and tested before the next.
- Every detection change ships with positive and negative fixtures.
- Every failure path is exercised by a test before the phase closes.
- `TASKS.md` is updated at the start and end of every work session.

---

## Phase P0 — Requirements, Risk Analysis & Architecture Baseline

**Objective:** Convert the specification into an approved, buildable technical design.

**Dependencies:** none.

**Tasks (detail in `TASKS.md`):**
1. Inventory requirements and classify as must/should/out-of-scope.
2. Identify ambiguities, conflicts, and unstated edge cases.
3. Analyze push-range correctness scenarios (new branch, force push, multi-ref, add-then-remove, tags, deletions).
4. Decide engine boundaries, hook strategy, config format, report contract, exit codes.
5. Write `ARCHITECTURE.md`, `SECURITY.md`, `docs/JSON-CONTRACT.md`, `ROADMAP.md`, `TASKS.md`, `README.md`, `CHANGELOG.md`.
6. Record open questions requiring owner decisions.

**Deliverables:** the documents above, with a decision log and explicit open questions.

**Acceptance criteria:**
- Every functional requirement in the brief maps to at least one phase/task ID.
- Push-scope algorithm is specified precisely enough to implement without further design (including tag pushes).
- JSON contract is complete for all commands, including error and fail-closed cases.
- Known limitations are documented and accepted explicitly.
- Open questions are listed with recommended defaults.

**Testing:** none (documentation), but each acceptance statement is reviewed against the brief.

**Definition of Done:** owner approval of architecture + contract + roadmap; open questions answered or explicitly deferred. ✅ Met on 2026-11-30: direction approved, 8 questions decided, the remaining 14 deferred with recorded defaults (`docs/OPEN-QUESTIONS.md`). Re-reviewed on 2026-12-01 when the owner reversed Q22 (engine bundled in the extension); that revision settles Q10 and Q15 and leaves 12 open items with defaults. P0 stays closed for planning, while the explicit P1 go-ahead (P0-T07) is still outstanding.

---

## Phase P1 — Repository & Tooling Foundation

**Objective:** A clean, reproducible project skeleton with CI-ready tooling and zero product logic.

**Dependencies:** P0.

**Tasks:**
1. `git init`, default branch, `.gitignore`, `.editorconfig`, MIT `LICENSE` (Q14).
2. `go.mod` (module path `github.com/<owner>/pushshield`, Go version pinned), directory skeleton per `ARCHITECTURE.md` §10.
3. `Makefile`/task scripts for build, test, lint, cross-compile (POSIX-compatible; Windows via Git Bash).
4. Lint/format policy: `gofmt`, `go vet`, `staticcheck` (optional), ESLint + Prettier for the extension.
5. CI baseline: GitHub Actions running build + unit tests on ubuntu/macos/windows, Node setup for extension.
6. Versioning strategy (`-ldflags` injected version/commit/date) and `CHANGELOG` convention.

**Deliverables:** compiling empty binary (`pushshield version` stub acceptable only as a placeholder flagged incomplete), passing CI on all three OSes, documented local setup.

**Acceptance criteria:**
- Fresh clone builds and tests with one documented command per OS.
- CI fails on formatting/vet errors.
- No product behavior exists yet beyond argument parsing stub.

**Testing:** CI matrix green; `go test ./...` (no tests yet, must not fail).

**DoD:** reproducible builds on all three OSes; branch protection and PR checklist documented.

---

## Phase P2 — Go CLI Foundation

**Objective:** Stable command surface, configuration loading, and exit-code plumbing — no detection yet.

**Dependencies:** P1.

**Tasks:**
1. Command router: `version`, `scan`, `install-hook`, `uninstall-hook`, `config`; `--help`, `--json` global behavior.
2. `internal/cli` with table-driven flag parsing (stdlib `flag` with subcommands, or a tiny hand-rolled parser — decide and document).
3. Exit-code constants and a single `Run() error` → code mapping; panic recovery.
4. Logging: stderr only, levels, `--verbose`, no secret-bearing fields by construction.
5. Config discovery + merge + strict validation (`internal/config`), `config get/set/list`, atomic writes.
6. `version` with build metadata and `--json` envelope per contract.

**Deliverables:** runnable CLI skeleton, versioning, config subsystem with tests.

**Acceptance criteria:**
- `pushshield version --json` validates against the contract.
- Unknown commands/flags → exit 2 with `E_USAGE` and no stack trace.
- Config merge is asymmetric and tested: defaults + user config set the floor, repository config may only tighten, a repository-supplied relaxation is ignored, warned about, and recorded; unknown keys rejected with the key path in the message.
- No command mutates files without an explicit write command.

**Testing:** table-driven CLI tests, config precedence/validation tests, exit-code tests, golden output tests.

**DoD:** all tests pass on three OSes; `--help` output accurate; no TODOs in reviewed paths.

---

## Phase P3 — Git Integration & Push Scope Resolution

**Objective:** Correctly determine exactly which commits are being pushed, from hook stdin and CLI context.

**Dependencies:** P2.

**Tasks:**
1. `internal/gitx`: shell-free Git execution, hardened env, timeout, NUL parsing, typed errors.
2. Repository discovery: `rev-parse --show-toplevel`, `--git-dir`/`--git-common-dir`, worktree handling.
3. Hook stdin parser (local ref/oid, remote ref/oid), CRLF tolerance, malformed-line handling.
4. Scope strategies: create/update/delete/tag (annotated tag peeled to its commit)/multi-ref, dedupe, `--not --remotes=<remote>`, `remote..local`.
5. Verification pass: OID existence, merge-commit first-parent rule, root commit handling.
6. CLI-derived scope when no hook input (current branch upstream; `--from/--to` overrides for testing).
7. Diagnostics: `pushshield scan --dry-run`-style scope listing (`--show-scope`) without detection.

**Deliverables:** scope resolver with fixture repositories and recorded expected commit sets.

**Acceptance criteria:**
- New branch: includes every commit reachable locally but not from that remote; excludes remote-only commits.
- Existing branch: exactly `remote..local`; force-push handled without including discarded commits.
- Multi-ref push: union, deduplicated, each commit scanned once.
- Deletions: no commits, allowed, no Git error.
- Tag pushes: commits reachable from the tag but not from the remote are scanned; a tag on already-pushed commits scans nothing and is allowed.
- Working-tree changes never influence the scope.
- Malformed hook input → exit 2 (fail closed upstream).

**Testing:** fixture repos generated by script (bare remote + clones); table tests per scenario; property test that scope ⊆ `rev-list local` and ⊇ commits added by the push.

**DoD:** scope correctness proven by fixtures, not manually inspected; every scenario in ARCHITECTURE §4 has a test.

---

## Phase P4 — Diff & Content Extraction

**Objective:** Extract the added lines of every commit in scope with accurate file/line/column metadata, safely and efficiently.

**Dependencies:** P3.

**Tasks:**
1. Streaming `git log -p -U0` parser with record delimiters; hunk line accounting.
2. Handle CRLF, missing trailing newline, quoted/Unicode paths, renames, mode changes, empty files.
3. Binary/LFS detection and skip policy; large-file/line limits with warnings.
4. Path validation and normalization (relative, `/` separators, reject traversal).
5. Multi-line secret window (PEM blocks) with bounded buffer.
6. Extraction telemetry counters for the report (`filesInspected`, `addedLinesInspected`, `patchBytes`).
7. Fuzz tests for the diff parser.

**Deliverables:** extraction library + fixture patch corpus + fuzz corpus.

**Acceptance criteria:**
- Line numbers match the post-commit file for every added line in fixtures.
- A secret on line 1,000 of a patch is located exactly; deleted lines are never scanned.
- Rename-only commits produce zero added lines (unless content changed).
- Binary files are skipped with a warning, never decoded as text.
- Path traversal fixtures are rejected before any read.
- Fuzz target runs 60 s with no crash or unbounded memory growth.

**Testing:** golden patch→records tests, fuzzing, adversarial path fixtures, large-patch memory test.

**DoD:** parser covered ≥ 90% of branches; no panics on fuzz corpus.

---

## Phase P5 — Detection Engine Core & Pattern Rules

**Objective:** A modular, data-driven detection engine with accurate pattern rules for the required credential families.

**Dependencies:** P4.

**Tasks:**
1. Rule interface and registry; rule metadata (id, category, severity, confidence, remediation).
2. Match normalization and overlap resolution (longest/most-specific rule wins; document precedence).
3. Pattern rules v1: OpenAI, GitHub (PAT/app/OAuth), AWS access key ID + secret, Google API key/service account, Stripe, Slack, Discord webhook, JWT, private key headers, DB URIs, generic assignments, bearer tokens.
4. Offline structural validators where feasible (prefix/length/charset/checksum).
5. Deterministic finding construction (IDs, masking hook-in, per-commit attribution).
6. Rule authoring guide + fixture convention.

**Deliverables:** engine + rules + per-rule fixture sets (positive, negative, edge).

**Acceptance criteria:**
- Each rule has ≥ 3 positive and ≥ 3 negative fixtures, including realistic placeholders.
- No rule matches its own fixtures' allowlisted examples (P7 dependency, tracked).
- Overlapping rules produce one finding per (rule, location) with documented precedence.
- Every finding has a category, severity, confidence, and remediation text.
- Rule regexes compile at startup; malformed rule fails fast with rule ID.

**Testing:** table-driven rule tests, regex performance tests (no catastrophic backtracking), determinism test (same input → same IDs).

**DoD:** all rule families from the brief implemented; fixture coverage mandatory in review.

---

## Phase P6 — Entropy, Context & Detection Accuracy

**Objective:** Detect unknown-format secrets via entropy and context without turning the tool into a noise generator.

**Dependencies:** P5.

**Tasks:**
1. Shannon entropy implementation + charset classification (hex/base64/base62/alnum).
2. Threshold calibration corpus (secrets vs hashes, UUIDs, minified code, base64 assets, lockfile integrity hashes).
3. Context analyzer: assignment targets, keyword proximity, file-type weighting, placeholder markers.
4. Scoring model combining detector strength + context → confidence; severity caps.
5. Suppression-by-evidence: lockfiles, checksums, `integrity` fields, test data paths (reported, not hidden).
6. Accuracy benchmark harness: labeled corpus, measured precision/recall per rule, plus a written methodology (dataset provenance, sample counts, counting rules) so the 95%/5% targets can be evaluated rather than assumed.

**Deliverables:** calibrated entropy/context detectors + benchmark report with numbers.

**Acceptance criteria:**
- Defaults reach the initial targets — ≥ 95% recall, ≤ 5% false-positive rate — on a committed, reproducible labeled corpus with a documented measurement methodology (Q2). Per-rule and overall numbers are reported; the targets gate a release only once that methodology is in place.
- Entropy alone never yields Critical/High.
- `API_KEY="<40 random chars>"` produces a finding; `sha256` lockfile hashes do not (or are Low/suppressed with reason).
- Threshold changes require an updated benchmark result in the same PR.

**Testing:** benchmark suite with recorded baseline, unit tests for entropy math, regression corpus for every past false positive.

**DoD:** benchmark committed and reproducible in CI; no untested tuning constants.

---

## Phase P7 — False-Positive Management & Allowlists

**Objective:** Give users precise, auditable control over suppressions without silent blindness.

**Dependencies:** P6.

**Tasks:**
1. `.pushshieldignore` format: path globs, rule IDs, hashed values; parser + validation.
2. Config allowlist support (paths/rules/values) with precedence and explanation in reports.
3. Suppressed findings remain in the report (`suppressed:true`, reason) and count toward `suppressedCount`.
4. Inline suppression marker (e.g. `pushshield:ignore <rule-id>`) scoped to the line, never to a file by accident.
5. Built-in safe patterns: obvious placeholders, documentation examples, test fixture conventions — each documented.
6. "Why was this suppressed?" explanation in human output.
7. Guardrail: suppressing `critical` private-key rules requires explicit config, never a bare inline marker.

**Deliverables:** ignore system + documentation + tests.

**Acceptance criteria:**
- A suppressed finding is visible in JSON with a reason and never silently dropped.
- Path globs cannot suppress outside their documented scope; invalid entries fail validation.
- A deleted/renamed file's allowlist entry cannot leak suppression to an unrelated path.
- Suppression of Critical categories requires config-level opt-in and is surfaced in the report.
- No allowlist mechanism requires or stores plaintext secrets.

**Testing:** allowlist precedence tests, inline marker scoping tests, dangerous-suppression guard tests.

**DoD:** every suppression mechanism documented with examples; review checklist item added to SECURITY.md.

---

## Phase P8 — Severity Classification & Policy Engine

**Objective:** Consistent severity, blocking policy, and configuration that cannot be relaxed accidentally.

**Dependencies:** P7.

**Tasks:**
1. Severity table implementation + mapping per rule (documented in `SECURITY.md`).
2. Confidence gating and `minConfidence` matching.
3. Policy evaluation: block severities, suppressed handling, `failClosed`, `blockReason`.
4. Config guardrails: relaxing Critical requires explicit value; warn on unsafe combos; echo effective policy in report.
5. Human-readable decision summary for hooks (which finding blocked, how to proceed).
6. Policy unit tests including boundary confidence/severity combinations.

**Deliverables:** policy engine + documentation + tests.

**Acceptance criteria:**
- Default config blocks critical/high at confidence ≥ medium only.
- Lowering thresholds requires an explicit **user-level** config key and appears in `policy.relaxations`; a repository-supplied relaxation is ignored, warned about, and never applied (Q4).
- `failClosed` cannot be disabled by repository configuration (Q3).
- `blocked` is consistent with `summary.blocking > 0` or `scan.incomplete && failClosed`.
- Policy decision is fully explainable from the JSON alone.

**Testing:** truth-table tests across severity × confidence × suppression × incomplete.

**DoD:** truth table reviewed; no policy logic outside `internal/policy`.

---

## Phase P9 — JSON Report, Masking & Human Output

**Objective:** One trustworthy report format, leak-proof masking, and useful terminal output.

**Dependencies:** P8.

**Tasks:**
1. Report model + serializer per `docs/JSON-CONTRACT.md`; stable field ordering not guaranteed, determinism of values guaranteed.
2. Masker implementation + property tests; single choke point; `--no-preview`.
3. Deterministic finding IDs; sorting order (severity, file, line, rule).
4. Human renderer: summary, grouped findings, remediation, masking, color only on TTY, `NO_COLOR` support.
5. `--report-file` atomic write, mode 0600, git-dir confinement.
6. Contract schema test: emitted JSON validated against the documented schema.
7. Leak test: generate reports from secret-laden fixtures and assert raw values absent from all outputs (stdout, stderr, report file, human text).

**Deliverables:** report subsystem, masker, human output, schema fixtures.

**Acceptance criteria:**
- Every scan envelope passes schema validation; unknown fields absent.
- No raw fixture secret appears in any output (automated grep over all outputs and logs).
- Human output lists file:line, severity, masked preview, remediation; exit code correct.
- Report file never written outside `<git-dir>/pushshield/`.
- `--no-preview` removes masked values too.

**Testing:** schema validation, golden human output, masking property tests, leak tests, concurrency/atomicity test.

**DoD:** contract tests wired into CI; masking audited by a second reviewer.

---

## Phase P10 — Git Hook Installation & Enforcement

**Objective:** Durable, fail-closed push protection that coexists with existing hooks and unusual Git setups.

**Dependencies:** P9.

**Tasks:**
1. Hook shim generator (POSIX `sh`), embedded absolute engine path, chained-hook execution.
2. Install: existing hook preservation (`pre-push.pushshield-chained`), state file with hashes, mode preservation.
3. `core.hooksPath` handling: inside-repo honored; outside-repo refused without explicit flag; worktree/common-dir correctness.
4. Uninstall: verify shim hash, restore chained hook, never delete unmanaged content; idempotency.
5. Update flow: detect modified/legacy shims, require `--force`, explain.
6. Fail-closed wrapper: missing binary, timeout, crash, non-JSON, non-zero → block with actionable message.
7. Verification command (`pushshield hook status`) reporting installed state, chaining, hash integrity, hooks path source.
8. E2E: real pushes to local bare remotes on all three OSes.

**Deliverables:** hook subsystem + shim + E2E suite.

**Acceptance criteria:**
- Push with a critical secret is blocked; repo has no new objects on the remote.
- Push without secrets succeeds and runs the pre-existing hook first.
- `git push --no-verify` still bypasses (documented) but the tool never silently disables itself.
- Existing hook content is preserved byte-for-byte in the chained file.
- Modified shim detected; uninstall refuses and explains.
- Global `core.hooksPath` scenario never writes outside the repo without explicit opt-in.
- A tag push carrying a secret is blocked by the same hook, and a tag deletion is allowed without a Git error.
- Missing engine binary → block with install instructions.

**Testing:** E2E matrix (shell Git on Windows/Linux/macOS), hook state-machine tests, tamper tests, timeout tests.

**DoD:** E2E runs in CI; manual verification checklist signed off on all three OSes.

---

## Phase P11 — VS Code Extension

**Objective:** A professional, minimal extension that provisions its bundled engine, presents findings, and never duplicates detection.

**Dependencies:** P9 (contract stable); P10 (last-report file available).

**Tasks:**
1. Scaffold extension (TypeScript, `@types/vscode`, esbuild bundling, activation guards).
2. Engine provisioner: OS/arch detection against the bundled manifest, selection of the one bundled binary, atomic copy into a versioned engine store, SHA-256 verification, mode `0755` on POSIX, idempotent re-provision on update, prune of the previous store, actionable failure for missing/corrupt/unsupported targets. No `PATH`, workspace `bin/`, or `executablePath` lookup.
3. Spawn client: `shell:false`, verified store path, timeout + kill, stderr capture (sanitized), exit-code mapping — refusing a store directory from a different extension version.
4. Runtime contract validation (no `any` rendering; reject malformed payloads).
5. Commands: scan outgoing changes, show last report, open finding, copy remediation, enable/disable protection (consent-gated hook install/removal), show output.
6. Findings tree grouped by severity → file → finding; icons/colors; empty and error states.
7. Diagnostics provider (line/column, severity mapping, masked message, no raw secret).
8. Status bar state machine: ready/scanning/findings/scanner-unavailable/error.
9. Blocked-push notification flow: read last-report, offer "Open report" and "Scan now".
10. Settings + first-run onboarding (detect hook not installed).

**Deliverables:** installable per-target `.vsix`, provisioning tests, extension tests, screenshots for docs.

**Acceptance criteria:**
- Extension never spawns a shell and never parses detection logic itself.
- The extension provisions the bundled engine without network access and executes only the verified store path; a missing, corrupt, hash-mismatched, or unsupported-platform binary leaves protection reported unavailable and installs no hook.
- Provisioning is idempotent across restarts and extension updates: the new version lands in a new store directory, the hook is refreshed, the old directory is pruned.
- Missing engine, timeout, crash, invalid JSON, and schema mismatch each show a distinct, actionable message (tested).
- Clicking a finding opens the correct file at the correct line/column.
- No raw secret appears in diagnostics, notifications, logs, or webview.
- Status bar state matches engine state within one refresh.
- Extension works with a repository that has no PushShield hook installed.

**Testing:** unit tests for parser, state machine, and provisioner (including hash mismatch, read-only store, concurrent provisioning, wrong-arch target); integration test with a fake engine emitting fixture JSON (including malformed variants); manual UX pass on one OS minimum.

**DoD:** `vsce package` succeeds; all failure modes demonstrated in tests; no unhandled promise rejections in test runs.

---

## Phase P12 — Go ↔ Extension Integration & Contract Tests

**Objective:** Prove the two components agree on every envelope, including failures.

**Dependencies:** P10, P11.

**Tasks:**
1. Shared contract fixtures (valid/invalid JSON) consumed by both Go and TS test suites.
2. Contract test: Go emits → schema validates → TS parses without error.
3. Failure-injection harness: fake engine scripts producing timeout, garbage, partial JSON, wrong major version, exit codes.
4. E2E: blocked push produces a report file that the extension renders with matching counts.
5. Version compatibility matrix test (contract major/minor).

**Deliverables:** integration test suite + fixture corpus + documented compatibility policy.

**Acceptance criteria:**
- A change to the contract without updating both sides fails CI.
- Extension handles every documented error code without crashing or misreporting.
- Counts and file/line locations agree between engine JSON and extension tree.
- End-to-end blocked-push scenario reproducible from a script.

**Testing:** as above, run in CI on three OSes.

**DoD:** integration suite green and required for merge.

---

## Phase P13 — Security Hardening & Adversarial Testing

**Objective:** Actively try to break PushShield; fix what breaks.

**Dependencies:** P12.

**Tasks:**
1. Threat-model review against `SECURITY.md`; update the document with findings.
2. Command-injection tests: branch names, filenames, remote names containing shell metacharacters.
3. Path traversal tests: crafted diff headers, symlinks, submodules, `core.quotePath` variants.
4. Resource exhaustion: huge patch, huge line, deeply nested diff, thousands of refs, fork-bomb-like subprocess counts.
5. Tampering: modified shim, forged state file, malicious `.pushshield.json`, hooksPath escape.
6. Bypass analysis: `--no-verify`, GUI clients, env overrides; document residual risk.
7. Dependency audit and build reproducibility check.
8. External review pass (self-review checklist in `SECURITY.md` §8) and pen-test notes committed.

**Deliverables:** hardening fixes + adversarial test suite + updated threat model.

**Acceptance criteria:**
- No shell invocation exists in engine or extension (grep + test).
- All adversarial fixtures terminate within the timeout bounds with defined exit codes.
- Tampered hook/state/config cannot enable a silent pass.
- Findings from review are either fixed or documented as accepted limitations.
- No high/critical finding from the dependency audit remains.

**Testing:** the adversarial suite itself; fuzzing extended to config and hook parsing.

**DoD:** security checklist complete; residual risks listed in `SECURITY.md`.

---

## Phase P14 — Performance & Scalability

**Objective:** Keep pushes fast enough that developers do not disable the tool.

**Dependencies:** P13.

**Tasks:**
1. Benchmark harness: 1/50/500 commits, large files, many files, binary-heavy repos, with the reference hardware and measurement method documented alongside the results.
2. Profile CPU/allocations of diff parsing and detection; remove hot-path allocations.
3. I/O review: single Git process per scan; avoid re-reading blobs; buffer bounds.
4. Parallelism decision: rules within a line are cheap; consider parallel file scanning only if measured benefit.
5. Timeout budget: default per-push timeout, hook behavior on timeout (fail closed), documented tuning.
6. Regression thresholds in CI.

**Deliverables:** benchmark suite, performance report, tuned defaults.

**Acceptance criteria:**
- Median hook scan ≤ 1.5 s for a 1-commit push (excluding network transfer) on the documented reference machine.
- 500-commit push with 50 MB patch completes within 30 s and ≤ 512 MB peak memory.
- Benchmark conditions are documented before the budgets are enforced: hardware, repository/workload definitions, measurement method (warm-up, run count, what is timed), memory definition per platform, and timeout behavior (fail closed). Budgets that cannot be met are renegotiated with the owner, not reported as met.
- No algorithmic regressions: CI fails if benchmark exceeds baseline by > 20%.
- Timeout still fails closed.

**Testing:** benchmarks (recorded numbers, not claims), memory ceiling tests, timeout tests.

**DoD:** measured numbers committed in the performance report; defaults justified.

---

## Phase P15 — Cross-Platform Validation

**Objective:** Credible Windows, Linux, and macOS support.

**Dependencies:** P14.

**Tasks:**
1. Path handling audit (separators, drive letters, UNC, case sensitivity, long paths).
2. Hook shim validation with Git for Windows `sh`, macOS `/bin/sh`, Linux dash/bash.
3. Line endings and encoding: CRLF, UTF-8 BOM, UTF-16 files (skip + warn), non-UTF-8 bytes.
4. Bundled-engine permissions and packaging behaviour per platform: `.exe` naming, `chmod 0755`, macOS quarantine/Gatekeeper treatment of the provisioned copy, read-only extension install directories.
5. CI matrix with E2E on all three OSes; artifact and target naming per platform (`win32-x64`, `win32-arm64`, `linux-x64`, `linux-arm64`, `darwin-x64`, `darwin-arm64`).
6. Packaged-extension validation per target: install the real `.vsix`, provision, complete consent-gated setup, block a secret push from an external terminal.
7. Documented platform-specific limitations, including the explicit unsupported platforms and remote-host (Remote-SSH/WSL/container) behaviour.

**Deliverables:** cross-platform test matrix, platform notes in README.

**Acceptance criteria:**
- Identical fixture repositories produce identical findings on all three OSes (paths normalized in comparison).
- Hooks install, block, and uninstall on all three OSes.
- No platform-specific code without a test covering it.
- The packaged extension provisions its bundled engine and blocks a secret push on every supported target.
- Documented limitations are accurate.

**Testing:** full E2E matrix.

**DoD:** all OS jobs green; release checklist includes a smoke test per platform.

---

## Phase P16 — Documentation, Examples & Fixtures

**Objective:** A user can install, configure, and trust PushShield from the docs alone.

**Dependencies:** P13 (behavior stabilized).

**Tasks:**
1. `README.md` final: install, quick start, CLI reference, extension usage, troubleshooting, FAQ.
2. `ARCHITECTURE.md`, `SECURITY.md` synced with implementation.
3. Rule reference documentation (generated from rule metadata to prevent drift).
4. Config reference + example `.pushshield.json` and `.pushshieldignore`.
5. Sample vulnerable repository for demos; safe fixture repo for tests.
6. Contribution guide, code of conduct decision, issue templates.
7. Troubleshooting decision tree for blocked pushes and broken hooks.

**Deliverables:** complete docs set + example repo + rule reference.

**Acceptance criteria:**
- Every documented command/flag/setting exists and is tested.
- Rule documentation generated from code, verified in CI.
- A new user completes install → block → remediation using only the README.
- No documentation claims capabilities that tests do not cover.

**Testing:** docs link checker, CLI `--help` vs docs consistency test, rule-doc generation test.

**DoD:** docs reviewed for accuracy; stale doc detection in CI.

---

## Phase P17 — Packaging, Distribution & CI/CD

**Objective:** Reproducible, verifiable release artifacts.

**Dependencies:** P16.

**Tasks:**
1. Engine release build: cross-compile the six targets with `-trimpath`, `CGO_ENABLED=0`, and injected version/commit/date; assert reproducibility by rebuilding the tagged commit and comparing hashes.
2. Integrity manifest: per-target SHA-256, size, and engine version, generated from the built binaries; verified during packaging and again at activation.
3. Per-target `.vsix` packaging via `vsce package --target`, one package per matrix row, each containing exactly one engine binary for that target plus the manifest; universal package built from the same inputs as a sideload fallback; marketplace metadata; extension/manifest/engine version sync.
4. Publishing: `vsce publish --target` per target, staged then promoted; checksums, MIT `LICENSE` (Q14), and SBOM attached; rollback/delete-release procedure documented. The user install path is the Marketplace or a downloaded `.vsix` — never `go install`.
5. CI release workflow triggered by tags: build → manifest → package → install-and-block smoke test per OS → publish; changelog generation; no secrets in CI logs.
6. SBOM/provenance (Go stdlib only keeps this simple; still record dependency inventory).
7. Signing decision (Q16) applied to the bundled executables: minisign/cosign for artefacts, plus the macOS notarization and Windows signing expectations the bundled binary introduces.

**Deliverables:** release artifacts + install instructions + reproducible build check.

**Acceptance criteria:**
- Tagged release builds all six targets deterministically, with checksums, and ships the MIT `LICENSE` (Q14).
- Six platform-specific `.vsix` packages (plus the universal fallback) are produced; each contains exactly one engine binary for its target and a manifest whose hash matches it (asserted in CI).
- A manifest/binary mismatch fails the release, and a deliberately corrupted package fails provisioning instead of blocking forever with no explanation.
- The packaged extension installs in a clean VS Code profile on each target, provisions the engine with no network access, and blocks a real secret push from an external terminal.
- No documented user installation path requires Go, a separate CLI, or manual executable-path configuration.
- Release process documented and rehearsed once (dry run).

**Testing:** install from artifact on each OS; checksum verification; smoke E2E after install.

**DoD:** dry-run release succeeds; rollback/delete-release procedure documented.

---

## Phase P18 — Final Validation & Release

**Objective:** Ship v1.0.0 with evidence, not assertions.

**Dependencies:** P17.

**Tasks:**
1. Full regression: unit, fixtures, E2E, adversarial, contract, performance.
2. Acceptance-criteria audit: every task in `TASKS.md` checked against evidence.
3. Known-limitations review; security sign-off.
4. Documentation freeze and final changelog.
5. Release, announcement notes, post-release verification of artifacts.
6. Retrospective + v1.1 backlog (rule expansion, hosted registry consideration, etc.).

**Deliverables:** v1.0.0 release + verification report + backlog.

**Acceptance criteria:**
- All phases P1–P17 DoD satisfied or explicitly waived with rationale.
- No P0/Critical bugs open; no failing checks.
- Artifacts verified from a clean machine emulation.
- `TASKS.md` fully reconciled with reality.

**Testing:** complete suite, manually verified from clean environment.

**DoD:** release published; verification report committed.

---

## Dependency Graph (summary)

```
P0 → P1 → P2 → P3 → P4 → P5 → P6 → P7 → P8 → P9
                                             ├──→ P10 ──┐
                                             └──→ P11 ──┴──→ P12 → P13 → P14 → P15 → P16 → P17 → P18
```

P11 may begin UI scaffolding in parallel with P10 once P9 is approved, but integration (P12) requires both.

---

## Risk Register (top risks, with owner decisions needed)

| ID | Risk | Impact | Mitigation | Needs decision |
|---|---|---|---|---|
| R1 | Push-scope edge cases (force push, tags, new branch with stale tracking refs) produce wrong scope | Missed secrets or noisy scans | Fixture-driven specification, property tests, conservative fallback | New-branch behavior still open (Q5); tag scope **decided** (Q6) |
| R2 | Entropy heuristics generate false positives that annoy users into disabling the tool | Protection disabled in practice | Context gating, Medium cap, measured benchmark, allowlists | **Decided** (Q2): 95% recall / ≤5% FPR as targets; gated on a reproducible dataset + methodology |
| R3 | Hook coexistence (Husky, lefthook, custom hooks) breaks user workflows | Adoption blocker | Chain-first design, preserve/hash, E2E with Husky-style hook | Chaining **decided** (Q7); refusal on external `core.hooksPath` still open (Q8) |
| R4 | VS Code extension becomes a second detection implementation | Divergence, unmaintainable | Contract tests, extension contains zero detection logic | — |
| R5 | Fail-closed policy blocks work on engine failure | Developer friction | Clear messages, fast recovery, `--no-verify` documented, user-level override only | **Decided** (Q3): fail-closed is non-negotiable; relaxable only by user-level config |
| R6 | Windows hook execution/quoting quirks | Broken protection on Windows | Git Bash-compatible POSIX shim, CI E2E | Windows first-class status still open (Q9) |
| R7 | Secrets in commit messages (not just files) | Real leakage path | Out of v1 scope by default; documented gap | Still open (Q1) — default is out of scope for v1 |
| R8 | Pre-existing secrets already on the remote | False sense of security | Documentation: PushShield protects outgoing changes only | — |
| R9 | Allowlist abuse hides real findings | Security theater | Visible suppressions, critical-rule guardrails, repo config cannot widen a user allowlist | Visibility still open (Q13); repo-config trust **decided** (Q4) |
| R10 | Performance on monorepos with huge pushes | Users bypass the hook | Streaming, caps, benchmarks, timeout tuning | **Decided** (Q21): 1.5 s / 30 s / 512 MB as initial budgets, enforced after benchmark conditions are defined |
| R11 | OS security tooling blocks or quarantines the bundled/unsigned executable (Gatekeeper, SmartScreen, antivirus) | Protection unavailable, or the hook blocks every push | Provision into a local store rather than running from a download, clear failure messaging, packaged-extension tests on clean machines, signing/notarization decision folded into Q16 (P17-T07) | Open (Q16) — v1 default is checksums only, with the risk documented |
| R12 | Extension update or uninstall leaves the hook pointing at a pruned or removed engine | Every push fails closed with no obvious cause | Versioned store pruned only after hook refresh; hook failure message names the store path and the exact removal command; P15-T06 packaged-update/uninstall tests | — |
| R13 | Marketplace target package does not match the host, especially Remote-SSH/WSL/containers | `Scanner unavailable`, or a foreign binary if detection were loose | Compare `process.platform`/`process.arch` against the bundled manifest, explicit unsupported state, no fallback to another target, remote-host validation in P15 | — |

---

## Out of Scope for v1 (explicit)

- Secret validation against live providers (requires network).
- Automatic remediation or history rewriting.
- GitHub App / server-side integration.
- Multi-repository or organization-level policy distribution.
- GUI application outside VS Code.
- Scanning binaries, archives, LFS objects, submodules.
- Remote caching or cloud dashboards of findings.
