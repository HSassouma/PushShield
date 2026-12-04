# PushShield — Task Board

Single source of truth for work status. Read this file before starting any session, and update it at the start and end of every session.

Companion documents: `ROADMAP.md` (phase narrative), `ARCHITECTURE.md` (design), `SECURITY.md` (security model), `docs/JSON-CONTRACT.md` (interface), `docs/OPEN-QUESTIONS.md` (decisions needed).

**Current state (verified 2026-12-04):** the engine, hook lifecycle, extension, tests, accuracy corpus, benchmark, adversarial suite, and packaging are implemented. Engine runtime behavior is verified on `windows/amd64` (local, including the extension inside a real VS Code Extension Development Host) and, through hosted GitHub Actions, on `linux/amd64` and `darwin/arm64` — including the race detector, adversarial suite, accuracy gates, five fuzz targets and packaging. `win32-arm64`, `linux-arm64` and `darwin-x64` are cross-compiled only. No tag, Release, or Marketplace publication exists; nothing is signed. Individual task boxes below record granular session history and are intentionally not bulk-ticked; the phase-level truth is this table, backed by evidence in `AUDIT.md` §10–§11 and `docs/VALIDATION-2026-12-03.md` §13.

| Phase | Verified status | Evidence |
|---|---|---|
| P0 | Complete | Approved design documents. |
| P1 | Complete; **CI verified on hosted runners** | `scripts/build.sh`, `test.sh`, `lint.sh`; `.github/workflows/ci.yml`; runs [47128532987](https://github.com/HSassouma/PushShield/actions/runs/47128532987) and [47313647531](https://github.com/HSassouma/PushShield/actions/runs/47313647531) pass. |
| P2 | Complete | CLI/config/exit-code tests. |
| P3 | Complete | `pushscope` tests + E2E delete/tag/force-push/new-branch. |
| P4 | Complete | `diffscan` parser tests. |
| P5 | Complete for the built-in rule families, with positive/negative and prefilter-equality tests | `internal/rules` tests. |
| P6 | Complete | 77-case labeled corpus (`testdata/corpus/cases.json`): recall 100%, FPR 2.6%, precision 97.5%; targets (≥95% / ≤5%) enforced by the test. `docs/DETECTION-ACCURACY.md`. |
| P7–P9 | Complete | allowlist, policy, report tests + E2E. |
| P10 | Complete | hook tests incl. chaining, worktrees, state loss, fail-closed. |
| P11 | Implemented and **runtime-validated in a real VS Code Extension Development Host** | 17/17 Node tests; host test covers activation, provisioning + SHA-256, consent-gated hook install/removal, diagnostics, navigation, last report, missing-engine recovery, corrupt-engine fail-closed. |
| P12 | Complete | E2E JSON contract assertions. |
| P13 | Complete for the tested matrix; no open high findings | `internal/security` (hostile input, engine exit matrix, missing engine, chaining, concurrency, Unicode, config attacks, leaks, binary containers); five 30s fuzz campaigns (~9.8M execs); two high findings fixed. No wall-clock scan timeout (documented liveness risk). |
| P14 | Measured on one Windows machine, seven workloads | 500 commits / 62.5 MB: p50 3.83 s, p95 3.85 s, 16.3 MB/s, 502 MB allocated, 3.7M allocs, 4 Git subprocesses; small incremental CLI median 202–385 ms (1.5 s budget), peak RSS 9.7 MB. Table in `AUDIT.md` §10.4. |
| P15 | Compile-verified for all six targets; **engine runtime-tested on win32-x64, linux-x64 and darwin-arm64** | `scripts/cross.sh` rebuilds all six; packaged engines hash-verified; hosted matrix runs the full suite on ubuntu x64, macOS arm64 and Windows x64. `win32-arm64`, `linux-arm64`, `darwin-x64` remain build-only; extension UI evidence is Windows x64 only. |
| P16 | Complete for current behavior | Docs synchronized with verified state. |
| P17 | Packaging verified locally **and in hosted CI**; no release published | Seven rebuilt VSIX packages, every bundled engine hash-verified inside each package, `SHA256SUMS` verified by `scripts/verify-vsix.mjs` locally and in the hosted `Packaging and checksums` job. Trusted Publishing workflow prepared but never run. |
| P18 | Partial | Acceptance evidence in `AUDIT.md` §10–§11 and `docs/VALIDATION-2026-12-03.md` §13; signing, Marketplace publish, the arm64-Windows/x64-macOS targets, and extension-UI evidence outside Windows x64 remain open. |

---

## 1. Status rules

| Marker | Meaning |
|---|---|
| `[ ]` | Not started |
| `[~]` | In progress |
| `[x]` | Completed — acceptance criteria met **and** tests pass |
| `[!]` | Blocked — reason recorded in the Notes column or phase notes |

Rules that are not negotiable:

1. A task is `[x]` only when every acceptance criterion is evidenced (test name, command output, or document link) in its Notes.
2. Writing code is not completion. Untested work stays `[~]`.
3. A task with unmet dependencies is never started. If a dependency is impossible, it is `[!]` and escalated.
4. Scope creep is recorded as a new task, not silently implemented.
5. Any detection-rule change ships positive **and** negative fixtures.
6. Any threshold change ships an updated benchmark result in the same change set.
7. Only the task's own scope is implemented in one work session.
8. Phase gates are mandatory: no phase opens before the previous gate closes.

## 2. Task ID scheme

`P<phase>-T<nn>` with subtasks `P<phase>-T<nn>.<m>`. IDs are permanent — never renumbered, never reused. Cancelled tasks stay and are marked `[x]` with "cancelled: reason".

## 3. Phase map

| Phase | Name | Depends | Gate |
|---|---|---|---|
| P0 | Requirements, risk analysis and architecture baseline | — | Owner approves design + contract |
| P1 | Repository and tooling foundation | P0 | Reproducible build on 3 OSes |
| P2 | Go CLI foundation | P1 | CLI, config, exit codes tested |
| P3 | Git integration and push-scope resolution | P2 | Scope correct on all fixtures |
| P4 | Diff and content extraction | P3 | Parser exact, fuzzed, bounded |
| P5 | Detection engine core and pattern rules | P4 | All rule families with fixtures |
| P6 | Entropy, context and accuracy | P5 | Benchmark targets met |
| P7 | False-positive management and allowlists | P6 | Suppression visible and guarded |
| P8 | Severity classification and policy engine | P7 | Truth table verified |
| P9 | JSON report, masking and human output | P8 | Schema + leak tests green |
| P10 | Git hook installation and enforcement | P9 | E2E block/allow on 3 OSes |
| P11 | VS Code extension | P9, P10 | `.vsix` installs, engine provisioned, failure modes covered |
| P12 | Go ↔ extension integration and contract tests | P10, P11 | Contract drift fails CI |
| P13 | Security hardening and adversarial testing | P12 | No open high findings |
| P14 | Performance and scalability | P13 | Budgets measured in CI |
| P15 | Cross-platform validation | P14 | Identical findings on 3 OSes |
| P16 | Documentation, examples and fixtures | P13 | Docs match tested behavior |
| P17 | Packaging, distribution and CI/CD | P16 | Dry-run release verified, one package per target |
| P18 | Final validation and release | P17 | v1.0.0 shipped with evidence |

Parallelism allowed: P11 UI scaffolding may start after P9; P16 drafting may start after P13. Integration tasks (P12) require both parents.

---

# Phase P0 — Requirements, Risk Analysis and Architecture Baseline

**Objective:** An approved, buildable design. **Deps:** none. **Gate:** owner sign-off.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P0-T01 | Requirement inventory. Classify every brief requirement as must/should/out-of-scope; build the traceability table. | — | `[x]` | Every numbered brief section maps to a phase and task ID; exclusions are explicit. | Reviewed against brief; table in §21 |
| P0-T02 | Ambiguity and conflict register. List contradictions, unstated edge cases, and missing requirements. | — | `[x]` | Each item has an ID, impact, and recommended default. | `docs/OPEN-QUESTIONS.md` reviewed |
| P0-T03 | Push-scope scenario specification. Enumerate create/update/delete/force/tag/multi-ref/add-then-remove/stale-tracking cases. | — | `[x]` | Algorithm is implementable without further design; each scenario has a fixture plan. | Cross-checked against `ARCHITECTURE.md` §4 |
| P0-T04 | Technical decision log. Record engine boundary, hook strategy, config format, report contract, exit codes, masking, ID derivation. | — | `[x]` | Each decision has rationale and rejected alternative. | `ARCHITECTURE.md` §11 reviewed |
| P0-T05 | Baseline documents. `ARCHITECTURE.md`, `SECURITY.md`, `ROADMAP.md`, `docs/JSON-CONTRACT.md`, `README.md`, `CHANGELOG.md`, `TASKS.md`. | — | `[x]` | Documents are internally consistent (module names, exit codes, enums, phase IDs). | Manual consistency pass |
| P0-T06 | Open questions with recommended defaults, for owner decision. | — | `[x]` | Each question states the default that will be implemented if no answer arrives. | `docs/OPEN-QUESTIONS.md` |
| P0-T07 | Owner review and approval gate. | All P0 | `[x]` | Owner approves architecture, contract, roadmap, and answered/deferred questions in writing. | Owner explicitly authorized full implementation on 2026-12-01. |

**Definition of Done:** gate closed. Owner explicitly authorized full implementation on 2026-12-01.

**P0 evidence (reviewed 2026-11-30, after folding in the owner's decisions):**

| Task | Evidence |
|---|---|
| P0-T01 | `TASKS.md` §21 traceability (§2–§8, §10, §11 mapped to phase/task IDs); explicit exclusions in `ROADMAP.md` "Out of Scope for v1" and `ARCHITECTURE.md` §1 non-goals. §1 (overview) and §9 carry no independently testable requirement at this baseline and are represented as goals/non-goals rather than task rows. |
| P0-T02 | `docs/OPEN-QUESTIONS.md` — 22 items with ID, impact, default, and status; 10 missing requirements listed. |
| P0-T03 | `ARCHITECTURE.md` §4 (create/update/delete/force/tag/multi-ref/stale-tracking rules) plus the fixture plan in P3-T08; tag scope now decided (Q6) and written into §4. |
| P0-T04 | `ARCHITECTURE.md` §11 — D1–D18, each with rationale **and** rejected alternatives (D13, D15–D18 cover the bundled-engine revision). |
| P0-T05 | Consistency pass: policy-merge wording, tag scope, engine bundling, license, and accuracy/perf targets reconciled across all six documents (see §22 board history). |
| P0-T06 | `docs/OPEN-QUESTIONS.md` §1 — every item states the default that applies if unanswered. |

**P0 notes:** the owner explicitly authorized full project implementation on 2026-12-01, closing P0-T07 and the P1 gate. The existing Go implementation was found during the initial review; its task evidence and documentation need reconciliation as implementation proceeds.

---

# Phase P1 — Repository and Tooling Foundation

**Objective:** Reproducible skeleton, zero product logic. **Deps:** P0. **Gate:** green CI on ubuntu, macos, windows.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P1-T01 | Initialize repository. `git init` (branch `main`), `.gitignore`, `.editorconfig`, license file. Subtasks: ignore Go/Node/VSIX/build artifacts; decide license from `docs/OPEN-QUESTIONS.md` Q14. | P0-T07 | `[ ]` | Fresh clone has no tracked artifacts; license recorded in README; no build output tracked. | `git status --ignored` review |
| P1-T02 | Go module and directory skeleton. `go.mod` (module path, Go 1.27), `cmd/pushshield`, `internal/*`, `testdata/*`, `docs/*`, `scripts/*`. | P1-T01 | `[ ]` | `go build ./...` succeeds with only `main` stub; layout matches `ARCHITECTURE.md` §10. | `go build ./...`, `gofmt -l` empty |
| P1-T03 | Task scripts. `scripts/build.sh`, `test.sh`, `lint.sh`, `cross.sh` (POSIX sh, Git Bash compatible; no PowerShell dependency). | P1-T02 | `[ ]` | One documented command per action; scripts exit non-zero on failure. | Run each script on Windows + Linux |
| P1-T04 | Lint/format policy. `gofmt`, `go vet` required; `staticcheck` optional and pinned; ESLint + Prettier config for the extension. | P1-T03 | `[ ]` | CI fails on formatting or vet errors; config committed. | Deliberately break formatting, confirm CI red |
| P1-T05 | CI baseline. GitHub Actions matrix: build + unit tests on 3 OSes; Node setup for the extension job. | P1-T04 | `[ ]` | Matrix green; workflow uses pinned action versions. | Workflow run on a throwaway branch |
| P1-T06 | Version injection and changelog convention. `-ldflags` version/commit/date; Keep-a-Changelog format; tag scheme `vMAJOR.MINOR.PATCH`. | P1-T05 | `[ ]` | Built binary reports injected values; `CHANGELOG.md` sections documented. | `go build` with ldflags + `version` stub check |

**DoD:** fresh clone builds and tests with one documented command per OS; branch protection and PR checklist documented.

---

# Phase P2 — Go CLI Foundation

**Objective:** Stable command surface, config, exit codes, logging — no detection. **Deps:** P1.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P2-T01 | Command router. `version`, `scan`, `install-hook`, `uninstall-hook`, `hook status`, `config`; global `--help`, `--json`, `--verbose`. Subtasks: subcommand parsing choice documented (stdlib `flag` with per-command `FlagSet`); no third-party CLI framework unless justified. | P1-T06 | `[ ]` | Unknown command/flag → exit 2 `E_USAGE`, no stack trace, help text accurate. | Table-driven CLI tests |
| P2-T02 | Exit codes and error model. Typed errors (`UsageError`, `ConfigError`, `GitError`, `IncompleteError`, `HookConflictError`, `InternalError`) mapping to the contract table; panic recovery at the boundary. | P2-T01 | `[ ]` | Every documented code is reachable and mapped once, in one place. | Error-mapping table test |
| P2-T03 | Logging. stderr only; levels; `--verbose`; logger API that cannot accept a raw match value (only rule IDs, paths, counts, durations). | P2-T02 | `[ ]` | No `fmt` of findings in log paths; JSON mode keeps stdout clean. | Log-sanitization test |
| P2-T04 | Config discovery, merge, validation. Asymmetric merge: defaults + user set the floor; repo config may only tighten (Q4); strict unknown-key rejection with the full key path. Subtasks: reject-and-report a repo relaxation with warning code `repo-relaxation-rejected`; never let a repo source set `failClosed=false`. | P2-T03 | `[ ]` | Layer precedence tested; a hostile repo config attempting each relaxation is ignored + warned; unknown key → exit 3 `E_CONFIG_INVALID` naming the key. | Precedence, asymmetry + schema tests |
| P2-T05 | `config get/set/list` with atomic writes. Subtasks: temp file + rename, mode 0600, no write without explicit command, allowlist sections readable. | P2-T04 | `[ ]` | No command mutates files implicitly; `config set` round-trips and preserves unrelated keys. | Round-trip + atomicity tests |
| P2-T06 | `version` with build metadata and the contract envelope. | P2-T02 | `[ ]` | `version --json` validates against `docs/JSON-CONTRACT.md` §3. | Golden JSON + schema test |
| P2-T07 | Output-mode plumbing. Human vs `--json` selection, stdout/stderr discipline, `NO_COLOR` honored, TTY detection. | P2-T06 | `[ ]` | JSON mode emits exactly one document; human mode never pollutes stdout in JSON mode. | Golden output tests |

**DoD:** all tests pass on three OSes; `--help` matches docs; no TODO in reviewed paths.

---

# Phase P3 — Git Integration and Push-Scope Resolution

**Objective:** Determine exactly which commits are being pushed. **Deps:** P2.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P3-T01 | `internal/gitx` runner. Shell-free `exec.CommandContext`, argv arrays, hardened env (`GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`, cleared `GIT_EXTERNAL_DIFF`/`GIT_DIFF_OPTS`), timeout, NUL parsing, typed errors. | P2-T02 | `[ ]` | No shell invocation anywhere; every call has a timeout; failures carry sanitized args. | Unit tests with a fake git script |
| P3-T02 | Repository discovery. `rev-parse --show-toplevel`, `--git-dir`, `--git-common-dir`, linked worktrees. | P3-T01 | `[ ]` | Correct root/git-dir in repo, worktree, and subdirectory; `E_NOT_A_REPO` outside. | Fixture repos incl. worktree |
| P3-T03 | Hook stdin parser. `<local ref> SP <local oid> SP <remote ref> SP <remote oid>`; CRLF tolerance; zero-OID detection; malformed lines. | P3-T02 | `[ ]` | Malformed input → exit 2; empty stdin → allowed empty report. | Table tests + fuzz |
| P3-T04 | Scope strategies per ref type. Create: `rev-list <oid> --not --remotes=<remote>`; Update: `rev-list <remoteOid>..<localOid>`; Delete: skip; **Tag (Q6, approved): peel annotated tags to the commit, then unreachable-from-remote guard**; unknown: conservative. | P3-T03 | `[ ]` | New branch excludes remote-only commits; update equals `remote..local`; deletions produce zero commits without error; a tag on already-pushed commits resolves zero commits. | Scenario table tests incl. tags |
| P3-T05 | Union, dedupe, and verification. Deduplicate by OID across refs; verify each OID with `cat-file -e`; first-parent merge rule; root-commit handling. | P3-T04 | `[ ]` | Each commit scanned once; multi-ref union equals set union; missing OID → incomplete (fail closed). | Property test: scope ⊆ `rev-list local` |
| P3-T06 | CLI-derived scope when no hook input. Current branch upstream; `--from`/`--to` overrides for testing; explicit error when ambiguous. | P3-T05 | `[ ]` | No-upstream case documented and deterministic; overrides validated. | CLI scope tests |
| P3-T07 | `scan --show-scope` diagnostics. List resolved refs, commits, and strategy without running detection. | P3-T06 | `[ ]` | Output matches the eventual scan scope for the same fixture. | Golden scope tests |
| P3-T08 | Fixture harness. Script that builds bare remotes + clones and records expected commit sets per scenario (new branch, update, force push, multi-ref, tag, delete, stale tracking ref). | P3-T01 | `[ ]` | Every `ARCHITECTURE.md` §4 scenario has a generated fixture and expected set. | Harness self-test in CI |

**DoD:** scope correctness proven by fixtures, never by manual inspection. Working-tree changes cannot influence scope.

---

# Phase P4 — Diff and Content Extraction

**Objective:** Exact added-line extraction with file/line/column metadata, bounded and safe. **Deps:** P3.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P4-T01 | Streaming `git log -p -U0` parser. Single process per scan; `%x1e`/`%x1f` record delimiters; hunk-header line accounting; ignore deleted lines and `+++` headers. | P3-T08 | `[ ]` | Line numbers match the post-commit file for every added line in fixtures. | Golden patch→records tests |
| P4-T02 | Encoding and path edge cases. CRLF, no trailing newline, `\ No newline at end of file`, quoted/Unicode paths, spaces, renames (`--find-renames`), mode changes, empty files. | P4-T01 | `[ ]` | Rename-only commit yields zero added lines; each edge case has a fixture. | Fixture corpus |
| P4-T03 | Binary/LFS detection and size guards. `--numstat`/NUL heuristic; `maxFileBytes` (2 MB), `maxLineBytes` (64 KB), `maxPatchBytes` (200 MB), `maxCommits` (500); truncation recorded as a warning. | P4-T01 | `[ ]` | Binary never decoded as text; every cap emits a typed warning; exceeding caps marks `scan.incomplete` per policy. | Guard boundary tests |
| P4-T04 | Path validation. Repo-relative POSIX paths; reject absolute, `..`, NUL, and anything resolving outside root; never touch the filesystem with an unvalidated path. | P4-T02 | `[ ]` | Traversal fixtures rejected before any read. | Adversarial path tests |
| P4-T05 | Multi-line window. Bounded sliding window per file for PEM blocks; memory ceiling independent of file size. | P4-T01 | `[ ]` | PEM block split across added lines is reassembled up to the window limit; window never exceeds its bound. | Multi-line fixtures + memory test |
| P4-T06 | Extraction telemetry. `filesInspected`, `addedLinesInspected`, `patchBytes`, per-commit `filesChanged`/`addedLines`. | P4-T03 | `[ ]` | Counts match fixture ground truth exactly. | Counter tests |
| P4-T07 | Parser fuzzing. `go test -fuzz` target plus a persisted corpus of crashing patches. | P4-T01 | `[ ]` | 60 s fuzz run with no panic and bounded memory; corpus committed. | Fuzz target |

**DoD:** parser ≥ 90% branch coverage; no panics on the corpus; a secret on line 1,000 is located exactly.

---

# Phase P5 — Detection Engine Core and Pattern Rules

**Objective:** Modular, data-driven rules for every required credential family. **Deps:** P4.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P5-T01 | Rule interface, registry, metadata. `{id, description, category, severity, confidence base, regex, secretGroup, entropyFloor, contextKeywords, validator, remediation}`; compiled and validated at startup. | P4-T07 | `[ ]` | Malformed rule fails fast naming the rule ID; registry is enumerable for docs generation. | Registry tests |
| P5-T02 | Match normalization and overlap resolution. Longest/most-specific rule wins; one finding per (rule, location); precedence documented. | P5-T01 | `[ ]` | Overlapping fixtures produce deterministic single findings. | Overlap fixtures |
| P5-T03 | Cloud/provider rules. AWS access key ID + secret access key, GCP API key + service-account key, Azure storage/connection strings, DigitalOcean token. | P5-T01 | `[ ]` | ≥3 positive and ≥3 negative fixtures each, including realistic placeholders. | Per-rule tables |
| P5-T04 | SCM/SaaS rules. GitHub PAT/app/OAuth, OpenAI, Stripe live/restricted/test, Slack token + webhook, Discord webhook, npm/PyPI tokens. | P5-T03 | `[ ]` | As above; test-mode keys classified Medium. | Per-rule tables |
| P5-T05 | Token and key-material rules. JWT (three-part), `Bearer` tokens, private-key headers and PEM bodies (RSA/EC/OPENSSH/PGP/PKCS8). | P5-T04 | `[ ]` | Private-key headers are Critical; PEM body matched via the multi-line window. | Per-rule tables |
| P5-T06 | Generic rules. Database URIs with credentials, `KEY=value` assignments, generic API-key fields, webhook URLs containing tokens. | P5-T05 | `[ ]` | Generic rules never block on their own without a real value (see P6 scoring). | Per-rule tables |
| P5-T07 | Offline structural validators. Prefix/length/charset/checksum where possible; validators may lower confidence but never invent certainty. | P5-T03 | `[ ]` | Each validator has positive + near-miss fixtures. | Validator tests |
| P5-T08 | Finding construction. Deterministic IDs (`first12(sha256(ruleId|file|line|commit|normalizedValue))`), per-commit attribution, category/severity/confidence/remediation always present. | P5-T02 | `[ ]` | Same input → byte-identical IDs across runs and platforms. | Determinism test |
| P5-T09 | Rule authoring guide and fixture convention. Documented in `docs/RULE-AUTHORING.md`; fixture naming and harness. | P5-T08 | `[ ]` | A new rule can be added by following the guide without reading engine internals. | Doc review + sample rule PR |

**DoD:** every rule family in the brief implemented; every rule has fixtures that are mandatory in review; regexes free of catastrophic backtracking (timed tests).

---

# Phase P6 — Entropy, Context and Detection Accuracy

**Objective:** Catch unknown-format secrets without becoming noise. **Deps:** P5.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P6-T01 | Shannon entropy + charset classification (hex/base64/base62/alnum) over candidate tokens `[A-Za-z0-9+/=_-]{20,}`. | P5-T08 | `[ ]` | Entropy math unit-tested against hand-computed vectors. | Entropy unit tests |
| P6-T02 | Calibration corpus. Labeled secrets vs benign random strings, hashes, UUIDs, minified code, base64 assets, lockfile integrity hashes. | P6-T01 | `[ ]` | Corpus has ≥200 labeled samples per class, committed with provenance. | Corpus review |
| P6-T03 | Context analyzer. Assignment target, keyword proximity, file-type weighting (`.env`, `.yaml`, `.json`, `.tf`, `.pem`), placeholder markers. | P6-T02 | `[ ]` | Context can raise confidence/severity; absence of context lowers both; never blocks alone. | Context fixtures |
| P6-T04 | Scoring model. Combine detector strength + context into confidence; cap entropy-only at Medium. | P6-T03 | `[ ]` | Entropy alone never yields Critical/High; score is explainable in the finding (`detector` field). | Scoring table tests |
| P6-T05 | Evidence-based suppression. Lockfiles, `integrity` fields, checksums, documented test-data conventions — reported as suppressed with reason, not hidden. | P6-T04 | `[ ]` | `sha256` lockfile hashes do not block; a real key in a lockfile still reports. | Regression fixtures |
| P6-T06 | Accuracy benchmark harness. Labeled corpus runner producing precision/recall/FPR per rule and overall; JSON result committed. Subtasks: document the measurement methodology and dataset provenance (`docs/DETECTION-QUALITY.md`): sample counts per class, how overlapping findings are counted, what counts as "detected". | P6-T04 | `[ ]` | Reproducible in CI; numbers, not claims; methodology complete enough that the Q2 targets can be judged rather than assumed. | Benchmark run + methodology review |
| P6-T07 | Threshold tuning. Calibrate defaults to the approved initial targets; record every constant with its evidence. | P6-T06 | `[ ]` | ≥95% recall and ≤5% FPR on the committed labeled corpus, reported per rule and overall (Q2, approved 2026-11-30 — targets become release gates once P6-T06 methodology is in place); any tuning ships a new benchmark. | Benchmark diff in the change set |

**DoD:** benchmark committed and reproducible; no untested tuning constant.

---

# Phase P7 — False-Positive Management and Allowlists

**Objective:** Precise, auditable suppression with no silent blindness. **Deps:** P6.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P7-T01 | `.pushshieldignore` format. Path globs, rule IDs, salted-hash values; parser, validation, documentation. | P6-T07 | `[ ]` | Invalid entries fail validation with the line number; no plaintext secret is ever required or stored. | Parser tests |
| P7-T02 | Config allowlist support and precedence. Paths/rules/values; repo+user merge; deterministic precedence. | P7-T01 | `[ ]` | Precedence documented and tested; globs cannot escape their documented scope. | Precedence tests |
| P7-T03 | Suppressed findings stay visible. `suppressed:true`, `suppressionReason`, counted in `suppressedCount`. | P7-T02 | `[ ]` | JSON and human output both show suppressed items with a reason. | Output tests |
| P7-T04 | Inline suppression marker. `pushshield:ignore <rule-id>` scoped to the same line only. | P7-T03 | `[ ]` | Marker on line N cannot suppress line N+1 or the file. | Scoping tests |
| P7-T05 | Built-in safe patterns. Obvious placeholders, documentation examples, test-fixture conventions — each documented. | P7-T03 | `[ ]` | Safe patterns have positive (still detected) and negative (suppressed) fixtures. | Rule fixtures |
| P7-T06 | "Why was this suppressed?" explanation in human output. | P7-T03 | `[ ]` | Reason names the mechanism (path glob, rule ID, hash, inline marker). | Golden output |
| P7-T07 | Critical-rule suppression guardrail. Suppressing Critical categories requires explicit config, never a bare inline marker. | P7-T04 | `[ ]` | Inline attempt on a Critical rule is reported as not suppressed + warning. | Guard tests |

**DoD:** every suppression mechanism has examples in docs; a review checklist item exists in `SECURITY.md` §8.

---

# Phase P8 — Severity Classification and Policy Engine

**Objective:** Consistent severity and a blocking policy that cannot be relaxed accidentally. **Deps:** P7.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P8-T01 | Severity table and per-rule mapping, documented in `SECURITY.md` §4. | P7-T07 | `[ ]` | Every rule's severity has a written rationale; table and code agree (test asserts it). | Severity table test |
| P8-T02 | Confidence gating and `minConfidence`. | P8-T01 | `[ ]` | Boundary confidence values behave as specified in the truth table. | Boundary tests |
| P8-T03 | Policy evaluation. Block severities, suppression handling, `failClosed`, `blocked`, `blockReason`. All logic inside `internal/policy`. | P8-T02 | `[ ]` | `blocked` is true iff `summary.blocking > 0`, or `scan.incomplete && failClosed`. | Truth-table tests |
| P8-T04 | Config guardrails and effective-policy echo. Relaxing Critical requires an explicit **user-level** key; repo relaxations are rejected (Q4); `failClosed` is not repo-controllable (Q3); unsafe combinations warn; `policy.configSources` and `policy.relaxations` explain the decision. | P8-T03 | `[ ]` | Every applied weakening appears in `policy.relaxations` with source `user`; no relaxation is ever attributed to `repo`; a blocked user can explain the decision from JSON alone. | Config guard tests |
| P8-T05 | Hook-facing decision summary. Which finding blocked, how to proceed, `--no-verify` escape hatch (documented, not encouraged). | P8-T03 | `[ ]` | Message contains no raw values and names file:line + rule. | Golden message test |
| P8-T06 | Policy property tests. Sweep severity × confidence × suppressed × incomplete. | P8-T05 | `[ ]` | Full cross-product covered; no policy branch outside `internal/policy`. | Property tests |

**DoD:** truth table reviewed; default policy blocks Critical/High at confidence ≥ medium.

---

# Phase P9 — JSON Report, Masking and Human Output

**Objective:** One trustworthy report format and leak-proof masking. **Deps:** P8.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P9-T01 | Report model and serializer for every command, per `docs/JSON-CONTRACT.md`; optional fields omitted or null exactly as documented. | P8-T06 | `[ ]` | Every envelope passes schema validation; no undocumented fields. | Schema fixtures |
| P9-T02 | Masker. Single choke point; first/last ≤4 chars over 16 chars, ≤4 total under 16, nothing under 8; `--no-preview`. | P9-T01 | `[ ]` | Property tests prove no output contains a full match; every output path uses the masker. | Masking property tests |
| P9-T03 | Deterministic IDs and stable sorting (severity, file, line, rule). | P9-T01 | `[ ]` | Repeated runs produce identical ordering and IDs. | Determinism test |
| P9-T04 | Human renderer. Summary, findings grouped by severity, file:line, masked preview, remediation, color only on TTY, `NO_COLOR`. | P9-T02 | `[ ]` | Output names location, severity, and fix; exit code correct; no color codes when piped. | Golden human output |
| P9-T05 | Report file writer. Atomic temp+rename inside `<git-dir>/pushshield/`, mode 0600, directory 0700 where supported. | P9-T01 | `[ ]` | Never written outside the git dir; partial files impossible. | Atomicity + path tests |
| P9-T06 | Contract/schema tests wired into CI. Subtasks: JSON Schema file kept beside the contract; Go emits → validate; unknown-major rejection documented. | P9-T01 | `[ ]` | A contract change without schema update fails CI. | Schema test |
| P9-T07 | Leak tests. Generate every output from secret-laden fixtures and assert raw values absent from stdout, stderr, report file, and human text. | P9-T02 | `[ ]` | Automated grep finds zero raw secrets across all outputs. | Leak suite |

**DoD:** masking audited by a second reviewer; contract tests required for merge.

---

# Phase P10 — Git Hook Installation and Enforcement

**Objective:** Durable, fail-closed push protection that coexists with real-world hooks. **Deps:** P9.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P10-T01 | Hook shim generator. POSIX `sh`, embedded absolute engine path, no `PATH` lookup, no interpolation of repo-controlled strings, forwards stdin and "$1"/"$2" untouched. | P9-T05 | `[ ]` | Shim contains only the engine path, fixed logic, and quoted variables; no shell metacharacter from the repo can reach it. | Shim snapshot + injection fixtures |
| P10-T02 | Install with chaining and state. Existing `pre-push` preserved byte-for-byte as `pre-push.pushshield-chained`; state file records hashes and mode; install is idempotent. | P10-T01 | `[ ]` | Existing hook content preserved exactly; second install reports `unchanged`; mode preserved. | Hook state-machine tests |
| P10-T03 | `core.hooksPath` and worktree handling. Resolve via `git rev-parse --git-path hooks`; inside-repo hooks path honored; outside-repo refused without explicit flag; worktree installs once in the common dir. | P10-T02 | `[ ]` | Global hooksPath scenario never writes outside the repo without opt-in; worktree + main share one hook. | Fixture repos with hooksPath variants |
| P10-T04 | Uninstall with restore. Verify shim hash; restore chained hook; never delete unmanaged content; refuse on drift with explanation; idempotent. | P10-T02 | `[ ]` | Unmodified shim restores the original hook; modified shim refuses; second uninstall is a no-op. | State-machine tests |
| P10-T05 | Update/drift detection. Detect modified or legacy shims, require `--force`, explain what changed. | P10-T04 | `[ ]` | A tampered shim is detected and reported by install, uninstall, and `hook status`. | Tamper tests |
| P10-T06 | Fail-closed wrapper. Missing binary, non-zero exit, timeout, crash, truncated output → block with an actionable message. | P10-T01 | `[ ]` | Only exit 0 allows; every other condition blocks and names the cause. | Failure-injection tests |
| P10-T07 | `hook status`. Report installed state, chaining, hash integrity, effective hooks path and its source. | P10-T05 | `[ ]` | Status matches filesystem reality in all fixture states; JSON variant validates against contract. | Status tests |
| P10-T08 | E2E push matrix. Real `git push` to local bare remotes with the hook installed: blocked secret push, allowed clean push, chained hook order (existing hook runs first, Q7), `--no-verify` bypass, deletion-only push, tag push carrying a secret, tag on already-pushed commits. | P10-T06 | `[ ]` | Blocked push creates no objects on the remote; chained hook runs first; bypass documented. | E2E on Windows, Linux, macOS |

**DoD:** E2E runs in CI; manual checklist signed off on three OSes.

---

# Phase P11 — VS Code Extension

**Objective:** Professional extension that provisions its bundled engine and presents findings, with zero detection logic. **Deps:** P9 (contract), P10 (last report).

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P11-T01 | Scaffold. TypeScript, pinned `@types/vscode`, `engines.vscode` declared, esbuild bundling, `vsce` targets declared for `win32-{x64,arm64}`, `linux-{x64,arm64}`, `darwin-{x64,arm64}`, activation only when a Git repo is present. | P9-T06 | `[ ]` | Package builds per target; activation is guarded; no runtime dependency beyond the VS Code API. | Build + activation test |
| P11-T02 | Engine provisioner (Q22, revised 2026-12-01). Detect `process.platform`/`process.arch`, select the one bundled binary per the package manifest, copy it atomically into a versioned engine store under the OS user-data directory, verify SHA-256, set mode `0755` on POSIX, and refuse a missing, corrupt, hash-mismatched, or unsupported target. **No discovery:** no `executablePath`, no workspace `bin/`, no `PATH`. | P11-T01 | `[ ]` | Store path is stable across extension updates; hash mismatch, zero-length file, read-only/locked store, wrong target, and unsupported platform each fail with an actionable message and install no hook; concurrent provisioning is safe. | Provisioner unit tests (hash mismatch, read-only, EEXIST race, wrong arch) |
| P11-T03 | Spawn client. `spawn(exe, args, {shell:false, env: sanitized})`, timeout with kill escalation, capture sanitized stderr, exit-code mapping; `exe` is always the verified store path, and a store directory belonging to a different extension version is refused. | P11-T02 | `[ ]` | No `exec`, no shell, no string interpolation of user input; timeout kills the child; no path from a setting, `PATH`, or the workspace can reach `spawn`. | Client tests with fake engines |
| P11-T04 | Runtime contract validation. Typed model mirroring the contract; reject unknown major version, wrong enums/types, missing required fields. | P11-T03 | `[ ]` | Malformed payloads are rejected with a clear message; no `any` reaches the view layer. | Validation tests |
| P11-T05 | Commands. Scan outgoing changes, show last report, open finding, copy remediation, enable/disable protection (consent-gated hook install/removal), show engine status, show output. | P11-T04 | `[ ]` | Every command has a failure path with a user-visible message; hook-changing commands require explicit confirmation; declining leaves the repository untouched. | Command tests |
| P11-T06 | Findings tree. Severity → file → finding; counts; icons; empty, loading, and error states; click opens the location. | P11-T05 | `[ ]` | Tree matches report counts; clicking opens the exact file:line:column. | Unit tests + manual UX pass |
| P11-T07 | Diagnostics. Publish findings at line/column with mapped severity and masked message; clear on rescan; setting to disable. | P11-T06 | `[ ]` | No raw secret in any diagnostic text; diagnostics clear when findings disappear. | Diagnostics tests |
| P11-T08 | Status bar state machine. Ready / scanning / findings(n) / scanner-unavailable / error. | P11-T07 | `[ ]` | State matches engine state within one refresh; no stuck "scanning". | State-machine tests |
| P11-T09 | Blocked-push notification. Read last report on activation, notify with "Open report" and "Scan now". | P11-T08 | `[ ]` | Notification appears once per report ID; opening it shows matching findings. | Integration test with fixture report |
| P11-T10 | Settings and onboarding. `scanTimeoutMs`, `showInlineDiagnostics`, `refreshHookOnUpdate`; **no `executablePath`** (Q15 superseded); hook-installed detection; first-run consent prompt. | P11-T09 | `[ ]` | Settings documented and honored; onboarding triggers only when the hook is absent; no setting can point the extension at a different binary. | Settings tests |
| P11-T11 | Engine lifecycle. Re-provision on extension update into a new store directory, refresh the hook to the new path, prune the previous store, verify the engine's reported version matches the manifest, and handle extension uninstall/downgrade with an explicit state and remedy. | P11-T02 | `[ ]` | Update refreshes the hook without re-prompting unless the hook was modified; a pruned store is never referenced; uninstall leaves no silent failure — the hook message states the remedy and exact removal command. | Lifecycle tests (update, downgrade, uninstall, repair) |
| P11-T12 | No-network guarantee. Assert the extension performs no download or update check for the engine: no HTTP module in the bundle, provisioning works with networking disabled, and no code path writes a fetched binary. | P11-T02 | `[ ]` | Offline install-and-provision test passes; bundle audit finds no network client used by engine provisioning. | Offline provisioning test + bundle audit |

**DoD:** `vsce package --target` succeeds for every matrix target; engine provisioning works offline; every failure mode demonstrated by a test; no unhandled promise rejections.

---

# Phase P12 — Go ↔ Extension Integration and Contract Tests

**Objective:** Prove both components agree on every envelope, including failures. **Deps:** P10, P11.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P12-T01 | Shared contract fixtures. One directory of valid/invalid JSON consumed by both Go and TS suites; generated from the contract, not hand-copied twice. | P11-T04 | `[ ]` | Both suites read the same files; fixtures cover every command and error code. | Fixture consumption test |
| P12-T02 | Emit → validate → parse test. Go writes JSON, schema validates it, TS parser accepts it without coercion. | P12-T01 | `[ ]` | Contract drift fails CI. | Contract test |
| P12-T03 | Failure-injection harness. Fake engines producing timeout, garbage, partial JSON, wrong major version, exit codes 2–10. | P11-T03 | `[ ]` | Each case produces its documented extension behavior; no crash. | Harness tests |
| P12-T04 | End-to-end blocked push. Hook blocks a real push, writes the report, extension renders identical counts and locations. | P12-T02 | `[ ]` | Counts and file:line agree between engine JSON and extension tree; scenario scripted. | E2E test |
| P12-T05 | Version compatibility matrix. Document and test contract major/minor handling; extension declares supported majors. | P12-T04 | `[ ]` | Unknown minor tolerated, unknown major refused with a clear message. | Matrix tests |

**DoD:** integration suite green on three OSes and required for merge.

---

# Phase P13 — Security Hardening and Adversarial Testing

**Objective:** Break PushShield before someone else does. **Deps:** P12.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P13-T01 | Threat-model review against `SECURITY.md`; update the document with implemented mitigations and gaps. | P12-T05 | `[ ]` | Every threat T1–T7 has an implemented or accepted mitigation named in the doc. | Review record |
| P13-T02 | Command-injection suite. Branch names, filenames, remote names, refs containing `;`, `$()`, backticks, newlines, quotes. | P13-T01 | `[ ]` | No shell exists (grep + runtime assertion); all fixtures complete with defined exit codes. | Adversarial fixtures |
| P13-T03 | Path traversal suite. Crafted diff headers, symlinks, submodules, `core.quotePath` variants, absolute paths, `..` segments, NUL. | P13-T02 | `[ ]` | Nothing is read or written outside the repository; fixtures rejected safely. | Traversal tests |
| P13-T04 | Resource exhaustion. Huge patch, huge single line, deeply nested diff, thousands of refs, many subprocesses. | P13-T03 | `[ ]` | Every case terminates within the timeout with a defined exit code and bounded memory. | Bounds tests |
| P13-T05 | Tampering suite. Modified shim, forged state file, malicious `.pushshield.json`, external hooksPath, PATH-shadowed git. | P13-T04 | `[ ]` | Tampering cannot enable a silent pass; failures are loud and fail closed. | Tamper tests |
| P13-T06 | Bypass analysis. `--no-verify`, GUI clients, env overrides, uninstalled hooks; document residual risk honestly. | P13-T05 | `[ ]` | Documented in `SECURITY.md` §7; no claim of complete protection. | Doc review |
| P13-T07 | Dependency audit and inventory. Go stdlib-only check; extension dependency inventory; lockfile; reproducible build check. | P13-T06 | `[ ]` | No high/critical advisory open; inventory committed. | CI audit |
| P13-T08 | Review pass. Self-review checklist plus pen-test notes committed as `docs/security-review-v1.md`. | P13-T05 | `[ ]` | Findings fixed or accepted with rationale; checklist complete. | Review record |

**DoD:** security checklist complete; residual risks listed in `SECURITY.md`.

---

# Phase P14 — Performance and Scalability

**Objective:** Fast enough that developers never disable the hook. **Deps:** P13.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P14-T01 | Benchmark harness. 1/50/500 commits, large files, many files, binary-heavy repos, 50 MB patch. Subtasks: document reference hardware, workload definitions, measurement method (warm-up, run count, what is timed), and per-platform memory definition before any budget is enforced (Q21). | P13-T08 | `[ ]` | Reproducible numbers committed with conditions; harness runs in CI. | Benchmark run |
| P14-T02 | Profile and optimize. CPU and allocation profiles of diff parsing and detection; remove hot-path allocations with evidence. | P14-T01 | `[ ]` | Each optimization shows before/after numbers, no behavior change. | Profile + benchmark diff |
| P14-T03 | I/O review. One Git process per scan, no blob re-reads, bounded buffers. | P14-T02 | `[ ]` | Process count per scan is asserted in a test. | Process-count test |
| P14-T04 | Parallelism decision. Measure before adding concurrency; document the decision either way. | P14-T02 | `[ ]` | Decision recorded with numbers; no speculative concurrency. | Benchmark evidence |
| P14-T05 | **Deferred.** Hook wall-clock timeout. Impact of its absence (indefinite block, manual recovery, `--no-verify` pressure) is documented in `SECURITY.md` §7 item 18 and `docs/VALIDATION-2026-12-03.md` §11. When implemented, the timeout must still fail closed, be actionable, be excluded from the measured scan budget, and be reported separately. | P14-T04 | `[ ]` | Not met: no timeout exists. Bounded Git subprocesses (30 s) and the extension spawn timeout (60 s) are the current mitigations. | Timeout tests (to add with the feature) |
| P14-T06 | CI regression thresholds. Fail when a benchmark exceeds baseline by >20%. | P14-T05 | `[ ]` | Deliberate slowdown turns CI red. | CI run |

**DoD:** approved budgets (Q21) met **or** explicitly renegotiated with the owner: median ≤1.5 s for a 1-commit push; 500-commit/50 MB within 30 s and ≤512 MB — measured under the documented conditions, never asserted.

---

# Phase P15 — Cross-Platform Validation

**Objective:** Credible Windows, Linux, macOS support. **Deps:** P14.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P15-T01 | Path handling audit. Separators, drive letters, UNC, case sensitivity, long paths, Unicode. | P14-T06 | `[ ]` | Platform-specific code paths each have a test; paths normalized in output. | Unit tests per platform |
| P15-T02 | Hook shim validation. Git for Windows `sh`, macOS `/bin/sh`, Linux dash/bash; quoting of spaces and non-ASCII paths. | P15-T01 | `[ ]` | Hook installs, blocks, and uninstalls on all three OSes. | E2E matrix |
| P15-T03 | Encoding and line endings. CRLF, UTF-8 BOM, UTF-16 (skip + warn), invalid UTF-8 bytes. | P15-T01 | `[ ]` | Identical findings across platforms for the same fixture (paths normalized). | Fixture matrix |
| P15-T04 | Bundled-engine permissions and platform constraints. `.exe` naming, `chmod 0755`, executable-bit verification, macOS quarantine/Gatekeeper behaviour of the provisioned copy, read-only extension install directory, store location per OS. | P15-T02 | `[ ]` | Provisioning and hook execution work from a clean install on each target; a non-executable or blocked binary fails provisioning rather than the first push. | Install smoke test per platform |
| P15-T05 | CI cross-platform E2E and target naming (`win32-x64`, `win32-arm64`, `linux-x64`, `linux-arm64`, `darwin-x64`, `darwin-arm64`). | P15-T02 | `[ ]` | All OS jobs green; artifacts and packages named per target. | CI run |
| P15-T06 | Documented platform limitations, including unsupported targets and Remote-SSH/WSL/container host behaviour. | P15-T03 | `[ ]` | Limitations are accurate and match tests. | Doc review |

**DoD:** all OS jobs green; release checklist includes a smoke test per platform.

---

# Phase P16 — Documentation, Examples and Fixtures

**Objective:** A user can install, configure, and trust PushShield from docs alone. **Deps:** P13.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P16-T01 | Final README. Install, quick start, CLI reference, extension usage, troubleshooting, FAQ. | P13-T08 | `[ ]` | Every documented command/flag exists and is tested. | Docs-vs-help test |
| P16-T02 | Sync `ARCHITECTURE.md` and `SECURITY.md` with the implementation; remove planning-only language. | P16-T01 | `[ ]` | No document describes a module or behavior that does not exist. | Review |
| P16-T03 | Rule reference generated from rule metadata. | P16-T02 | `[ ]` | Generation is checked in CI; hand-edited drift fails. | Generation test |
| P16-T04 | Config reference plus example `.pushshield.json` and `.pushshieldignore`. | P16-T02 | `[ ]` | Examples validate against the config schema in a test. | Schema test |
| P16-T05 | Sample vulnerable repository and safe fixture repository for demos/tests. | P16-T04 | `[ ]` | Demo reproduces a blocked push deterministically. | Demo script |
| P16-T06 | Contribution guide, issue templates, code-of-conduct decision. | P16-T01 | `[ ]` | PR checklist includes security items from `SECURITY.md` §8. | Review |
| P16-T07 | Troubleshooting decision tree for blocked pushes and broken hooks. | P16-T01 | `[ ]` | Covers missing binary, tampered hook, external hooksPath, timeout, false positive. | Review |

**DoD:** docs reviewed for accuracy; stale-doc detection in CI.

---

# Phase P17 — Packaging, Distribution and CI/CD

**Objective:** Reproducible, verifiable release artifacts. **Deps:** P16.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P17-T01 | Engine release build. Cross-compile `win32-{x64,arm64}`, `linux-{x64,arm64}`, `darwin-{x64,arm64}` with `CGO_ENABLED=0`, `-trimpath`, and injected version/commit/date; record the toolchain and flags; ship the MIT `LICENSE` (Q14). | P16-T07 | `[ ]` | Tagged build produces all six engine binaries; a rebuild of the same commit reproduces byte-identical binaries or the difference is documented and accepted. | Dry-run tag + rebuild comparison |
| P17-T02 | Integrity manifest. Per-target SHA-256, size, and engine version generated from the built binaries, with no timestamps; verified during packaging and at activation. | P17-T01 | `[ ]` | Manifest matches every binary; a deliberately corrupted binary fails the packaging gate and then fails provisioning with an actionable message. | Manifest verification + corruption test |
| P17-T03 | Per-target `.vsix` packaging. One `vsce package --target` per matrix row containing exactly one engine binary plus the manifest and no dev dependencies or source maps; universal fallback package built from the same inputs; marketplace metadata; extension/manifest/engine version sync. | P17-T01 | `[ ]` | Each package contains exactly one engine binary for its target with a matching manifest hash; a version mismatch fails the release; package size is recorded. | Package-content + version-sync test |
| P17-T04 | Install mechanisms. VS Code Marketplace per target and `.vsix` sideload (including the universal package); no `go install`, no separate CLI download, no PATH step requiring elevation. | P17-T02 | `[ ]` | Each documented path installs, provisions, and blocks a secret push on a clean profile with networking disabled. | Install smoke test per target |
| P17-T05 | Tag-triggered release workflow: build → manifest → per-target package → packaged smoke test per OS → publish; changelog generation; no secrets in logs. | P17-T04 | `[ ]` | Workflow runs end-to-end on a dry run; logs contain no credentials; partial publication cannot leave a target missing. | Dry-run release |
| P17-T06 | SBOM/provenance. Record dependency inventory; stdlib-only engine stated as a supply-chain property; attach checksums and license to the release. | P17-T05 | `[ ]` | SBOM, checksums, and license generated and attached. | Artifact inspection |
| P17-T07 | Signing and platform trust decision (Q16) applied to the bundled executables: minisign/cosign for artefacts, plus macOS notarization and Windows signing expectations; validate on clean machines. | P17-T02 | `[ ]` | Decision documented with rationale and cost; unsigned behaviour (Gatekeeper/SmartScreen/antivirus) recorded honestly; clean-machine validation shows the documented outcome. | Clean-machine validation per platform |
| P17-T08 | Packaged-extension E2E per target. Install the real `.vsix`, provision offline, complete consent-gated setup, block a secret push from an external terminal, then simulate extension update and uninstall. | P17-T03 | `[ ]` | Every supported target passes; update refreshes the hook and prunes the old store; uninstall produces the documented fail-closed message and removal path. | E2E matrix on real packages |

**DoD:** dry-run release succeeds; rollback/delete-release procedure documented.

---

# Phase P18 — Final Validation and Release

**Objective:** Ship v1.0.0 with evidence. **Deps:** P17.

| ID | Task | Deps | Status | Done when (acceptance) | Tests |
|---|---|---|---|---|---|
| P18-T01 | Full regression. Unit, fixtures, E2E, adversarial, contract, performance. | P17-T06 | `[ ]` | All suites green on all platforms. | Full CI run |
| P18-T02 | Acceptance-criteria audit of every `[x]` task against evidence. | P18-T01 | `[ ]` | No task marked complete without linked evidence. | Audit report |
| P18-T03 | Known-limitations review and security sign-off. | P18-T02 | `[ ]` | Limitations current; no open P0/Critical defect. | Review record |
| P18-T04 | Documentation freeze and final changelog. | P18-T03 | `[ ]` | `CHANGELOG.md` has a dated release section; docs frozen. | Review |
| P18-T05 | Release and post-release verification from a clean environment. | P18-T04 | `[ ]` | Artifacts install and block a real secret push on each platform. | Clean-machine verification |
| P18-T06 | Retrospective and v1.1 backlog. | P18-T05 | `[ ]` | Backlog committed; retrospective notes added. | Review |

**DoD:** release published; verification report committed as `docs/release-verification-v1.0.0.md`.

---

## 20. Cross-cutting requirements (apply to every phase)

- **Security review:** every PR from P12 onward runs the `SECURITY.md` §8 checklist.
- **No secret leakage:** any new output path must be added to the P9-T07 leak suite.
- **Fail closed:** any new failure branch must be added to the P10-T06 injection suite.
- **No shell:** any new process execution is argv-only and reviewed in P13-T02.
- **Determinism:** new finding fields must preserve stable IDs (P5-T08) and ordering (P9-T03).
- **Docs:** a user-visible behavior change updates the reference docs in the same change set.

## 21. Requirement traceability

| Brief section | Requirement | Tasks |
|---|---|---|
| §2 A | Go engine, standalone, own detection | P1, P2, P3–P9 |
| §2 B | VS Code presentation only, no detection | P11, P12 |
| §2 C | JSON over stdio, no servers/DB | P2-T07, P9-T01, docs/JSON-CONTRACT.md |
| §3.1 | Pre-push protection, exact push range, fail closed | P3, P4, P10 |
| §3.1 | Tag pushes included in the scanned range (Q6) | P3-T04, P3-T08, P10-T08 |
| §3.2 | Pattern + entropy + context detection | P5, P6 |
| §3.3 | Severity classes, default blocking policy | P8, SECURITY.md §4 |
| §3.4 | Structured JSON reports, masked values | P9 |
| §3.5 | CLI commands and exit codes | P2, docs/JSON-CONTRACT.md §5 |
| §3.6 | Safe hook install/uninstall, hooksPath, worktrees | P10 |
| §3.7 | Extension UX: status, panel, navigation, remediation | P11 |
| §4 | Local-first, no network, no secrets in output, safe process/path handling | P2-T03, P4-T04, P9-T02/T07, P13 |
| §5 | Go + TypeScript + VS Code API + Git CLI, stdlib preferred | P1, P5, P11-T01 |
| §6 | Reliable, secure, modular, cross-platform, documented | P14, P15, P16 |
| §7 | Phased roadmap with acceptance and testing | This board + ROADMAP.md |
| §8 | TASKS.md plus README/ARCHITECTURE/SECURITY/CHANGELOG | P0-T05, P16 |
| §10 | Plan first, no implementation before approval | P0-T07 |
| §11 | Production-quality release | P17, P18 |
| §1 | Product intent (local-first push protection) — no independently testable requirement | `ARCHITECTURE.md` §1 goals, `README.md` |
| §9 | Narrative/constraint section — no independently testable requirement | `ARCHITECTURE.md` §1 non-goals, `ROADMAP.md` "Out of Scope for v1" |

Additional requirements introduced by the 2026-11-30 owner decisions (not in the original brief) are traced here:

| Requirement | Source | Tasks |
|---|---|---|
| Fail-closed non-negotiable; user-level override only | Q3 | P8-T03, P8-T04, P10-T06 |
| Repository config tightens only | Q4 | P2-T04, P8-T04, P13-T05 |
| Tag pushes scanned | Q6 | P3-T04, P3-T08, P10-T08 |
| Existing hooks preserved byte-for-byte, run first | Q7 | P10-T02, P10-T08 |
| MIT License | Q14 | P1-T01, P17-T01 |
| 95% recall / ≤5% FPR as gated targets | Q2 | P6-T02, P6-T06, P6-T07 |
| 1.5 s / 30 s / 512 MB budgets with defined conditions | Q21 | P14-T01, P14-T05, P14-T06 |
| Engine bundled in the extension; no separate install or executable discovery | Q22 (revised), Q10/Q15 superseded | P11-T02, P11-T11, P11-T12, P15-T04, P17-T01…T04, P17-T08 |

## 22. Board history

| Date | Change |
|---|---|
| 2026-11-30 | Board created. P0 in progress (documents drafted, approval pending). P1–P18 not started. |
| 2026-11-30 | Owner approved the architecture direction and Q2, Q3, Q4, Q6, Q7, Q14, Q21, Q22. Decisions folded into `ARCHITECTURE.md` (D11–D14, §5.3, §6.1, §14, §15), `SECURITY.md` (O8, §4, §5, §7, §8), `docs/JSON-CONTRACT.md` (`policy.relaxations`, tag refs, no-bundle), `ROADMAP.md` (decision table, P2/P3/P6/P8/P10/P14/P17, risk register). P0-T01…T06 reviewed and marked `[x]` with evidence; P0-T07 moved to `[~]` pending explicit P1 approval. P1 not started. |
| 2026-12-01 | **Q22 reversed: the engine is bundled in the extension.** P11-T02 replaced the locator with a provisioner (store, hash, permissions, unsupported targets); P11-T10 dropped `executablePath`; P11-T11/T12 added for engine lifecycle and the no-network guarantee; P15-T04/T05/T06 reworked for per-target packaging and permissions; P17-T01…T08 rewritten for cross-compile, manifest, per-target `.vsix`, packaged E2E, and signing; README, ARCHITECTURE §7.1/§11/§12/§15, SECURITY (O9, T8, §5, §7), JSON-CONTRACT §7, ROADMAP and CHANGELOG aligned. Q10 and Q15 settled by supersession. P0 remains closed for planning; P0-T07 still awaits the P1 go-ahead. |
| 2026-12-01 | Owner explicitly authorized full PushShield implementation; P0-T07 closed and the P1 gate opened. Corrected stale planning-only status. Initial go build ./... succeeded. |
