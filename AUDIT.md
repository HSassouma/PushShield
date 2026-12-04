# PushShield — Implementation Audit

**Audit date:** 2026-12-02
**Auditor:** implementation agent (DeepSeek V4.1 Flash Free)
**Scope:** entire repository at the project root (`PushShield/`)
**Repository state:** Git initialized on `main`, **zero commits**, all files untracked.

This document records the state found *before* remediation. It is evidence-backed:
every defect below was reproduced against the built binary or read directly from
the code. Statements about runtime behavior are limited to what was executed on
this machine (Windows 11, Git 2.55.0, Go 1.27.4); cross-compiled targets were not
executed.

---

## 1. Baseline measurements

| Check | Command | Result |
|---|---|---|
| Build | `go build ./...` | PASS (exit 0) |
| Vet | `go vet ./...` | PASS (exit 0) |
| Tests | `go test ./...` | PASS (exit 0) |
| Test coverage | `go test ./... -cover` | Only 4 of 14 packages have tests; 10 report 0.0% |
| Extension types | `npm run check-types` | PASS (exit 0) |
| Extension bundle | `npm run compile` | PASS (`dist/extension.js`, 48.4 kB) |
| Extension tests | `npm test` | **No test script exists** |
| CI workflows | `.github/workflows/` | **Empty** |
| Fixtures | `testdata/` | **Empty (0 files)** |
| Cross-compile | `scripts/cross.sh` | Not yet executed in this audit |

Coverage by package:

```
cmd/pushshield            0.0%
internal/allowlist        0.0%
internal/cli              0.0%
internal/config          53.4%  (8 tests)
internal/diffscan        83.2%  (12 tests)
internal/entropy         82.2%  (4 tests)
internal/gitx             0.0%
internal/hook             0.0%
internal/logging          0.0%
internal/policy           0.0%
internal/pushscope        0.0%
internal/report          53.4%  (6 tests)
internal/rules            0.0%
internal/scanner          0.0%
internal/version          0.0%
```

The passing test suite therefore proves very little about the security-critical
packages (`pushscope`, `hook`, `scanner`, `policy`, `allowlist`, `gitx`, `cli`).

---

## 2. Phase status (P0–P18)

Legend: **Implemented** = code exists and baseline builds; **Partial** = code exists
with known gaps; **Not started** = no evidence.

| Phase | Status | Evidence / gaps |
|---|---|---|
| P0 Requirements & architecture | **Complete** | `ARCHITECTURE.md`, `SECURITY.md`, `ROADMAP.md`, `docs/OPEN-QUESTIONS.md` present and detailed. |
| P1 Repo & tooling | **Partial** | `go.mod`, scripts, `.editorconfig`, MIT license, `.gitignore` exist. **No CI workflows**, `testdata/` empty, ESLint/Prettier config absent, scripts not yet exercised in this audit. |
| P2 Go CLI foundation | **Implemented** | Commands `scan`, `version`, `install-hook`, `uninstall-hook`, `hook status`, `config get/set/list`; typed exit codes; globals. Defects: `version` accepts arbitrary trailing args (see D7). |
| P3 Git integration & push scope | **Partial — critical bug** | Hook stdin parser, CLI scope, tags, force-push, new branches implemented. **Deletion pushes are rejected** because Git sends `(delete)` as the local ref (D1). One `git cat-file` subprocess per commit (D9). |
| P4 Diff & content extraction | **Implemented** | Streaming `git log -p`, quoted paths, CRLF, binary skip, line/file/patch caps, rename handling; tests 83.2%. |
| P5 Detection rules | **Implemented, under-tested** | Broad rule registry (cloud, VCS, payment, messaging, private keys, DB URIs, JWT, generic credentials). No rule-level tests. |
| P6 Entropy & context | **Implemented** | Shannon entropy, placeholder detection, context gating, medium cap; tests exist. |
| P7 Allowlists | **Implemented, untested** | Path globs, rule IDs, salted value hashes, inline markers, critical-rule guardrails, warnings. 0% coverage. |
| P8 Policy engine | **Implemented, untested** | Block severity/confidence/fail-closed/strict-large-files; repo-tighten-only merge has tests in `config`. 0% coverage in `policy`. |
| P9 Report & masking | **Implemented** | Envelope, deterministic IDs, masking, atomic writes, report file. 53.4% coverage. Report-file failure is swallowed (D8). |
| P10 Hook installation | **Partial — high bugs** | Non-destructive chaining, state hashing, atomic write. **Linked worktrees rejected** (D2); **missing state file allows silent overwrite** (D3); chained hook always run via `/bin/sh` (D4). 0% coverage. |
| P11 VS Code extension | **Partial** | Provisioning with SHA-256, commands, findings tree, status bar, report loading. Defects D10–D12. No extension tests. |
| P12 Go↔extension contract tests | **Not started** | No shared fixtures, no contract test harness. |
| P13 Security hardening | **Not started** | No adversarial suite, no traversal/injection/resource-exhaustion tests. |
| P14 Performance | **Not started** | No benchmark, no large-repo test. Per-commit `cat-file` is an obvious risk (D9). |
| P15 Cross-platform validation | **Not started** | Six targets scripted but never built/run. Windows hook path untested in E2E. |
| P16 Documentation & fixtures | **Partial / stale** | Docs are detailed but `README.md`, `CHANGELOG.md`, `TASKS.md` still claim “planning only / no implementation.” No example configs or fixtures. |
| P17 Packaging & CI | **Not started** | `package-vsix.sh` exists but manifest is a 5-line stub (`"targets": {}`); no CI, no release artifact verified. |
| P18 Final validation | **Not started** | No acceptance evidence. |

---

## 3. Confirmed defects

Severity reflects security/correctness impact, not effort.

### D1 — CRITICAL: every branch/tag deletion is rejected as malformed hook input

Git’s documented pre-push line for a deletion uses the literal local ref
`(delete)`, not a `refs/...` name. Reproduced with a real bare remote:

```
$ git push origin --delete feature
(delete) 0000000000000000000000000000000000000000 refs/heads/feature 9ae2b23...
```

`ParseStdin` calls `validRef(localRef)`, which requires the `refs/` prefix, so the
line is rejected with `E_USAGE` (exit 2). The hook treats every non-zero exit as a
block, so **deleting any remote branch or tag is impossible while the hook is
installed**. This is a false-block regression in the most common cleanup workflow.

**Fix:** accept `(delete)` only when the local OID is all zeros and the remote ref
is valid; classify as `delete`. Add a unit test with the exact Git line.

### D2 — HIGH: `install-hook` fails in every linked worktree

Reproduced: `git worktree add ../linked`, then `pushshield install-hook` in the
linked worktree returns `E_HOOK_UNSAFE_PATH` (exit 6). The resolved hooks dir is
the shared `<main>/.git/hooks`, which is outside the linked worktree root. The
extension works around this by passing `--hook-path`, but the CLI (and therefore
`install-hook` from a terminal) cannot install at all.

**Fix:** when the hooks directory is Git’s own common hooks dir for a linked
worktree (`ResolveHooksDir` already reports `source=worktree`), treat it as safe.
Keep rejecting arbitrary `core.hooksPath` outside the repository unless
`--hook-path` is explicit.

### D3 — HIGH: a missing state file allows silent overwrite of a modified managed hook

Reproduced: install, append `# user customization`, delete
`.git/pushshield/state.json`, run `install-hook` without `--force`. The command
returns `state: updated` and the customization is gone, while `hook status`
explicitly warns “run install-hook --force to repair.” This contradicts the
package contract (“a modified managed hook is never silently overwritten”).

**Fix:** if the shim is managed but state is missing (or has no hash), compare the
current bytes with the deterministic generated shim. Adopt only an exact match;
otherwise require `--force`. Also handle a state/hash mismatch consistently.

### D4 — HIGH: chained user hooks with non-sh shebangs are executed by `/bin/sh`

`GenerateShim` always runs the preserved hook as
`/bin/sh pre-push.pushshield-chained`. A Python/Node/Ruby hook with a valid
shebang and executable bit is therefore run by the wrong interpreter and fails
(usually blocking every push). The comment says this is for environments without
an exec bit.

**Fix:** execute directly when `-x` is set, falling back to `/bin/sh` only when it
is not executable. Preserve the chained hook’s exit code in both branches.

### D5 — HIGH: `--show-scope --json` prints human text to stdout

Reproduced:

```
$ pushshield scan --show-scope --json --from HEAD~0 --to HEAD
repository: C:\...
mode: cli  strategy: range
...
```

The contract reserves stdout for exactly one JSON document in `--json` mode. The
extension and any script consuming JSON will fail to parse. `renderScope` ignores
`g.JSON` and the report envelope entirely.

**Fix:** emit a normal envelope (with `scan` scope fields and `result: allowed`)
in JSON mode; keep human output for non-JSON.

### D6 — MEDIUM: `version` silently accepts and ignores arguments

Reproduced: `pushshield version extra` and `pushshield version --bogus` both exit 0
and print the version. The contract defines `E_USAGE` for invalid arguments; this
also masks typos. `cmdVersion` never parses `args`.

**Fix:** reject any argument after `version` with `E_USAGE`.

### D7 — MEDIUM: explicit `--report-file` write failure only logs a warning

If the extension or hook passes `--report-file=<git-dir>/pushshield/last-report.json`
and the write fails (read-only store, permissions, disk full), the scan still
exits 0/1 with no report file. The contract says the file is written so the
extension can render blocked-push reports. For an explicit user/extension-supplied
path, silent loss is wrong; for the implicit `writeLastReport` path, failing the
scan closed is defensible.

**Fix:** when `--report-file` was explicitly passed, return a typed error
(`E_INTERNAL` or a dedicated report error) after emitting the JSON; never report
success while the requested artifact is missing. Keep the implicit path
best-effort but log it.

### D8 — MEDIUM: `pushscope.Resolve` spawns one `git cat-file` per commit

Every resolved commit is verified with a separate subprocess. A 500-commit push
(`maxCommits` default 500) means 500 process spawns after the `rev-list`. This is
the main scalability risk and directly threatens the P14 push-latency target.

**Fix:** verify in bounded batches with `git cat-file --batch-check` over stdin,
or drop the per-commit existence check because `git log` already fails closed on
missing objects. Prefer batch verification with a single subprocess.

### D9 — MEDIUM: extension can display duplicate “scanner unavailable” errors

`scanOutgoing` calls `currentClient()` twice; when provisioning fails, both the
guard and the error path can report. This produces duplicate notifications and
status writes.

**Fix:** resolve the client once into a local and branch on it.

### D10 — MEDIUM: extension prunes every non-current engine version

`pruneOldEngineVersions` deletes all sibling version directories, which can break
a second VS Code window still running the previous extension version and its
provisioned engine. The store is shared across windows.

**Fix:** prune only versions older than a retention window and never the version
recorded as in-use; tolerate EBUSY/EPERM.

### D11 — LOW: extension discards engine stderr

The client returns only stdout/exit code, losing Git/engine diagnostics that the
contract says should be logged sanitized. This makes “Scanner failed (exit N)”
hard to diagnose.

**Fix:** capture bounded stderr and log it (sanitized) on failure.

### D12 — LOW: `strictLargeFiles` default is `false`

Large line/file skips are warnings, not `incomplete`, so a push containing a
secret beyond the truncation limit can pass under the default policy. This matches
the documented default but should be called out in the security review; consider
defaulting to strict or marking truncation as incomplete.

---

## 4. Security review notes (pre-remediation)

- **Fail-closed hook:** correct in principle. The shim allows only exit 0, blocks
  on missing/non-executable engine, and blocks on every non-zero engine exit.
  D1 makes it fail closed on a legitimate operation; D3 weakens the “never
  overwrite” guarantee.
- **No shell interpolation of repository data:** the shim embeds only the engine
  path (single-quote escaped) and passes `$1` as an argument. Remote name is
  validated by `ValidRemoteName`. Good.
- **Config trust:** repo config may tighten only; user config may relax. Tests
  cover the main cases. `PUSHSHIELD_CONFIG` env override exists for testing and
  should be documented as user-level trust.
- **Path confinement:** `--report-file` is checked to be inside the git dir;
  diff paths are validated. Adversarial traversal suite still missing.
- **Masking:** report tests cover masking, but no end-to-end test proves a real
  secret never appears in stdout, report file, logs, or error details.
- **Hook state:** state is stored under the git dir, not the worktree. D2/D3 show
  the worktree/state interaction is the weak point.
- **Supply chain:** engine is bundled and hash-verified by the extension
  (design), but the manifest is still a stub and no packaged VSIX was verified.

---

## 5. Documentation drift

- `README.md` line 5: “planning approved, no implementation yet… Nothing here can
  be installed or run.” False: the engine builds, tests pass, and the extension
  bundles.
- `CHANGELOG.md`: planning-only entries; no implemented features recorded.
- `TASKS.md`: every task unchecked, including P1/P2 work that is demonstrably
  done. This makes the board unusable for tracking.
- `ARCHITECTURE.md` line 3: “No implementation code exists yet.” False.
- `docs/JSON-CONTRACT.md`: accurate as a target, but D5/D7 violate it today.

Docs must be updated only after the corresponding behavior is verified. Claims
must distinguish “cross-compiled” from “runtime-tested.”

---

## 6. Test gaps (must close before release)

1. **pushscope:** deletion (`(delete)`), create, update, force-push, tag
   create/move/delete, multiple refs, malformed lines, empty stdin, huge line,
   invalid refs/OIDs, remote name injection.
2. **hook:** install fresh, refresh, unchanged, modified-with-state,
   modified-without-state, `--force`, preserve/chained hook, chained hook exit
   codes, non-sh shebang, uninstall restores original, uninstall refuses
   unmanaged/modified, status states, linked worktree, `core.hooksPath` outside
   root, explicit `--hook-path`.
3. **scanner/policy:** block matrix (severity × confidence × suppressed ×
   incomplete × strictLargeFiles), entropy cap, finding precedence/dedup,
   `TestMode`.
4. **allowlist:** path globs, rule IDs, value hashes, inline markers, critical
   guardrail, repo cannot widen user allowlist, warnings.
5. **rules:** positive and negative fixtures per rule family; placeholder
   suppression; private-key multiline.
6. **CLI E2E:** exit codes 0/1/2/3/4/5/6/10, `--json` single-document stdout,
   `--show-scope`, report file, version args, help, panic recovery.
7. **Adversarial:** command injection via refs/paths/remotes, path traversal,
   symlinks/submodules, NUL, quoted paths, huge patch/line, thousands of refs.
8. **Performance:** large repo (e.g. 1k commits, 100k lines), measure wall time
   and memory; no per-commit subprocess.
9. **Extension:** provisioning hash mismatch, missing target, read-only store,
   timeout, spawn failure, malformed JSON, duplicate-report guard, tree rendering,
   non-blocking activation, prune safety.
10. **Cross-platform:** build all six targets; runtime-test Windows x64 locally;
    document Linux/macOS as compile-only unless actually run.

---

## 7. Remediation order

1. D1 deletion parsing + tests (security-critical false block).
2. D2 worktree safety + tests.
3. D3 overwrite protection + tests.
4. D4 chained-hook execution + tests.
5. D5 JSON scope output + contract test.
6. D6 version args, D7 report-file failure, D8 batch verification.
7. D9–D11 extension fixes + tests.
8. Full test suite (unit/integration/E2E/adversarial), race, vet, fuzz.
9. Performance benchmark and large-repo run; optimize only with evidence.
10. Cross-compile six targets; runtime-test Windows; package VSIX and verify
    manifest hashes/provisioning.
11. Update all docs/task board with verified status and honest limitations.

---

## 8. Audit limitations

- Only Windows/amd64 runtime behavior was executed. Linux and macOS claims remain
  unverified until run (cross-compilation is not runtime testing).
- No network, no real cloud credentials, no live Git hosting was used. Hook tests
  used local bare repositories.
- The extension was type-checked and bundled, not launched inside VS Code. UI
  behavior is inferred from source and must be validated with an Extension
  Development Host or `@vscode/test-electron`.
- This audit does not certify absence of defects; it records what was checked and what was found.

---

## 9. Post-remediation verification (2026-12-02)

Everything in this section was executed after the audit above. Commands and observed
results are quoted; nothing here is inferred from documentation.

### 9.1 Checks actually run

| Check | Command | Result |
|---|---|---|
| Build | `go build ./...` | PASS |
| Vet | `go vet ./...` | PASS |
| Format | `gofmt -l cmd internal` | No output |
| Full Go suite | `go test ./... -count=1` | All packages PASS |
| Rule suite | `go test ./internal/rules/` | PASS (includes prefilter equality + per-rule prefilter validation) |
| Extension types | `npm run check-types` | PASS |
| Extension tests | `npm test` | 17/17 PASS |
| Cross-compile | `./scripts/cross.sh` | Six targets built |
| Packaging | `./scripts/package-vsix.sh` | Seven `.vsix` files + `SHA256SUMS` |
| Package integrity | SHA-256 of every bundled engine vs its in-package manifest | All entries verified for all seven packages |
| Packaged runtime | Extract `win32-x64` engine from its `.vsix` and run `version --json` | Valid single JSON document, `result: allowed` |
| Race detector | `go test -race` | **Could not run: no C compiler (cgo disabled) on this machine** |

### 9.2 Defect disposition

| ID | Status | Evidence |
|---|---|---|
| D1 deletion pushes | Fixed | `pushscope` deletion tests; E2E `TestBranchDeletionAllowed` |
| D2 worktree install | Fixed | `TestLinkedWorktreeUsesCommonHooksDir` |
| D3 missing-state overwrite | Fixed | `TestInstallRefusesModifiedHookWhenStateMissing`, `TestInstallAdoptsUnmodifiedHookWhenStateMissing` |
| D4 non-sh chained hooks | Fixed | `TestShimRunsChainedHookFirstAndPreservesExit` |
| D5 `--show-scope --json` | Fixed | CLI tests assert one JSON document and no scan |
| D6 `version` stray args | Fixed | Manual check: exit 2, `E_USAGE`; CLI tests |
| D7 explicit report-file failure | Fixed | `TestExplicitReportFileFailureIsAnError`, `TestScanRejectsReportFileOutsideGitDir` |
| D8 per-commit `cat-file` | Fixed | `verifyCommits` uses one `git cat-file --batch-check` |
| D9 duplicate unavailable errors | Fixed | `scanOutgoing` resolves the client once |
| D10 aggressive engine pruning | Fixed | Node tests for older-only pruning and unrecognized current version |
| D11 discarded stderr | Fixed | Node test asserts sanitized, bounded stderr on invalid JSON |
| D12 `strictLargeFiles` default | **Open by design** | Documented default remains fail-open for oversized skips; flag this in security review |

One additional test defect was found and fixed during re-verification: the chained-hook test wrote a
Windows path unquoted into a POSIX `sh` script, so the marker was created under a mangled name and the
test failed on Windows. The shim itself propagated the chained exit code correctly. The test now quotes
and slash-normalizes the path.

### 9.3 Performance

The scanner benchmark (`BenchmarkScan`, 100 commits x 5 files x 40 added lines = 20,000
lines, ~1 MB patch text, one planted AWS key per 500 lines) before and after adding
declared required-literal prefilters:

| Revision | Time / op | Throughput | Allocated / op |
|---|---|---|---|
| Before prefilter | ~870 ms | ~1.16 MB/s | ~11.6 MB |
| After prefilter | ~63–70 ms | ~15–16 MB/s | ~11.7 MB |

That is roughly a 13x improvement with identical detection results, proven by
`TestPrefilterDoesNotChangeMatches` (filtered vs unfiltered matching over a corpus covering
every rule family) and `TestEveryPatternRuleHasPrefilter` (every pattern rule declares a
literal that must occur in its own pattern). The 50 MB / 30 s budget extrapolates to
about 3 s at this throughput on the reference machine, comfortably inside budget; the actual
50 MB workload and peak RSS were **not** run, so this is an extrapolation, not a measured pass.
The hook-invoked end-to-end latency budget (1.5 s median) was also not separately timed.

### 9.4 Platform matrix

| Target | Build | Runtime |
|---|---|---|
| `win32-x64` | PASS | **Tested** (unit, E2E with real pushes, packaged engine) |
| `win32-arm64` | PASS | Not run |
| `linux-x64` | PASS | Not run |
| `linux-arm64` | PASS | Not run |
| `darwin-x64` | PASS | Not run |
| `darwin-arm64` | PASS | Not run |

### 9.5 Remaining limitations and risks

1. **Cross-platform runtime is unverified.** Only Windows/amd64 was executed. Hook behavior under
   Git for Windows was exercised; POSIX hook behavior was exercised through `sh` on Windows, which is
   indicative but not a substitute for Linux/macOS runs.
2. **Race detection was not possible** (no cgo compiler available). No race claims are made.
3. **Accuracy targets remain unmeasured.** There is no committed labeled corpus with
   precision/recall/FPR numbers, so the 95% recall / ≤5% FPR targets are not certified. Rule-level
   positive/negative tests exist, which is weaker than the planned corpus.
4. **The extension was not launched in VS Code.** Provisioning and engine-client logic are unit-tested
   and the bundle type-checks, but the UI (tree, diagnostics, notifications, status bar) has only been
   source-reviewed.
5. **Oversized-file skips are non-blocking by default** (D12), so a secret past the line/file cap can
   pass unless `strictLargeFiles` is enabled.
6. **The engine manifest is generated, not signed.** Hashes protect against corruption and packaging
   mistakes, not against a malicious replacement of the extension package itself.
7. **CI is defined but has not run** *(superseded: hosted runs are recorded in §11)*, and no
   Marketplace publish or release signing was performed.
8. **No fuzzing campaign** was run for the diff parser or hook-stdin parser.

### 9.6 Completion estimate

Measured against the phase gates and the acceptance criteria in the original brief, the project is
approximately **80% complete by verified work**: all core detection, enforcement, hook, report, CLI,
packaging, and Windows runtime behavior are implemented and tested; the remaining 20% is dominated by
cross-platform runtime verification, the labeled accuracy corpus, extension UI execution, CI execution,
and release signing/publishing.

---

## 10. Production-readiness validation (2026-12-03)

The full evidence log for this session is `docs/VALIDATION-2026-12-03.md`. It supersedes §9.5
items 1–5 (accuracy unmeasured, extension unlaunched, no fuzzing, unmeasured performance, unverified
extension failure paths).

Summary of what was executed on this machine (Windows 11, Go 1.27.4, Node 24.20.0, Git 2.55.0):

- Detection accuracy: 77-case labeled corpus — recall 100%, FPR 2.6%, precision 97.5%; the 95%/5%
  targets are now enforced by the test.
- Adversarial suite: hostile hook input, engine exit-code matrix, missing engine, chained-hook
  failure, concurrent pushes and installs, Unicode refs/paths, config-weakening attacks, leak
  checks, oversized lines, binary credential containers, and the documented `--no-verify` bypass.
- Two **High** defects found and fixed: a cloned repository could allowlist a High-severity rule and
  let a key leak; binary credential containers were skipped and allowed. Also fixed: concurrent
  install failure, extension initialization races, and a quadratic overlap resolver (19.1 s → 1.22 s
  on a 3.2 MB high-entropy file).
- Fuzzing: five targets, ~9.7M executions, no crashes.
- Performance: 500 commits / 62.5 MB in 3.83 s p50 (16.3 MB/s), 4 Git subprocesses; small
  incremental CLI 202–385 ms median (1.5 s budget), 9.7 MB peak RSS.
- Extension: 17/17 Node tests and both real VS Code Extension Development Host runs pass.
- Packaging: seven VSIX rebuilt, every bundled engine hash-verified, `SHA256SUMS` checked.
- Not run in this local session: `go test -race` (no cgo compiler here), and the CI workflow on
  hosted runners. Both were subsequently executed on GitHub-hosted runners — see §11. Nothing is
  signed, and nothing has been published to the Marketplace.

Approximately **92% complete by verified work** at the end of 2026-12-04; the remainder is signing,
Marketplace publication, the three unexercised build targets, and extension-UI evidence outside
Windows x64.

---

## 11. Hosted CI and release preparation (2026-12-04)

`docs/VALIDATION-2026-12-03.md` §13 is the authoritative evidence log for this section.

- **Repository:** <https://github.com/HSassouma/PushShield>, **public**, default branch `main`.
- **History:** `2f4f800` (`PushShield 0.1.0: local-first push protection`), `0894659`, `e263d54`,
  `ee9a9db`, `d297160`, `1538d46` (tagged `v0.1.0`).
- **Release:** `v0.1.0` published 2026-12-04 with seven VSIX packages and `SHA256SUMS` —
  <https://github.com/HSassouma/PushShield/releases/tag/v0.1.0>. Unsigned. Downloaded assets were
  re-verified against `SHA256SUMS`. No Marketplace publication.
- **CI observed:** run [47313647531](https://github.com/HSassouma/PushShield/actions/runs/47313647531)
  (`workflow_dispatch`, `e263d54`) passed all 15 jobs, including `Performance workloads`. Run
  [47128532987](https://github.com/HSassouma/PushShield/actions/runs/47128532987) passed the other 14
  on push.
- **Two prior runs failed for genuine platform defects** and were fixed in source, not by weakening
  tests: CRLF checkout breaking `gofmt` and the scripts' exec bits (`0894659`), then POSIX path
  identity (`/var` → `/private/var`), Windows 8.3 short names and a Windows hook-lock race
  (`e263d54`).
- **Runtime evidence now covers** `windows/amd64`, `linux/amd64` and `darwin/arm64` for the engine,
  including the race detector on Linux. `win32-arm64`, `linux-arm64` and `darwin-x64` remain
  build-only. The extension UI still has Windows x64 evidence only.
- **Marketplace preparation:** a Trusted Publishing workflow (`.github/workflows/publish.yml`,
  OIDC, no stored PAT, no GitHub environment, `confirm_publish` defaulting to false) and a shared
  package verifier (`scripts/verify-vsix.mjs`, which also checks each VSIX's declared target
  platform) are committed, and the extension now ships a 128×128 icon. The workflow has never run:
  publishing needs a Trusted Publishing policy bound to `HSassouma/PushShield`, workflow
  `publish.yml`, with an empty environment field, plus explicit owner authorization.
- **Outstanding owner actions:** create the Trusted Publishing policy, dispatch the publish workflow,
  and decide on code signing (all artifacts are currently unsigned).
