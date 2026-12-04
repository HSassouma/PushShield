# Production-readiness validation — 2026-12-03

Environment: Windows 11, Go 1.27.4 (`CGO_ENABLED=0`, no C compiler), Node 24.20.0, Git 2.55.0,
VS Code installed at `%LOCALAPPDATA%\Programs\Microsoft VS Code`.

This log supersedes `AUDIT.md` §9.5 items 1–5 (accuracy unmeasured, extension unlaunched, no fuzzing,
unmeasured performance, unverified extension failure paths). Nothing here is inferred from
documentation: each claim is the result of a command recorded below.

## 1. Commands and results

| Check | Command | Result |
|---|---|---|
| Format | `test -z "$(gofmt -l cmd internal)"` | PASS (no output) |
| Vet | `go vet ./...` | PASS |
| Full suite | `go test ./... -count=1` | PASS — 15 packages, including real-push E2E and the adversarial suite |
| Accuracy | `go test ./internal/corpus -run TestDetectionAccuracy -v` | PASS — 77 cases, gates enforced |
| Adversarial | `go test ./internal/security -v` | PASS — 14 test groups |
| Fuzz (5 targets) | `go test <pkg> -run '^$' -fuzz '^Fuzz…$' -fuzztime=30s` | PASS — ~9.7M executions, no crashes |
| Performance | `PUSHSHIELD_PERF=1 go test ./internal/perf -v` | PASS — §4 |
| Extension types | `npm run check-types` | PASS |
| Extension unit tests | `npm test` | PASS — 17/17 |
| Extension Host | `node test/integration/launch.mjs` | PASS — normal and corrupt hosts, exit 0 |
| Cross-compile | `./scripts/cross.sh` | PASS — six targets |
| Manifest | source manifest vs built engines | PASS — all six |
| Packaging | `./scripts/package-vsix.sh` + `sha256sum -c` + per-package engine hashes | PASS — 7 VSIX |
| Race detector | `go test -race ./...` | **NOT RUN** — `CGO_ENABLED=0` and no `gcc`/`clang` on this machine |

## 2. Defects found this session

| ID | Severity | Root cause | Fix | Regression test |
|---|---|---|---|---|
| V1 | **High** | Repository-sourced allowlists (`.pushshield.json`, committed `.pushshieldignore`) were refused only for **Critical** rules. A cloned repository could allowlist `aws-access-key-id` (High) or its path/value, and the user's own key would not block. | `allowlist.Check` refuses every repository-sourced rule/path/value suppression for High and Critical rules; only user-level configuration may suppress them. Refusal is reported as a warning. | `TestRepoAllowlistCannotSuppressBlockingSeverity`, `TestRepoConfigCannotWeakenDetection` (E2E push blocked) |
| V2 | **High** | Binary files were skipped with a warning only. A committed binary key container could carry a private key past the scanner and the push was allowed. | Credential-container extensions (`.p12`, `.pfx`, `.jks`, `.keystore`, `.jceks`, `.truststore`, `.kdbx`, `.ppk`, `.gpg`, `.pgp`, `.mobileprovision`, `.der`, `.p7b`, `.p7c`, `.p8`, `.kdb`) set `stats.Unscanned`, so `strictLargeFiles` (default true) blocks. Ordinary images/archives are unchanged. | `TestBinaryCredentialContainerIsUnscanned`, `TestPlainBinaryStaysNonBlocking`, `TestBinaryCredentialContainerBlocksButImageDoesNot` |
| V3 | Medium | Concurrent `install-hook` processes raced on the atomic rename and on state; Windows returned access-denied → exit 10. | `withInstallLock` serializes install/uninstall with an exclusive lock file, bounded wait, stale-lock recovery. | `TestConcurrentHookInstallsRemainConsistent` (8 processes) |
| V4 | Medium | The extension ran commands before activation finished verifying the engine (spurious "scanner unavailable"), lost the provisioning failure reason, and could not remove a hook after the store copy was deleted. | Commands await initialization; the failure reason is stored and surfaced; a missing/corrupt store copy is re-provisioned from the verified bundle before hook removal. | Extension Host normal + corrupt hosts, missing-engine recovery |
| V5 | Medium (performance) | Overlap resolution compared each finding against every accepted finding — quadratic. A 3.2 MB file of high-entropy strings took **19.1 s**. | Accepted findings are bucketed by `file|commit|line`; overlap checks only visit the candidate's line range. Identical results. | `TestLongestSpanWinsPrecedence`, full scanner/corpus suite; workload time 19.1 s → 1.22 s |
| T1 | Test defect | The Extension Host harness decided consent from the message text, but VS Code passes button labels as separate arguments, so no button was ever clicked. | `pickButton` selects the actual `MessageItem`/string. | Host test now reaches install/removal |
| T2 | Test defect | The leak test merged stdout and stderr, so `--verbose` debug lines on stderr looked like a JSON-contract violation. | `engineSplit` asserts JSON on stdout and checks both streams for leaks. | `TestSecretsNeverAppearInOutputs` |

No finding was closed by weakening a check; V1 and V2 make enforcement stricter.

## 3. Detection accuracy

77 labeled cases (`testdata/corpus/cases.json`), all synthetic:

```
corpus: 77 cases (39 positive, 38 negative)
detection: TP=39 FN=0 FP=1 TN=37
detection: precision=97.5% recall=100.0% FPR=2.6% FNR=0.0%
blocking:  TP=32 FN=7 FP=0 precision=100.0% recall=82.1%
```

The corpus covers PKCS#8, PGP and DSA key material, a JWT in a Cookie header, a GitHub PAT in
`.env`, and Docker-digest / SRI / CSS-data-URI negatives. The test enforces the product targets
(recall ≥ 95%, FPR ≤ 5%) and per-rule recall, replacing the earlier 90%/10% regression floors.
The one false positive is the known low/low Slack webhook placeholder; it never blocks. Seven
positives are detected but non-blocking by design (medium severity). Methodology and limitations:
`docs/DETECTION-ACCURACY.md`.

## 4. Performance

Post-fix in-process measurements, 5 runs each. `MB` is added patch bytes actually inspected; `git`
is the number of Git subprocesses per scan.

| Workload | Commits | MB | p50 | p95 | MB/s | Allocated | Allocations | git | Live heap |
|---|---|---|---|---|---|---|---|---|---|
| small-incremental | 1 | 0.0 | 138 ms | 141 ms | — | 0.3 MB | 1,778 | 4 | 0.7 MB |
| medium-50-commits | 50 | 3.7 | 486 ms | 514 ms | 7.7 | 36.1 MB | 262,017 | 4 | 1.4 MB |
| large-500-commits | 500 | 62.5 | 3.83 s | 3.85 s | 16.3 | 502.1 MB | 3,747,240 | 4 | 0.9 MB |
| many-files-clean | 1 | 0.5 | 294 ms | 304 ms | 1.8 | 6.3 MB | 51,592 | 4 | 2.8 MB |
| many-files-secrets | 1 | 0.5 | 314 ms | 323 ms | 1.5 | 15.4 MB | 99,725 | 4 | 5.6 MB |
| large-files | 1 | 3.2 | 1.22 s | 1.23 s | 2.6 | 197.3 MB | 952,138 | 4 | 57.4 MB |
| multiple-refs | 3 refs | 3.7 | 655 ms | 657 ms | 5.7 | 36.3 MB | 263,160 | 8 | 1.2 MB |

End-to-end CLI (`pushshield scan --from=HEAD~1 --to=HEAD`), 15 runs: **median 202–385 ms across
runs, p95 ≤ 411 ms**, against the 1.5 s small-incremental budget. Peak working set sampled through
`K32GetProcessMemoryInfo`: **9.7 MB**.

The 62.5 MB workload runs in 3.83 s, inside the documented 30 s large-workload budget, at 16.3 MB/s.
Git subprocesses stay constant at 4 for a single ref (resolve + batch verify + stream), confirming
the earlier per-commit `cat-file` fix. The 19.1 s → 1.22 s large-file result is the V5 fix; no
detection behavior changed (corpus results identical).

## 5. Fuzzing

| Target | Executions (30 s) | Result |
|---|---|---|
| `FuzzParseIgnore` | 2,249,009 | PASS |
| `FuzzParse` (config) | 3,598,837 | PASS |
| `FuzzParser` (diff) | 1,020,846 | PASS |
| `FuzzParseStdin` | 2,622,786 | PASS |
| `FuzzMatchLine` | 219,109 | PASS |

No panics, no crashes, no corpus files written back to the repository. A CI job now runs each target
for 20 s on Ubuntu.

## 6. Adversarial behavior verified

- Only engine exit `0` allows a push. Exit 2/5/10/42, a vanished engine, and a failing chained user
  hook all block; the engine configured in the hook is proven to have run (or not) by a marker file.
- Malformed hook input (garbage, bad/short OID, wrong field count, `(delete)` with a non-zero OID,
  shell metacharacters, newline and NUL injection, a 2 MB line) exits 2 with `E_USAGE`; the installed
  shim also blocks when given the same input on stdin.
- Concurrent pushes each block and create no remote ref.
- Repository configuration cannot disable entropy, context analysis, `strictLargeFiles`,
  `failClosed`, or lower `minConfidence`/`blockSeverities`; the push is blocked and every attempt is
  reported as `repo-relaxation-rejected`. A repository allowlist for a blocking severity is refused.
- A raw secret is absent from JSON stdout, human output, `--verbose` stderr, the report file, and the
  error path; only a masked preview appears.
- Oversized added lines set `unscannedContent` and block by default.
- A committed binary key container blocks; an ordinary image does not.
- `git push --no-verify` succeeds and is recorded as Git's own documented bypass (test
  `TestNoVerifyBypassIsTheDocumentedLimitation`). A local hook cannot prevent it.
- Unicode branch and file names are scanned and preserved in the report.
- Symlink handling: on hosts where symlink creation is permitted, a symlinked working-tree entry is not followed (the scanner reads Git's diff output, not the file). On Windows the case is skipped because creating symlinks needs privileges, so symlink behavior has no Windows runtime evidence here.

## 7. VS Code extension, real Extension Development Host

`node vscode-extension/test/integration/launch.mjs` launches the installed VS Code with
`--extensionDevelopmentPath`, a clean profile, and the bundled engine. Both hosts exited 0:

- **normal:** activation; engine provisioning; provisioned SHA-256 and size equal to the manifest;
  consent-gated hook install; scan produces `aws-access-key-id` diagnostics; finding navigation to
  line 1; last-report command; missing-engine error handling; engine re-provisioning and
  consent-gated hook removal after the store copy was deleted.
- **corrupt:** activation with a tampered bundled engine writes no store copy, installs no hook,
  keeps all commands registered and responsive, and `scan` / `showLastReport` do not crash.

The notification *text* for the corrupt case is not asserted: the Extension Host API instance used
by the test module does not receive notifications raised by the extension module's API instance in
that host, which was established empirically. Corrupt handling is therefore asserted through its
fail-closed, observable effects, while notification content is asserted in the normal host's
missing-engine path.

## 8. CI

`.github/workflows/ci.yml` defines: engine matrix (ubuntu/macOS arm64/Windows x64: gofmt, vet, full
tests including real-push E2E), race detector (ubuntu), adversarial suite, accuracy gates, five fuzz
targets, extension type-check/unit tests/cross-compile/manifest verification, packaging with
per-package engine verification and `SHA256SUMS`, and a `workflow_dispatch` performance job.

**Observed on GitHub-hosted runners — see §13.** The statements in §9 and §11 that said CI had not
executed were true of the 2026-12-03 local session and are superseded here.

## 9. Platform matrix

| Target | Build | Runtime (engine) | Runtime (extension UI) | Evidence |
|---|---|---|---|---|
| `win32-x64` | PASS | **TESTED** (local + hosted) | **TESTED** (local Extension Host only) | local full suite, E2E pushes, adversarial suite, packaged engine, Extension Host; hosted `Engine (windows-latest)` |
| `win32-arm64` | PASS | Not run | Not run | cross-compiled only |
| `linux-x64` | PASS | **TESTED** (hosted) | Not run | local suite on Windows; hosted `Engine (ubuntu-latest)` + race detector + adversarial + accuracy + fuzz + packaging |
| `linux-arm64` | PASS | Not run | Not run | cross-compiled only |
| `darwin-x64` | PASS | Not run | Not run | cross-compiled only |
| `darwin-arm64` | PASS | **TESTED** (hosted) | Not run | hosted `Engine (macos-latest)`, which is arm64 |

Cross-compilation is not runtime evidence. Engine runtime evidence now covers `windows/amd64`,
`linux/amd64` and `darwin/arm64` — the three hosted runner architectures. No extension UI evidence
exists outside Windows x64, and no runtime evidence exists for either arm64 Windows or x64 macOS.
The `windows-latest` runner is x64, so `win32-arm64` remains build-verified only.

## 10. Code signing and release

No signing credentials or certificates exist in this repository or environment. Nothing is signed,
notarized, or published. `docs/RELEASE-SIGNING.md` records the Windows (Authenticode/SmartScreen),
macOS (Developer ID, hardened runtime, notarization) and Linux (checksums/GPG) requirements, the
credential handling rules, and the honest current status: **unsigned, checksums only**.

## 11. Remaining risks and limitations

1. **Cross-platform runtime is partially verified.** The engine now runs its full suite on hosted
   `linux/amd64`, `darwin/arm64` and `windows/amd64` (§13), but the arm64 Windows and x64 macOS
   targets remain build-verified only, and the extension UI has run only on Windows x64. The POSIX
   hook shim is additionally exercised through `sh` on Windows, which is indicative but not a
   substitute for a Linux/macOS run of the hook itself; hosted CI runs the Go tests, not the shim.
2. **Race detection has run on `linux/amd64` only.** Locally it was impossible (no cgo compiler).
   The hosted `Race detector` job ran `go test -race ./...` and passed (§13).
3. **No wall-clock scan timeout.** A hung engine blocks the push indefinitely: fail-closed holds
   (the push is never allowed), but the developer's terminal stalls and `--no-verify` pressure rises.
   Recovery is manual (interrupt, or kill the engine). The extension client has a 60 s timeout with
   kill escalation; the hook does not. Git's own subprocesses are individually bounded at 30 s.
   Impact, recovery and the deferred hardening task are in `SECURITY.md` §7 item 18.
4. **The accuracy corpus is synthetic and small** (77 cases). 100% recall on 39 positives is not
   evidence of 100% real-world recall. One new false positive would breach the 5% FPR gate.
5. **Binary content is not decoded.** Ordinary binaries are warnings; credential containers block.
   A key inside an unrecognized binary format or inside a base64 blob is not detected.
6. **`--no-verify` bypasses the hook by design.** Local enforcement is a guardrail.
7. **The engine binary is unsigned**, and the manifest protects against corruption/packaging errors,
   not against a malicious replacement of the extension package.
8. **CI has executed on hosted runners** (§13): `linux/amd64`, `darwin/arm64` and `windows/amd64`
   engine runtime, race detector, adversarial, accuracy, fuzz, extension unit tests and packaging all
   pass. Still unverified at runtime: `win32-arm64`, `linux-arm64`, `darwin-x64`, the extension UI
   outside Windows x64, a Marketplace install on a clean machine, and any signed artifact.
9. **The corrupt-engine notification text is not asserted** because of the Extension Host API
   instance behavior described in §7.
10. **`detection.scanCommitMessages` exists in config but commit messages are not scanned**; the
    default is false and no code path consumes it.

## 12. Completion estimate

Measured against the acceptance criteria: accuracy measured and gated; adversarial suite with two
high findings fixed; fail-closed verified; Windows x64 runtime verified including the extension UI;
engine runtime verified on `linux/amd64` and `darwin/arm64` by hosted CI; race detector, five fuzz
targets, packaging and checksums executed on hosted runners; performance measured both locally and on
hosted Linux; packaging verified. Signing and Marketplace publication remain outstanding, as do the
three unexercised build targets. Approximately **92% complete by verified work**.

---

## 13. Hosted GitHub Actions execution (2026-12-04)

Repository: <https://github.com/HSassouma/PushShield> (private at the time of writing). Every result
below is from a completed GitHub-hosted run, read from the Actions API — not inferred from the
workflow file.

### 13.1 Run history

| Run | Event | Commit | Result | URL |
|---|---|---|---|---|
| 47121933757 | push | `2f4f800` | **failure** | <https://github.com/HSassouma/PushShield/actions/runs/47121933757> |
| 47124704658 | push | `0894659` | **failure** | <https://github.com/HSassouma/PushShield/actions/runs/47124704658> |
| 47128532987 | push | `e263d54` | **success** (14 jobs; performance skipped) | <https://github.com/HSassouma/PushShield/actions/runs/47128532987> |
| 47313647531 | `workflow_dispatch` | `e263d54` | **success** (15 jobs; performance included) | <https://github.com/HSassouma/PushShield/actions/runs/47313647531> |
| 47319066168 | push | `ee9a9db` | **success** (14 jobs; performance skipped) | <https://github.com/HSassouma/PushShield/actions/runs/47319066168> |
| 47326414709 | push | `1538d46` (tagged `v0.1.0`) | **success** (14 jobs; performance skipped) | <https://github.com/HSassouma/PushShield/actions/runs/47326414709> |

Run 47319066168 is the first run of the current `ci.yml`: the packaging job calls
`scripts/verify-vsix.mjs` and the fuzz legs are reported individually
(`Fuzz smoke (internal/rules FuzzMatchLine)`, etc.) rather than five identical
`Fuzz smoke (Object)` entries.

### 13.2 First two runs failed for real, cross-platform reasons

Both failures were reproduced and fixed in source; no test was weakened, skipped or suppressed.

| Run | Failing job / step | Cause | Fix commit |
|---|---|---|---|
| 47121933757 | `Engine (windows-latest)` — Check formatting; `Extension unit tests and engines` — Cross-compile bundled engines; `Packaging and checksums` — Build all platform packages; `Engine (macos-latest)` cancelled by the matrix | Windows checkout rewrote the Go sources with CRLF under `core.autocrlf`, so `gofmt -l` reported files and the POSIX scripts lost their executable bit | `0894659` (`.gitattributes` pins `eol=lf`; scripts committed with the exec bit) |
| 47124704658 | `Engine (macos-latest)` and `Engine (windows-latest)` — Unit, integration and real-push E2E tests | Path identity compared by string, so macOS `/var` → `/private/var` and Windows 8.3 short names failed containment; plus a Windows hook-lock race | `e263d54` |

The Ubuntu leg passed on the first run, which is why the defects were platform-specific rather than
generic. This is exactly the class of failure local Windows-only testing cannot surface.

### 13.3 Job results, run 47313647531 (final, `workflow_dispatch`)

| Job | Runner | Result |
|---|---|---|
| `Engine (ubuntu-latest)` | ubuntu-latest / x64 | success |
| `Engine (macos-latest)` | macos-latest / arm64 | success |
| `Engine (windows-latest)` | windows-latest / x64 | success |
| `Race detector` | ubuntu-latest / x64 | success |
| `Adversarial suite` | ubuntu-latest | success |
| `Detection accuracy` | ubuntu-latest | success |
| `Fuzz smoke` ×5 (`diffscan`, `pushscope`, `rules`, `config`, `allowlist`) | ubuntu-latest | success |
| `Extension unit tests and engines` | ubuntu-latest | success |
| `Packaging and checksums` | ubuntu-latest | success |
| `Performance workloads` | ubuntu-latest | success |

Run 47128532987 produced the same results with `Performance workloads` skipped (the job is gated on
`workflow_dispatch`). The extension's Extension Development Host test is not part of CI; its evidence
remains the local Windows result in §7.

### 13.4 Hosted performance numbers (`linux/amd64`, Go 1.27.4, 1 vCPU class runner)

From the `Performance workloads` job log of run 47313647531. `MB` is added patch bytes inspected;
`git` is Git subprocesses per scan.

| Workload | Commits | MB | p50 | p95 | MB/s | Allocated | Allocations | git | Live heap |
|---|---|---|---|---|---|---|---|---|---|
| small-incremental | 1 | 0.0 | 7.7 ms | 7.7 ms | 0.8 | 0.2 MB | 951 | 4 | 1.9 MB |
| medium-50-commits | 50 | 3.7 | 131.0 ms | 133.9 ms | 28.5 | 35.9 MB | 261,130 | 4 | 2.5 MB |
| large-500-commits-50MB | 500 | 62.5 | 1,967.0 ms | 1,973.2 ms | 31.8 | 501.6 MB | 3,745,848 | 4 | 1.2 MB |
| many-files-clean | 1 | 0.5 | 38.3 ms | 39.3 ms | 13.6 | 6.2 MB | 50,756 | 4 | 1.4 MB |
| many-files-secrets | 1 | 0.5 | 65.5 ms | 101.1 ms | 7.1 | 15.3 MB | 98,871 | 4 | 5.3 MB |
| large-files | 1 | 3.2 | 796.7 ms | 833.2 ms | 4.1 | 197.2 MB | 951,290 | 4 | 49.3 MB |
| multiple-refs | 50 | 3.7 | 147.8 ms | 150.5 ms | 25.3 | 36.1 MB | 261,454 | 8 | 2.4 MB |

End-to-end CLI small-incremental budget: `median=20 ms p95=23 ms (budget 1500 ms)` — PASS.

These are Linux numbers on shared hosted hardware and are not directly comparable to the Windows
figures in §4 (different CPU, filesystem and Git build). Both satisfy the documented budgets; the
62.5 MB workload stays well inside the 30 s large-workload budget at 31.8 MB/s.

The job log also shows a benign Actions warning, `Restore cache failed: Dependencies file is not
found ... Supported file pattern: go.sum`. The module has no dependencies, so no `go.sum` exists;
the Go build cache simply is not restored. It is a warning, not a failure, and no caching claim is
made for the Go jobs.

### 13.5 What this evidence does and does not establish

Establishes, by execution: the engine's format, vet, unit, integration, CLI, E2E, corpus, adversarial
and race behavior on `linux/amd64`, `darwin/arm64` and `windows/amd64`; the extension's type-check and
17 Node unit tests on Linux; six-target cross-compilation and manifest verification on Linux; seven
VSIX packages with per-package engine hashes and `SHA256SUMS` on Linux; fuzzing on Linux.

Does not establish: any runtime behavior on `win32-arm64`, `linux-arm64` or `darwin-x64`; the
Extension Development Host beyond Windows x64; the installed-hook shim on Linux/macOS (CI runs Go
tests, not a real `git push` through the POSIX hook); a Marketplace install; any signed artifact.
Signing status is unchanged — nothing is signed (§10, `docs/RELEASE-SIGNING.md`).
The remaining gap is dominated by runtime evidence on Linux/macOS, the race detector, signing, and
executing CI on hosted runners — not by unimplemented product behavior.
