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

Every step was executed locally on Windows and passed. **The workflow itself has not run on GitHub
hosted runners**: this environment has no remote, no credentials, and no runner. CI execution is
therefore *defined and locally mirrored*, not *observed*.

## 9. Platform matrix

| Target | Build | Runtime | Evidence |
|---|---|---|---|
| `win32-x64` | PASS | **TESTED** | full suite, E2E pushes, adversarial suite, packaged engine, Extension Host |
| `win32-arm64` | PASS | Not run | cross-compiled only |
| `linux-x64` | PASS | Not run here | cross-compiled; CI job defined |
| `linux-arm64` | PASS | Not run | cross-compiled only |
| `darwin-x64` | PASS | Not run | cross-compiled only |
| `darwin-arm64` | PASS | Not run here | cross-compiled; CI `macos-latest` (arm64) defined |

Cross-compilation is not runtime evidence. Only Windows x64 has execution evidence in this session.

## 10. Code signing and release

No signing credentials or certificates exist in this repository or environment. Nothing is signed,
notarized, or published. `docs/RELEASE-SIGNING.md` records the Windows (Authenticode/SmartScreen),
macOS (Developer ID, hardened runtime, notarization) and Linux (checksums/GPG) requirements, the
credential handling rules, and the honest current status: **unsigned, checksums only**.

## 11. Remaining risks and limitations

1. **Cross-platform runtime is unverified** beyond Windows x64. The POSIX shim is exercised through
   `sh` on Windows, which is indicative but not a substitute for Linux/macOS execution.
2. **Race detection has not run** (no cgo compiler). No race-freedom claim is made; CI runs it where
   supported.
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
8. **CI has not executed on hosted runners**; cross-platform claims depend on it.
9. **The corrupt-engine notification text is not asserted** because of the Extension Host API
   instance behavior described in §7.
10. **`detection.scanCommitMessages` exists in config but commit messages are not scanned**; the
    default is false and no code path consumes it.

## 12. Completion estimate

Measured against the acceptance criteria: accuracy measured and gated; adversarial suite with two
high findings fixed; fail-closed verified; Windows x64 runtime verified including the extension UI;
fuzzing executed; performance measured against defined workloads; packaging verified; signing and
cross-platform runtime explicitly outstanding. Approximately **90% complete by verified work**.
The remaining gap is dominated by runtime evidence on Linux/macOS, the race detector, signing, and
executing CI on hosted runners — not by unimplemented product behavior.
