# PushShield — Decisions Required and Known Ambiguities

Status: **partially resolved** — 10 of 22 decided. Eight were decided by the owner on 2026-11-30 and re-confirmed in writing on 2026-12-01, when Q22 was **reversed** in favour of bundling the engine inside the VS Code extension (§1, §3); that decision then settled Q10 and Q15 by supersession on the same date. The 12 remaining open items are **non-blocking for P0**: each has a recommended default that will be implemented unless the owner says otherwise. The P0 gate stays open until the owner issues the explicit P1 go-ahead.

Decisions are folded into `ARCHITECTURE.md`, `SECURITY.md`, and `docs/JSON-CONTRACT.md`; the settled-decision log in §3 records where.

| Legend | Meaning |
|---|---|
| **Decided** | Owner-approved; binding on the implementation. |
| **Open** | Default applies if no answer arrives. Recorded here, not silently assumed. |

---

## 1. Question register

| # | Question | Why it matters | Recommended default | Answer |
|---|---|---|---|---|
| Q1 | Are **commit messages** scanned in v1? | Secrets are sometimes pasted into commit messages. `FindingObject` has no location model for a message. | Out of scope for v1. Revisit as v1.1; the contract would need a `location` variant. | *Open* — default applies. |
| Q2 | Detection quality targets and their use as a **release gate**. | Determines how much calibration P6 needs and when false positives are "acceptable". | ≥95% recall / ≤5% FPR on the labeled corpus; reported per rule and overall. | **Decided (2026-11-30):** 95% recall and ≤5% FPR are **initial release targets**. They become release **gates** only after a representative, reproducible labeled dataset and a documented measurement methodology exist (P6-T02, P6-T06). Limitations and coverage must be documented honestly — never presented as complete coverage. |
| Q3 | Is **fail-closed** non-negotiable? | The difference between a protection gap and developer friction on scanner bugs. | Yes, non-negotiable default; only an explicit **user-level** config key may relax it, never a repo file alone. | **Decided (2026-11-30): Approved.** Block on scanner failure, crash, timeout, invalid output, or any scan that cannot be completed trustworthily. Any override requires explicit **user-level** configuration and can **never** be controlled by repository configuration. |
| Q4 | May a **repository** config weaken protection (block severities, confidence floor, fail closed)? | A cloned repository ships `.pushshield.json`; a malicious repo could disable detection. | Repo config may tighten policy, never relax below the user/default floor. Relaxations require user-level config. | **Decided (2026-11-30): Approved.** Repository configuration may **tighten** only. Every **relaxation** requires explicit user-level configuration. |
| Q5 | New-branch scope uses `rev-list <oid> --not --remotes=<remote>`. This can re-scan commits already present on a *different* remote. Acceptable? | Over-scanning is noise, under-scanning is a leak. | Accept over-scanning; it never results in fewer commits being checked. Documented in `SECURITY.md` §7. | *Open* — default applies. |
| Q6 | Are **tag pushes** scanned? A tag can point at old commits with secrets. | Different code path from branch pushes; also a common way to bypass branch protection. | Yes — scan the commits reachable from the tag that are not reachable from the remote. | **Decided (2026-11-30): Approved.** Tag pushes are in scope. Annotated tag objects are resolved to their commit; commits already reachable from the target remote yield nothing to scan. |
| Q7 | Order of hook chaining: existing user hook first, or PushShield first? | If the user hook fails, PushShield may never run; if PushShield blocks, the user hook may not run. | Existing hook first, preserving its exit code; PushShield runs only if it succeeds. | **Decided (2026-11-30): Approved.** Existing hooks are preserved **byte-for-byte** and executed **before** PushShield. |
| Q8 | Refuse `core.hooksPath` that resolves **outside the repository**, unless `--hook-path` is passed? | Writing outside the project is a real safety concern; refusing may block legitimate setups. | Refuse by default, explicit opt-in flag required, message explains the exact path. | *Open* — default applies. |
| Q9 | Is **Windows first-class** (CI E2E, not best-effort)? | Git for Windows hook execution and path quirks are the most likely platform failure. | Yes: Git Bash `sh` shim, CI E2E on windows-latest, documented as supported. | *Open* — default applies. |
| Q10 | How does the hook locate the engine after the binary moves or is upgraded? | The shim embeds an absolute path; a moved binary means a fail-closed block on every push. | Embedded absolute path; `install-hook --force` refreshes it; `hook status` warns when the path is missing; never fall back to `PATH`. | **Resolved by Q22 (2026-12-01).** The engine lives at a stable, versioned path in an extension-managed engine store. The extension provisions the new version, refreshes the hook to that absolute path, and prunes the old store on update; there is no `PATH` fallback. A vanished engine is a fail-closed block naming the store path and the remedy (`ARCHITECTURE.md` §7.1). |
| Q11 | Where does the extension get reports: last-report file, live spawn, or both? | Determines whether blocked-push findings appear without a manual scan. | Both: hook writes `<git-dir>/pushshield/last-report.json`; extension reads it on activation and can spawn `scan --json` on demand. | *Open* — default applies. |
| Q12 | Retention of `last-report.json` and any future report files. | Reports contain masked previews, not secrets, but still describe internal paths. | Keep only the last report plus one previous; mode 0600; never inside the working tree. | *Open* — default applies. |
| Q13 | Are **inline suppressions** allowed at all in v1? | Convenient and easy to abuse; a comment could hide a real key. | Yes, line-scoped only, never for Critical categories, always visible as `suppressed` in the report. | *Open* — default applies. |
| Q14 | **License** for the project. | Blocks P1-T01 and any distribution. | MIT (permissive, simple, compatible with stdlib-only Go and a VS Code extension). | **Decided (2026-11-30): Approved — MIT License.** |
| Q15 | **Executable discovery** in the VS Code extension: settings → workspace `bin/` → `PATH`? | A `PATH` lookup is convenient but can execute an unexpected binary. | Settings first; then workspace `bin/`; then `PATH` with a visible warning when resolved from `PATH`. | **Superseded by Q22 (2026-12-01).** There is no discovery and no `executablePath` setting. The only executable is the bundled engine provisioned into the engine store; a workspace `bin/` or `PATH` lookup would let a cloned repository supply the scanner (`ARCHITECTURE.md` §8). |
| Q16 | Distribution **signing**: none, minisign, or cosign? | Supply-chain trust for a security tool. | SHA-256 checksums in v1; signing decision deferred to P17-T02 with a documented rationale. | *Open* — default applies. |
| Q17 | Minimum supported **VS Code version** and Node/TypeScript versions. | Affects extension API surface and CI. | Current stable VS Code at implementation time; TypeScript pinned; Node from the CI image. | *Open* — default applies. |
| Q18 | `scan` with no hook input and **no upstream branch**: error or fallback? | Silent guesses about "what would be pushed" are dangerous. | Error (`E_USAGE`, exit 2) with a message telling the user to pass `--from/--to` or push from a branch with an upstream. | *Open* — default applies. |
| Q19 | Are commits discarded by a **force push** scanned? | They were never visible remotely if the push succeeds; scanning them adds noise. | Not scanned (matches `ARCHITECTURE.md` §4); documented that old remote objects may persist until server GC. | *Open* — default applies. |
| Q20 | Are secrets in **deleted lines** considered? | A secret already on the remote is not fixed by deleting it locally, and blocking a deletion would be wrong. | Only added lines are scanned; deleting a leaked secret is allowed, and the tool recommends rotation. | *Open* — default applies. |
| Q21 | Performance budget. | Below the threshold users keep the hook; above it they disable it. | Median ≤1.5 s for a 1-commit push; 500 commits / 50 MB ≤30 s and ≤512 MB. | **Decided (2026-11-30): Approved as initial budgets** — 1.5 s typical small incremental scan, 30 s normal scan workload, 512 MB maximum memory. Accepted **subject to** benchmark conditions (hardware, repository size, commit count, measurement method, timeout behavior) being defined before the budgets are enforced in CI (`ARCHITECTURE.md` §14, P14-T01). |
| Q22 | **Engine distribution:** does the extension ship the engine binary inside the `.vsix`, or require a separate install? | This single decision defines the whole product experience: "install one extension and it works" versus "install an engine, then point the extension at it". | Bundle the precompiled engine in the VSIX; the user installs one VS Code extension and nothing else. | **Decided 2026-11-30 (not bundled), REVERSED 2026-12-01 (bundled).** The Go engine **must be bundled** in the extension package: the user installs PushShield from the VS Code Marketplace, opens a Git repository, and protection works — **no Go install, no separate CLI, no manual download, no executable-path configuration, no extra runtime**. The engine stays an independent standalone executable internally (stdlib-only, `CGO_ENABLED=0`), cross-compiled for `win32-{x64,arm64}`, `linux-{x64,arm64}`, `darwin-{x64,arm64}`, and shipped one target per platform-specific `.vsix` (universal package as a sideload fallback). The extension detects OS/arch, copies the matching binary from the read-only install directory to a versioned engine store under the OS user-data directory, verifies SHA-256 against a manifest generated at build time, sets mode `0755` on POSIX, and only then activates protection. Missing, corrupt, unverified, or unsupported-platform binaries fail a **provisioning** step with an actionable message and install no hook; a vanished engine at push time fails **closed** with the remedy. Nothing is downloaded, provisioned, or scanned over the network. TypeScript orchestrates and presents; Go keeps all detection and enforcement (`ARCHITECTURE.md` §7.1, §8, §15, D13, D15–D18). |

---

## 2. Missing requirements found during analysis

These are gaps in the brief that the design currently resolves by assumption. They should be confirmed rather than discovered later.

1. **Commit-message findings have no location model.** `FindingObject` requires `file`, `line`, and `column`. If Q1 changes, the contract needs a breaking change.
2. **No policy for "secret is already on the remote."** The brief protects outgoing changes only; remediation text must always instruct rotation, not just deletion.
3. **No specification of the `config` sub-commands.** The roadmap proposes `config get/set/list`; this should be explicit in the CLI reference.
4. **No defined behavior when the same ref appears twice** on hook stdin (malformed but possible) — dedupe by ref and union commits.
5. **No requirement for report retention or log files** — this design writes one report into the git dir and logs only to stderr (opt-in verbose).
6. **No accessibility or localization requirement** for the extension; v1 is English, keyboard-navigable tree views.
7. **No upgrade path for the hook shim format.** Assumed: the shim carries a format version, and `hook status`/`install-hook` detect and offer to refresh it.
8. **No stated requirement for configuration trust.** Added by the Q3/Q4 decisions: repository-supplied config is untrusted input and may only tighten (`ARCHITECTURE.md` §6.1).
9. **No definition of the detection-quality dataset or methodology.** Added by the Q2 decision: targets are gated on a reproducible corpus and documented measurement (P6-T02, P6-T06).
10. **No benchmark environment definition.** Added by the Q21 decision: budgets are gated on defined hardware, workloads, and measurement method (P14-T01).
11. **No requirement for what happens to the installed hook when the extension is uninstalled, downgraded, or updated.** Added by the Q22 revision: the hook must point at a stable engine path that survives extension updates, and its failure message must state the exact remedy when the engine is gone (`ARCHITECTURE.md` §7.1, `SECURITY.md` §7).
12. **No requirement for macOS code signing/notarization or Windows SmartScreen behaviour of the bundled executable.** Added by the Q22 revision: an unsigned bundled binary can be blocked or flagged by the OS; the decision belongs with release signing (Q16, P17-T07) and must be validated in P15/P17.
13. **No requirement for remote development hosts.** Added by the Q22 revision: in Remote-SSH, WSL, and dev containers the workspace extension and Git run on the **remote** host, so the packaged target must match the host OS/arch, not the local editor. Assumed: the Marketplace target package for the host; mismatches surface as `unsupported platform` rather than a mismatched binary (`ARCHITECTURE.md` §7.1).
14. **No requirement for platforms outside the six-target matrix** (linux-armhf, 32-bit targets, FreeBSD, `vscode.dev`/web). Assumed: an explicit unsupported state with an honest message and the universal sideload package documented — never an attempt to run a foreign binary.
15. **No stated engine upgrade cadence independent of the extension.** Assumed: engine and extension ship together and the extension version numbers the engine store; there is no separate engine auto-update channel, which keeps "what runs" auditable from one Marketplace version.

---

## 3. Decision log (settled)

| Date | Decision | Source |
|---|---|---|
| 2026-11-30 | Detection lives only in Go; the extension is presentation-only. | `ARCHITECTURE.md` D7 |
| 2026-11-30 | Per-commit `-U0` added-line scanning, not working-tree diff. | D1 |
| 2026-11-30 | JSON config and JSON reports; Go standard library only. | D6 |
| 2026-11-30 | Hook is a POSIX `sh` shim with an embedded absolute engine path and chaining. | D4 |
| 2026-11-30 | Last report is written inside the git dir, never the working tree. | D8 |
| 2026-11-30 | Severity and confidence are separate axes. | D10 |
| 2026-11-30 | **Fail-closed is non-negotiable**; only explicit user-level configuration may relax it, never repository configuration. | Owner approval — Q3; D5, D11 |
| 2026-11-30 | **Repository configuration may tighten policy but never weaken it**; relaxations require user-level configuration. | Owner approval — Q4; D11, `ARCHITECTURE.md` §6.1 |
| 2026-11-30 | **Tag pushes are scanned.** | Owner approval — Q6; `ARCHITECTURE.md` §4, D12 |
| 2026-11-30 | **Existing hooks are preserved byte-for-byte and run before PushShield.** | Owner approval — Q7; `ARCHITECTURE.md` §7, D4 |
| 2026-11-30 | **MIT License.** | Owner approval — Q14 |
| 2026-11-30 | **95% recall / ≤5% FPR are initial release targets**, gated on a reproducible dataset and documented methodology. | Owner approval — Q2; `ARCHITECTURE.md` §5.3 |
| 2026-11-30 | **Performance budgets approved** (1.5 s / 30 s / 512 MB) pending defined benchmark conditions before CI enforcement. | Owner approval — Q21; `ARCHITECTURE.md` §14 |
| 2026-11-30 | ~~The engine is not bundled in the `.vsix`; installed separately and located by the extension.~~ **Superseded 2026-12-01.** | Owner approval — Q22 (superseded); D13 |
| 2026-12-01 | Owner re-confirmed, in writing, the approved direction and decisions Q3, Q4, Q6, Q7, Q14 and the Q2/Q21 targets (Q2 restated with an explicit **maximum** 5% false-positive rate; both remain gated on a reproducible dataset and methodology). | Owner approval — Q2, Q3, Q4, Q6, Q7, Q14, Q21 |
| 2026-12-01 | **Q22 REVERSED: the engine is bundled inside the VSIX.** One extension install, no separate tool, runtime, CLI, Go install, or network download; the extension provisions and verifies the bundled binary and manages the hook. | Owner decision — Q22 (revised); D13, D15–D18, `ARCHITECTURE.md` §7.1, §8, §15 |
| 2026-12-01 | **Q10 and Q15 settled by Q22** — the engine store path replaces manual path refresh, and executable discovery (`settings`/`bin/`/`PATH`) is removed entirely. | Q22 (revised); `ARCHITECTURE.md` §7.1, §8 |
