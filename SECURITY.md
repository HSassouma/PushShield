# PushShield — Security Model

Document version: 1.2 (planning baseline, bundled-engine revision) · Status: approved direction, implemented — verified behavior and remaining gaps are recorded in `docs/VALIDATION-2026-12-03.md`

Approved by the owner on 2026-11-30; the decisions underlying this document are recorded in `docs/OPEN-QUESTIONS.md` (Q2, Q3, Q4, Q6, Q7, Q14, Q21, Q22). The 2026-12-01 Q22 revision (engine bundled in the extension) reopens the supply-chain assumptions in §2.2 and §6 for the provisioned binary.

PushShield is a security tool. Its own failure modes must therefore be treated as security bugs, not inconveniences. This document defines what PushShield protects, what it assumes, how it can fail, and which limitations are accepted in v1.

---

## 1. Security Objectives

| # | Objective | Verification |
|---|---|---|
| O1 | No secret value leaves the machine. No network code path exists in the engine. | Static check: no `net`/`http` imports in engine; dependency audit in CI. |
| O2 | A push containing a confirmed high-risk secret is blocked. | E2E tests against local bare remotes. |
| O3 | Uncertainty results in a block, never a silent pass. | Failure-injection tests (missing binary, crash, truncated output); the extension's spawn timeout with kill escalation. The hook has no wall-clock timeout in v1, so a hang blocks forever rather than allowing (§7 item 18). |
| O4 | Full secret values never appear in JSON, logs, terminal output, hook messages, or UI. | Property tests over the masker; grep-based leak tests over generated reports. |
| O5 | Repository content cannot cause code execution, path traversal, or unbounded resource use. | Adversarial fixtures (paths, diffs, metacharacters) + fuzz tests. |
| O6 | The tool never modifies source files, commits, or Git history. | Command surface review; tests asserting clean worktree after scans. |
| O7 | Installation/removal of hooks is reversible and non-destructive. | Hook state-machine tests, including tampered and pre-existing hooks. |
| O8 | Repository-supplied configuration cannot weaken protection (fail-closed, blocking severities, confidence floor, allowlist scope). | Config-merge tests: a hostile `.pushshield.json` attempting each relaxation is ignored, warned about, and recorded in the report. Repository-sourced rule, path and value allowlists are refused for every blocking severity; the adversarial suite proves an allowlisted AWS key still blocks. |
| O9 | Only the engine shipped inside the extension package is ever executed — never a discovered, configured, or repository-supplied binary. | Package-content tests (one binary per target, matching manifest hash) plus provisioning tests that refuse missing, corrupt, or mismatched binaries and never consult `PATH`, workspace `bin/`, or a setting. |

---

## 2. Threat Model

### 2.1 Assets

- Credentials and secrets in outgoing commits (the thing being protected).
- The developer's working tree, repository, and Git configuration.
- The integrity of the enforcement mechanism itself (hook, binary, config).

### 2.2 Adversaries and threat sources

| ID | Threat | Mitigation |
|---|---|---|
| T1 | **Accidental exposure** by a developer who does not realize a secret is in the diff. | Per-commit scanning, clear report, blocking by default. |
| T2 | **Malicious repository content**: crafted file paths, branch names, diff text, or huge inputs designed to crash, hang, or inject commands into the scanner. | Bash-free argv execution, `--` separators, NUL parsing, strict path validation, explicit resource caps, fuzzing. |
| T3 | **Environment tampering**: malicious `git` on PATH, poisoned `core.hooksPath`, modified hook shim, malicious config. | Absolute engine path in shim; resolve git via absolute path when possible; hash-verified hook state; config schema validation; user-level config path not writable by the repo. |
| T4 | **Bypass**: `git push --no-verify` or uninstalling the hook. | Cannot be prevented locally — documented honestly. Defence in depth: server-side protection is recommended in docs. |
| T5 | **Information disclosure by the tool itself**: secret printed in logs, report, crash trace, or stored in the git dir. | Masking at a single choke point; no raw values in errors; report file permissions 0600; `--no-preview` option. |
| T6 | **Supply chain**: compromised dependencies. | Go standard library only for v1; extension limited to `@types/vscode` + test tooling; lockfile + CI audit. |
| T7 | **Denial of work**: scanner hangs or crashes on every push. | Per-Git-command timeouts (30 s), bounded scanning, clear non-security failure messages, documented recovery, performance budget in CI. The hook has **no** wall-clock timeout in v1: a hung engine blocks indefinitely (fail closed) rather than allowing. |
| T8 | **Engine substitution or corruption** (Q22): a tampered extension package, a poisoned engine store, a repository that supplies its own "engine", or an executable resolved from `PATH`. | The bundled binary is the only source; SHA-256 verified against a build-time manifest at provisioning and again at each activation; atomic install into a versioned store outside the repository; no `executablePath` setting, no workspace `bin/`, no `PATH` lookup, no runtime download; unsupported targets fail explicitly rather than running a mismatched binary. Same-user tampering of the store is an accepted residual risk (§7). |

### 2.3 Trust boundaries

```
[untrusted] Git diff text, file paths, branch names, commit messages
      │
      ▼
[engine: validates, bounds, never executes]  ──►  writes only to <git-dir>/pushshield/ and config
      │
      ▼
[untrusted] JSON on stdout ──► extension validates before rendering
```

Everything crossing into the engine from a repository is treated as hostile. Everything crossing into the extension from the engine is validated, not trusted.

---

## 3. Secrets Handling Rules

1. **One masking function.** All output paths (human, JSON, logs, diagnostics, errors) call the same masker. Reviewers must reject any direct formatting of a matched value.
2. **Mask format:** first/last ≤4 characters only, for values longer than 16 characters; ≤4 total characters for shorter values; nothing at all for values under 8 characters. Ellipsis denotes redaction (`AKIA…7Q2F`).
3. **Deterministic IDs, not values:** finding IDs are truncated SHA-256 over `ruleID | path | line | commit | normalizedValue`; the raw value is not recoverable from the ID by design intent, and the hash is not published.
4. **Allowlist entries** store salted hashes for value-based suppressions; paths and rule IDs are plain text.
5. **No secret mirroring:** reports contain only masked previews and locations, never enough to reconstruct a credential.
6. **Crash safety:** panics are recovered at the CLI boundary and reported as generic errors with no payload content; diff buffers are never included in errors.
7. **Report file permissions:** created with mode `0600`; directory `0700` where the platform supports it.
8. **Logs are opt-in and sanitized:** debug logs record rule IDs, paths, counts, and timings only.

---

## 4. Severity Classification Criteria

Severity reflects **impact if the value is real and pushed**; confidence reflects **likelihood it is real**. Both are reported.

| Severity | Criteria | Examples |
|---|---|---|
| **Critical** | Direct, broad access to infrastructure, data, or funds; private keys; production database URIs; cloud root/administrative credentials. | RSA/OpenSSH private key blocks, AWS secret access keys with matching access key ID, `postgres://user:pass@prod…`, Stripe live secret key, GCP service-account JSON private key. |
| **High** | Account or service takeover with meaningful blast radius; long-lived provider tokens; JWT signing secrets. | GitHub PAT (`ghp_`, `github_pat_`), OpenAI key, Slack bot token, Discord webhook URL with token, JWT secret, live-mode API keys. |
| **Medium** | Scoped or limited-lifetime credentials; generic high-entropy secrets with strong context; test-mode keys. | Stripe test key, scoped deploy token, bearer tokens without context, high-entropy value assigned to `API_KEY`, JWT token (not secret). |
| **Low** | Weak indicators, likely placeholders, informational warnings (e.g., large-file skip, unreadable binary). | Entropy candidate with no context, `changeme`-style values, `example`/`dummy` fixtures outside allowlisted paths. |

Default blocking policy: **Critical** and **High** findings with confidence ≥ medium block the push. Every relaxation must be explicit and **user-level**: a repository config may tighten the policy (add blocking severities, raise the confidence floor, keep fail-closed on) but can never weaken it (Q4). The report always includes the effective policy and every source that relaxed it, so a blocked user can see exactly why.

Tag pushes are scanned like branch pushes (Q6), which also closes the common "push a tag to move code past branch protection" path.

Detection quality is measured, not asserted: 95% recall / ≤5% FPR are initial targets on a committed labeled corpus, gate-able only once the dataset and methodology are reproducible (`ARCHITECTURE.md` §5.3). A perfect score on that corpus would still not prove complete coverage.

Confidence is never presented as certainty. Unknown-shaped credentials are surfaced, not hidden; findings are labeled with the rule that produced them.

---

## 5. Fail-Closed Semantics

| Condition | Result |
|---|---|
| Findings at or above policy threshold | Block (exit 1) |
| No blocking findings | Allow (exit 0) |
| Engine binary missing/unexecutable at push time | Block, with reinstall/update guidance and the exact hook-removal command |
| Bundled engine absent for this platform, or its SHA-256 does not match the manifest | Provisioning fails; status `Scanner unavailable`; **no hook is installed or refreshed** against an unverified binary |
| Engine at push time reports a version different from the one provisioned | Block (fail closed); the extension re-provisions on next activation |
| Engine crash, panic, or signal | Block, with error class |
| Engine hangs and never exits (no wall-clock timeout in v1) | Fail-closed: the push waits indefinitely and is never allowed; manual recovery (§7 item 18) |
| Output unparseable / wrong schema | Block |
| Git command failure (e.g., corrupt repo) | Block, exit 4 |
| Scan limits exceeded (commits/bytes) | Block by default (`failClosed`), reason reported |
| A repository config attempts to relax a protection | **Ignored**, warning emitted, rejected relaxation recorded; the push proceeds under the stricter policy — never applied silently |
| `failClosed=false` set in **user-level** config (never a repository file) | Allow, with a loud warning — never the default |

`git push --no-verify` bypasses hooks entirely; PushShield documents this and recommends server-side protection as a second layer. PushShield never attempts to defeat user intent or disable `--no-verify`.

---

## 6. Safe Process and Path Handling

- Git is invoked with `exec.CommandContext(ctx, gitPath, args...)` — never via a shell. Every command uses `--` where the CLI supports it.
- Git environment is hardened: `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`, `GIT_EXTERNAL_DIFF`/`GIT_DIFF_OPTS` cleared, `--no-ext-diff`, `--no-textconv`, `--no-color`.
- Output parsed with NUL/record separators (`-z`, custom format bytes) rather than line splitting.
- File paths from Git are validated: reject absolute paths, `..` components, NUL bytes, and anything resolving outside the repository root.
- The engine writes only to `<git-dir>/pushshield/` and to config paths via explicit user commands. It never writes inside the working tree unless the user runs `install-hook` (which touches only the hooks directory) or `config set` in the repo.
- Temporary files: none required for scanning. If added later, `os.CreateTemp` with mode 0600 and deferred removal; documented as a review checkpoint.
- Extension spawns with `shell: false`, sanitized env, argument arrays, and a hard timeout with `kill` escalation, always with the verified store path — never a path from a setting, `PATH`, or the workspace.
- Repository-sourced suppression is refused for any finding whose rule severity is High or Critical, whether it comes from `.pushshield.json` or a committed `.pushshieldignore`. A user-level allowlist remains the explicit opt-out. Inline `pushshield:ignore` markers stay line-scoped and are refused for Critical rules.
- Binary credential containers cannot be decoded as text, so adding one (`.p12`, `.pfx`, `.jks`, `.keystore`, `.kdbx`, `.ppk`, `.gpg`, `.mobileprovision`, …) marks the scan as unscanned and blocks under the default `strictLargeFiles` policy. Ordinary binaries (images, archives) remain a warning and do not block.
- Provisioning writes only to the engine store (temp file + rename, mode `0755`, versioned directory) and reads only from the extension's own install directory. The bundled binary is never executed in place, so a read-only extension install is supported.
- Configuration is layered by trust, not by simple precedence: repository config may only tighten, user config may relax (Q3, Q4). `failClosed`, blocking severities, and the confidence floor are therefore not repo-controllable, which removes the "clone a repo, disable its scanner" attack.

---

## 7. Known Limitations (v1, documented and surfaced in the report)

1. **Local enforcement only.** `--no-verify`, GUI clients that bypass hooks, or a modified hook can bypass PushShield. Server-side protection (e.g., GitHub push protection) is complementary, not replaced.
2. **Binary and LFS content is not scanned.** Secrets inside images, archives, compiled artifacts, or LFS objects are out of scope.
3. **Submodule contents are not scanned**; only the gitlink change is observed.
4. **Already-pushed history is not rechecked** unless it is part of the current push range.
5. **Detectors are heuristic.** Unknown credential formats and low-entropy secrets can be missed; report language must never claim complete coverage.
6. **Entropy threshold trade-off:** lowering thresholds increases detections and false positives; defaults are tuned on fixtures and must be re-validated on any change.
7. **Remote-tracking refs are the local model of "what is remote".** In unusual setups (manual ref deletion, multiple remotes pushing the same branch), the new-ref path may scan commits that are already remote — never fewer.
8. **`core.hooksPath` outside the repository** is refused by default (safety over silent writes outside the project).
9. **Windows hook execution** requires Git for Windows' `sh`; a repository configured with a non-POSIX hook runner is not supported.
10. **No secret validation against the live provider** — that would require network calls, which are prohibited by design. Offline structural validators are used where possible.
11. **Tag pushes cover only commits not already reachable from the target remote.** Pushing a tag that points at long-pushed history finds nothing to scan; secrets already in that history are out of scope (server-side protection is the remedy).
12. **Detection quality is bounded by the corpus.** The 95%/≤5% targets describe performance on the committed labeled dataset and the rules that exist at that revision. They are not a guarantee that a specific secret in a specific repository will be caught.
13. **Repository configuration is intentionally low-trust.** A legitimate repo-level workflow that *weakens* a policy cannot be expressed in `.pushshield.json`; the user must set it in their own config. This trades a little convenience for a large reduction in attack surface, and the warning text must say exactly that.
14. **The bundled engine is not code-signed in v1** (Q16 remains open). macOS Gatekeeper and Windows SmartScreen may therefore warn on a sideloaded package; the executable the extension runs is a local copy made by VS Code, not a quarantined download. Signing/notarization is a release requirement to settle with Q16, not a v1 guarantee — and it must be tested on a clean machine, not assumed.
15. **The engine store is user-writable.** Push-time enforcement trusts the provisioned binary; the hash is verified at provisioning and activation, and the push-time check is existence, executability, and version. A same-user attacker who can rewrite the store can equally rewrite the hook or the Git configuration, so this is inside the same-user trust boundary, not a new exposure — but it is why the engine is never resolved from `PATH`, a setting, or the workspace.
16. **The engine has no independent update channel.** Fixes reach users only through an extension release; a user who pins an old extension keeps the old engine. This is deliberate (one auditable version per Marketplace release) and must be stated in troubleshooting docs.
17. **Only the six packaged targets are supported.** `linux-armhf`, 32-bit Windows, FreeBSD, and the web extension host get an explicit unsupported state. Remote-SSH, WSL, and dev containers are supported only when the installed target matches the **remote** host that runs Git; a mismatch fails the provisioning check rather than running a foreign binary.
18. **The hook has no wall-clock scan timeout in v1 (Q21/P14-T05 deferred).** Each Git subprocess is bounded at 30 s, but the engine itself has no deadline: if it hangs (pathological input, blocked I/O, a stopped process), `git push` waits indefinitely. This is a **liveness** risk, not a security bypass — the push is never allowed, so fail-closed holds. Impact: a stalled terminal and a developer who may reach for `--no-verify`, which is the real cost. Recovery: interrupt the push (Ctrl-C) or end the engine process; the next push starts fresh. Mitigations: bounded inputs and resource caps make a hang unlikely, and the extension waits at most `pushshield.scanTimeoutMs` (default 60 s, kills the child tree). A hook-level timeout that still fails closed is a planned hardening item, not a v1 guarantee; when added it must be measured outside the scan budget (P14-T05).

---

## 8. Security Review Checklist (per PR, from Phase 12 onward)

- [ ] Any new detection rule has positive fixtures, negative fixtures, and a documented severity/confidence rationale.
- [ ] No raw match value can reach a writer without passing the masker (grep for `%s` near findings/matches).
- [ ] No new process execution without shell-free argv and context timeout.
- [ ] No new filesystem writes outside `<git-dir>/pushshield/`, config paths, and the hooks directory.
- [ ] All parsed Git output is bounded and validated.
- [ ] JSON output contains no full secret; contract tests still pass.
- [ ] Failure paths are fail-closed; no `os.Exit(0)` on error.
- [ ] Hook changes preserve chaining, hash verification, and uninstall restore.
- [ ] Provisioning changes keep the manifest-hash check, the atomic copy, the versioned store, and the no-discovery rule (no `executablePath`, no workspace `bin/`, no `PATH`).
- [ ] Package-content changes keep exactly one engine binary per target, with a manifest that matches it.
- [ ] New dependencies justified, pinned, and audited; stdlib preferred.
- [ ] Config merge remains tighten-only for repository sources (no repo-supplied relaxation of `failClosed`, block severities, confidence floor, or allowlist scope) and rejected relaxations are reported.
