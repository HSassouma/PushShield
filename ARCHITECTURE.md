# PushShield — Architecture

Status: **Approved direction, implemented.** Owner approved the architecture and decisions Q2, Q3, Q4, Q6, Q7, Q14, Q21, Q22 on 2026-11-30, re-confirmed them in writing on 2026-12-01, and on 2026-12-01 **reversed Q22**: the Go engine is now **bundled inside the extension** (register: `docs/OPEN-QUESTIONS.md`). The engine and extension are implemented; verified behavior, measurements, and remaining platform gaps are recorded in `AUDIT.md`.
Document version: 1.3 (planning baseline, post-Q22-revision consistency pass)

---

## 1. Goals and Non-Goals

### Goals

1. Block `git push` when outgoing commits introduce credentials or secrets.
2. Scan **exactly what is being pushed** — every commit in the pushed range, not the working tree, not the full history.
3. Run entirely locally: no network calls, no telemetry, no uploads.
4. Keep the engine runnable standalone: the hook invokes it directly with no editor open, and the terminal CLI keeps working — while the extension is the distribution channel and the UI.
5. Be deterministic, testable, and honest about its limits (fail closed when unsure).

### Non-goals (v1)

- Rewriting history, deleting secrets, or editing files. PushShield **reports**, it does not remediate.
- Scanning already-pushed remote history.
- Server-side enforcement (GitHub push protection already exists for GitHub).
- Central dashboards, databases, HTTP services, or user accounts.
- Scanning binary blobs, Git LFS objects, or submodule contents (documented limitations).

---

## 2. System Context

```
  install once: PushShield extension from the Marketplace (platform-specific .vsix)
        ┌───────────────────────────────────────────────────────┐
        │  VS Code extension (TypeScript) — orchestration + UI  │
        │  ─ platform/arch detection                            │
        │  ─ provisions the BUNDLED engine to an engine store   │
        │  ─ verifies SHA-256, sets the executable bit          │
        │  ─ consent-gated hook install / refresh / removal     │
        │  ─ findings tree, diagnostics, status bar             │
        └──────┬───────────────────────────────────┬────────────┘
               │ copy + verify (no network)        │ reads last report file
               ▼                                   │
   ┌──────────────────────────────┐                │
   │ engine store (user data dir) │                │
   │ engine/<version>/pushshield  │                │
   └───────────┬──────────────────┘                │
               │ absolute path, embedded in shim   │
               ▼                                   │
   git push ─► pre-push hook (POSIX sh shim) ─► pushshield (Go engine)
               │   ─ range resolution   ─ diff extraction
               │   ─ detection engine   ─ policy + report
               │   ─ writes last-report.json into the git dir ─┘
               └─ exit 0 allow / any other code, crash, or missing binary = block
                  (a hang waits indefinitely in v1 — no wall-clock timeout)
```

The developer's only installation step is installing the extension. The extension provisions its own engine, and the hook — not the extension process — runs the engine, so protection also covers pushes from external terminals while VS Code is closed.

Git remains the single source of truth. PushShield is a pure function of the repository state presented to it by Git.

---

## 3. Component Responsibilities

### 3.1 Go engine (`pushshield[.exe]`)

Owns **all** security logic and all Git interaction.

| Module | Responsibility |
|---|---|
| `cmd/pushshield` | Entrypoint only: parse args, wire dependencies, map errors to exit codes. |
| `internal/cli` | Command parsing, help, version, flag validation, human/JSON output selection. |
| `internal/gitx` | Safe Git CLI invocation (argv array, no shell), structured errors, `-z`/NUL parsing, environment hardening. |
| `internal/pushscope` | Resolve which commits/refs are being pushed from hook stdin or CLI context; deduplicate commit sets. |
| `internal/diffscan` | Stream unified diffs per commit, extract **added lines** with file/line/column metadata; skip binaries; enforce size limits. |
| `internal/rules` | Rule registry: pattern rules, entropy detector, context analyzer; each rule declares ID, category, severity, confidence. |
| `internal/entropy` | Shannon entropy + charset heuristics, tuned and fixture-tested. |
| `internal/config` | Config discovery/merge (`repo > user > default`), allowlists, severity policy, validation with actionable errors. |
| `internal/policy` | Decide blocking vs allowed from findings + policy; no UI concerns. |
| `internal/report` | Report model, masking, deterministic finding IDs, JSON serialization, schema versioning. |
| `internal/logging` | stderr-only leveled logger whose API cannot accept a raw match value — only rule IDs, paths, counts, and durations. |
| `internal/hook` | Install/uninstall/verify hook shim, chaining, state file, `core.hooksPath` and worktree handling. |

The engine has no dependency on VS Code and no network-capable code path.

### 3.2 VS Code extension (TypeScript)

Owns **presentation and workflow only**. It must not implement or approximate detection.

| Module | Responsibility |
|---|---|
| `src/extension.ts` | Activation, workspace-trust gating, command registration, status bar, lifecycle. |
| `src/engine/provision.ts` | Detect OS/arch, select the **bundled** binary, copy it to the engine store, verify SHA-256 against the bundled manifest, set the executable bit, and refuse (with an actionable message) on missing, corrupt, or unsupported-platform binaries. |
| `src/engine/client.ts` | Spawn the provisioned executable (absolute path), enforce timeout, parse/validate JSON, classify failures. |
| `src/model/report.ts` | TypeScript mirror of the JSON contract + runtime validation (reject unknown/invalid payloads). |
| `src/views/findingsTree.ts` | Tree view grouped by severity → file → finding. |
| `src/commands/*` | Scan, open finding, copy remediation, show last report, enable/disable protection (hook setup), show output. |
| `src/hook/setup.ts` | Consent-gated hook install, refresh, and removal by invoking engine commands; drift detection; never overwrites unmanaged hooks. |
| `src/diagnostics.ts` | Publish findings as VS Code diagnostics at the reported line/column. |
| `src/log.ts` | Output channel; receives sanitized engine logs only (never raw secret values). |

The extension never implements detection and never downloads a binary. It writes only (a) the engine store, outside the repository, and (b) the hooks directory and repository config, and only through engine commands the user explicitly approves (`install-hook`, `uninstall-hook`, `config set`).

---

## 4. Push-Range Resolution (the core correctness problem)

The hook receives lines on stdin in Git's documented format:

```
<local ref> SP <local oid> SP <remote ref> SP <remote oid> LF
```

Rules, in order:

| Case | Detection | Strategy |
|---|---|---|
| Branch deletion | `local oid` is all zeros | Ignore (nothing becomes newly reachable). |
| Deleted ref, tag deletion | same as above | Ignore. |
| New branch / new tag | `remote oid` is all zeros | `git rev-list <local-oid> --not --remotes=<remote>` — commits reachable locally but on no remote-tracking ref of that remote. |
| Existing branch update | both oids nonzero | `git rev-list <remote-oid>..<local-oid>` (works for fast-forward and forced updates; commits discarded by force-push are intentionally not scanned). |
| Tag update/move (moved tag) | both oids nonzero | Peel both sides to commits; scan commits reachable from the **new** tag commit that are not reachable from the target remote (`rev-list '<new-commit>' --not --remotes=<remote>`). A tag moved onto already-pushed commits therefore resolves zero commits. |
| Multiple refs | multiple stdin lines | Union of commit sets, deduplicated by OID, scanned once. |

**Tag pushes are in scope (Q6, decided 2026-11-30).** Annotated tag objects are peeled to their commit (`rev-list '<tag-oid>^{commit}'`) before the strategy above is applied; lightweight tags already carry a commit OID. The scan set is the commits reachable from the tag that are **not** reachable from the target remote, so pushing a tag onto an already-pushed commit yields nothing to scan (correct: no new content becomes visible) while a tag pointing at an unpushed history is scanned in full. Tag creation and tag movement use the **same** unreachable-from-remote rule: there is deliberately no `old..new` range for tags, because a moved tag must never skip commits that are still absent from the remote. Tag deletions follow the deletion rule. Tag pushes are the same code path as branch pushes — no separate scanner — and appear in `scan.refs` with a `refs/tags/…` local ref.

Additional rules:

- **Per-commit scanning is mandatory.** The scan unit is the commit's diff against its first parent (`--diff-merges=first-parent`; root commits diff against the empty tree). This is what catches a secret added in commit 1 and deleted in commit 3 of the same push — the secret is still visible in remote history after the push.
- **Never** derive the scan set from `git diff HEAD`, the index, or the working tree alone.
- If the remote-tracking ref for the pushed branch is stale, the new-branch path is still correct because it uses `--not --remotes=<remote>`; the engine additionally verifies each resolved OID with `git cat-file -e`.
- Commit count and byte volume are capped by policy (defaults: 500 commits, 200 MB of patch text). Exceeding a cap produces an explicit `scanIncomplete` condition which is **blocking** by default (fail closed), with the reason in the report.
- Deleted files contribute no added lines and are naturally ignored. Renames are resolved (`--find-renames`) so a rename does not resurface the whole file as added; only genuinely added lines are inspected.
- Not scanned (documented, reported when encountered): binary files, Git LFS pointer payloads, submodule contents, `.git` internals, files excluded by configured path rules. Binary **credential containers** (PKCS#12, Java keystore, KeePass, PGP keyring, provisioning profile) are an exception: their content cannot be decoded, so they are marked unscanned and the default policy blocks the push.

### 4.1 Diff extraction pipeline

Single streaming process per scan (not one process per commit):

```
git log --no-color --no-ext-diff --no-textconv -p --unified=0 \
        --diff-filter=ACMRT --find-renames --format=%x1e%H%x1f%ct <commit-set>
```

- `%x1e` / `%x1f` delimiters avoid ambiguity with file content.
- `-U0` keeps memory low; hunk headers (`@@ -a,b +c,d @@`) give the exact new-file line numbers.
- Added lines are exactly those beginning with `+` (excluding `+++` headers). Column = offset of the match within the added line; multi-line secrets are matched within a small per-file sliding window.
- Parser is unit-tested against fixtures for CRLF, files without trailing newline, `\ No newline at end of file`, quoted paths, Unicode paths, and paths containing spaces.
- Blob size guard: a commit's patch is streamed, but any single added line above `maxLineBytes` (default 64 KB) or file above `maxFileBytes` (default 2 MB) is truncated/skipped and recorded as a non-blocking `scanWarning` finding — unless `strictLargeFiles=true`, in which case it blocks.

---

## 5. Detection Engine

Pipeline per added line (plus a bounded multi-line window for PEM blocks):

```
line ──► candidate extractors ──► detectors ──► context scorer ──► allowlist filter ──► finding
          (regex rules)            (entropy)      (keywords,       (paths, values,
                                                    file type)      inline markers)
```

### 5.1 Detectors

1. **Pattern detectors** — one rule per credential family. Each rule is data, not code:
   `{id, description, category, severity, regex, secretGroup, entropyFloor?, contextKeywords?, validator?}`.
   Planned rule families: OpenAI, GitHub PAT/App/OAuth, AWS access key ID + secret access key, Google API key + service account, Stripe secret/restricted, Slack token/webhook, Discord webhook, JWT, private key headers (RSA/EC/OPENSSH/PGP/PKCS8), database URIs, generic assignment, Bearer tokens, Azure/DO/GCP credentials, npm/PyPI tokens.
   Where cheap and offline, rules include a **structural validator** (prefix + length + charset + checksum where available). Validators reduce false positives; they never fabricate certainty.
2. **Entropy detector** — Shannon entropy over candidate tokens (`[A-Za-z0-9+/=_-]{20,}`), with charset-specific thresholds (hex ≥ 3.0 bits/char, base64 ≥ 4.0, base62 ≥ 4.2, all tuned against fixtures). Entropy alone yields at most **Medium**; it blocks only when corroborated by context or an explicit policy override.
3. **Context analyzer** — inspects the assignment target, nearby identifiers, file type (`.env`, `.yaml`, `.json`, `.tf`, `.pem`, config paths), and known placeholder markers. Context raises confidence/severity; absence of context lowers it. Context is never the sole reason to block.

### 5.2 Severity and confidence

Two orthogonal axes:

- **Severity** (impact if leaked): Critical / High / Medium / Low.
- **Confidence** (likelihood the match is a real secret): certain / high / medium / low.

Default blocking policy: `Critical` + `High` **with confidence ≥ medium**. Defaults are defined in code. A **repository** config may only *tighten* them (add blocking severities, raise the confidence floor, keep fail-closed on); any *relaxation* — dropping a blocking severity, lowering `minConfidence`, or disabling `failClosed` — requires explicit **user-level** configuration. The report always states the effective policy and every source that relaxed it (§6.1).

Severity guidance (full table in `SECURITY.md`): private keys, cloud root credentials, production DB URIs, live provider tokens → Critical/High; generic API keys, JWTs, webhook URLs → High/Medium; entropy-only candidates and test-looking values → Medium/Low.

### 5.3 Detection quality targets (Q2, decided 2026-11-30)

Initial release targets: **≥95% recall** and **≤5% false-positive rate** on the labeled corpus. These are targets, not claims, and they become release **gates** only once the measurement is defined and reproducible:

- **Dataset (P6-T02):** a committed labeled corpus with recorded provenance — real-shaped secrets per rule family, plus benign look-alikes (random strings, hashes, UUIDs, minified code, base64 assets, lockfile `integrity` digests, placeholders). Every sample carries a label and a source note; no sample is generated at test time.
- **Metrics (P6-T06):** per-rule and overall precision, recall, and false-positive rate, emitted as committed JSON by a CI-runnable harness. Recall = detected labeled secrets / total labeled secrets. FPR = benign samples producing any non-suppressed finding / total benign samples.
- **Methodology:** documented alongside the corpus and harness, including sample counts per class, how duplicate and overlapping findings are counted, and which findings count as "detected" (blocking threshold vs reported).
- **Honesty:** results are reported per rule and overall, never aggregated into a single "safe" number, and the documentation states that coverage is incomplete by design (heuristics, offline-only validators, no network verification). No release note may claim complete secret coverage.

A tuning change that moves these numbers ships the updated benchmark in the same change set (P6-T07).

### 5.4 Masking

A single function in `internal/report` produces every displayed value: keep at most the first 4 and last 4 characters of matches longer than 16 chars (e.g. `AKIA…7Q2F`); for shorter matches keep at most 4 total; never emit the raw value, never emit it to logs, errors, JSON, or the hook message. Even masked previews are omitted when `--no-preview` is requested or the value is shorter than 8 characters.

---

## 6. Configuration Model

- **Format:** JSON (stdlib only; no YAML dependency).
- **Locations:** repository `.pushshield.json`, optional user config `~/.config/pushshield/config.json` (OS-appropriate), built-in defaults.
- **Merge is asymmetric, not simple precedence.** Defaults and user config set the effective floor. Repository config is applied **restrictively only**: it may add blocking severities, raise `minConfidence`, add allowlist entries it is allowed to add, and reduce limits — it may never remove a blocking severity, lower `minConfidence`, disable `failClosed`, or widen an allowlist beyond what the user/default layer permits. Repository-sourced rule, path and value suppressions are refused outright for High and Critical rules, so a cloned config cannot allowlist the user's own key. An attempted relaxation is **ignored**, reported in `warnings`, and echoed in `policy.relaxations` as rejected — never applied silently.
- **Writes:** only via `pushshield config set` with explicit keys, atomic write (temp file + rename), backups preserved.
- **Allowlist:** `.pushshieldignore` with glob paths, rule IDs, and hashed-value suppressions (store a salted hash, never the value). Suppressed findings still appear in the report as `suppressed: true` with the reason — never silently dropped.
- **Precedence and validation:** unknown keys are errors, not warnings, so typos cannot silently disable protection.

```jsonc
{
  "$schema": "https://pushshield.dev/schema/config-v1.json",
  "policy": {
    "blockSeverities": ["critical", "high"],
    "minConfidence": "medium",
    "failClosed": true
  },
  "detection": {
    "entropy": true,
    "contextAnalysis": true,
    "scanCommitMessages": false,   // v1: commit messages are not scanned (Q1)
    "maxCommits": 500,
    "maxPatchBytes": 209715200,
    "maxFileBytes": 2097152,
    "maxLineBytes": 65536
  },
  "allowlist": { "paths": [], "rules": [], "values": [] },
  "report": { "includePreview": true, "writeLastReport": true }
}
```

---

### 6.1 Configuration trust rules

Repository files are attacker-controlled input: anyone can commit a `.pushshield.json`.

| Layer | May tighten | May relax | Notes |
|---|---|---|---|
| Built-in defaults | — | — | The floor. |
| Repository `.pushshield.json` | Yes | **No** | Attempted relaxations are rejected, warned about, and recorded. |
| User config | Yes | **Yes** | The only layer that may relax `failClosed`, block severities, or the confidence floor. |

Consequences that the implementation must honour:

- `failClosed` can only be turned off in user-level config (Q3). A repository cannot disable it, and neither can a hook invocation argument that the repository could influence.
- Rejecting a relaxation is not an error that blocks the push by itself — the push proceeds under the *stricter* effective policy, with a warning naming the key and the file.
- Unknown keys remain hard errors (exit 3) at every layer so a typo cannot silently change protection.
- The effective policy and its `configSources` are always echoed in the report, so a block is explainable from JSON alone.

---

## 7. Hook Enforcement

The installed `pre-push` file is a small **shim**, not the engine:

1. Runs any pre-existing user hook first (chained, preserving its exit code).
2. Invokes the engine at the **absolute path of the provisioned binary in the engine store** (no `PATH` lookup, no shell interpolation of repo-controlled strings) — see §7.1.
3. Maps engine exit code: `0` → allow; `1` → block with report; any other code, missing binary, or malformed output → **block** (fail closed), with an explicit `git push --no-verify` escape hatch documented in the message. There is **no wall-clock scan timeout in the hook** in v1: a hung engine blocks the push indefinitely, a liveness risk recorded in `SECURITY.md` §7 item 18; the extension adds its own spawn timeout.
4. Writes the report to `<git-dir>/pushshield/last-report.json` for the extension to read.

Chaining is fixed by decision (Q7): a pre-existing `pre-push` hook is preserved **byte-for-byte** and executed **first**; PushShield runs only if it exits 0, and its non-zero exit blocks the push. Skipping PushShield because a chained hook failed is intentional — the push is already blocked.

Installation safety:

- Resolve hook directory with `git rev-parse --git-path hooks` (honors worktrees and `core.hooksPath`).
- If `core.hooksPath` resolves **outside the repository**, refuse by default; require `install-hook --hook-path` acknowledgment. This prevents writing outside the project without consent.
- If an unmanaged `pre-push` exists: move it to `pre-push.pushshield-chained`, record its hash in `<git-dir>/pushshield/state.json`, and generate the shim. Never delete user content.
- If a managed hook exists but its hash differs from the recorded state, do not overwrite silently: report "modified hook" and require `--force`.
- `uninstall-hook` restores the chained hook only if the shim is unmodified and the hash matches; otherwise it refuses and explains.
- Windows: Git for Windows executes hooks through its bundled `sh`; the shim is POSIX `sh` and quotes paths robustly. `.exe` suffix is part of the store path.
- The hook is installed **only through the extension's consent-gated setup workflow** (§8). The CLI verbs exist because the extension invokes them, so one implementation of the state machine is tested once.

### 7.1 Engine provisioning and lifecycle (Q22, revised 2026-12-01)

The engine is **shipped inside the extension package**. There is no separate installation, no Go toolchain requirement, no runtime download, and no user-facing executable path.

| Step | Behaviour |
|---|---|
| 1. Bundle | Each platform-specific `.vsix` contains exactly one precompiled engine for its target (e.g. `engine/win32-x64/pushshield.exe`), built with `CGO_ENABLED=0` (static, so Linux works on glibc and musl). |
| 2. Detect | On activation: `process.platform` + `process.arch` resolved against the bundled manifest. A target the package does not contain is an explicit **unsupported platform** state — never an attempt to run a mismatched binary. |
| 3. Provision | Copy the bundled binary to a **stable, versioned engine store** under the OS user data directory (`%LOCALAPPDATA%\\pushshield\\engine\\<version>\\` on Windows, `~/Library/Application Support/pushshield/engine/<version>/` on macOS, `$XDG_DATA_HOME/pushshield/engine/<version>/` on Linux). The store — not the extension install directory — is what the hook points at, because VS Code rewrites the install directory on every extension update. |
| 4. Verify | SHA-256 of the provisioned file compared with the manifest shipped in the package. Mismatch, truncation, or a zero-length file ⇒ provisioning fails, protection is reported unavailable, and **no hook is (re)installed** against an unverified binary. |
| 5. Permission | POSIX targets get mode `0755` explicitly; Windows needs none. A file that cannot be made executable is a provisioning failure, not a scan failure. |
| 6. Refresh | On extension update the new version provisions into a new store directory, the hook is refreshed to the new absolute path, and the previous store directory is pruned. Refresh is idempotent and does not re-prompt the user unless the hook was modified. |
| 7. Run | The shim executes the store path directly. No `PATH` lookup, no `sh -c` wrapper, no user-supplied arguments. |
| 8. Degrade | Engine missing, unreadable, or failing its version check at push time ⇒ block (fail closed) with a message naming the store path and the remedy (reinstall/update the extension) plus the exact manual hook-removal command. |
| 9. Concurrency | Two windows (or two extension hosts) may provision the same version at once: write to a temporary file in the store, fsync, then rename into place; an `EEXIST`/rename race is treated as success only after re-verifying the hash. A locked or read-only store (antivirus, permissions) fails provisioning with the exact path, never a silent skip. |
| 10. Skew | The extension never runs an engine whose reported `version` differs from the manifest entry it provisioned, and never runs a binary from a store directory belonging to a different extension version — that directory is pruned, not reused. |

**Supported targets (v1 packaging matrix).** One package per row; each contains exactly one engine binary plus the integrity manifest.

| VS Code target | Engine artefact | Notes |
|---|---|---|
| `win32-x64` | `pushshield.exe` | Primary Windows target. |
| `win32-arm64` | `pushshield.exe` | Windows on ARM; `.exe` naming is target-independent. |
| `linux-x64` | `pushshield` | Static (`CGO_ENABLED=0`), so glibc and musl hosts both work. |
| `linux-arm64` | `pushshield` | Servers, containers, ARM workstations. |
| `darwin-x64` | `pushshield` | Intel Macs. |
| `darwin-arm64` | `pushshield` | Apple silicon. |
| universal (fallback) | all six | Sideload/self-hosted only, not published as the primary Marketplace artefact. |

Outside the matrix — `linux-armhf`, 32-bit `win32-ia32`, FreeBSD, and the web extension host (`vscode.dev`) — is an **explicit unsupported state**, never an attempt to run a foreign binary. In Remote-SSH, WSL, and dev containers the workspace extension and Git run on the **remote** host, so the target must match the host that executes `git push`; the local editor runs neither the engine nor the hook.

**Consequences accepted with this decision:**

- The extension is no longer presentation-only at *install* time: it writes the engine store and the managed hook. It still owns **zero** detection logic (D7 unchanged) and performs no network I/O.
- The hook survives VS Code being closed, so external-terminal pushes remain protected; conversely the hook outlives an extension uninstall, so the failure message and the manual removal path are part of the contract.
- The engine store is user-writable (same-user threat). Integrity is verified at provision and at each activation; push-time checks are existence, executability, and the recorded version. The residual same-user risk is documented in `SECURITY.md` §7.
- Multi-target packaging is required: a universal `.vsix` containing all six binaries is a fallback for self-hosted installs, not the primary artefact.

---

## 8. VS Code Extension Flow

1. Activate on workspace open when a `.git` directory is present **and** the workspace is trusted (`workspace.isTrusted`); in a restricted workspace the extension stays inactive and explains why.
2. Provision the bundled engine (§7.1). Provisioning failure ⇒ status `Scanner unavailable` with the precise reason; no protection is claimed.
3. Status bar item: `PushShield: Ready / Findings (n) / Setup required / Scanner unavailable`.
4. First-run setup: if no managed hook is installed, offer one action — **Enable protection**. Installing or refreshing a Git hook modifies the repository, so it requires explicit consent, and it never overwrites an unmanaged hook (§7 chaining rules apply). Declining leaves the repository untouched.
5. Commands: `Scan Outgoing Changes`, `Show Last Report`, `Open Finding`, `Enable Protection`, `Disable Protection`, `Show Output`.
6. Report sourcing: read `<git-dir>/pushshield/last-report.json` (push-time) and/or spawn the provisioned engine with `scan --json` (on demand).
7. Failure handling: provisioning failure → actionable notification; non-zero exit with JSON error → show error code/message; timeout (default 60 s, configurable) → kill child, report timeout; invalid JSON → validation error with schema version mismatch hint.
8. Spawning: `child_process.spawn(exe, args, {shell: false, env: sanitized})` where `exe` is the verified store path; never `exec`; never interpolate user input into a shell string.
9. Settings: `pushshield.scanTimeoutMs`, `pushshield.showInlineDiagnostics`, `pushshield.blockOnSeverities` (display filter only — enforcement stays in the engine), `pushshield.refreshHookOnUpdate` (default `true`). There is deliberately **no** `executablePath` setting in v1: the engine is bundled, and a hand-configured path would reintroduce the install problem this decision removes.
10. After setup, protection is automatic for pushes from the VS Code terminal, external terminals, and GUI clients that run hooks. `--no-verify` remains out of reach by design.

---

## 9. Contract and Versioning

- `schemaVersion` (contract) is independent of the engine version and only changes on breaking JSON changes.
- The extension declares the contract versions it understands and degrades gracefully on unknown major versions (shows a clear message instead of crashing).
- The engine validates its own output in tests against the documented schema; the extension validates input before rendering.
- Full contract: `docs/JSON-CONTRACT.md`.

---

## 10. Repository Layout

```
PushShield/
├── cmd/pushshield/main.go
├── internal/{cli,gitx,pushscope,diffscan,rules,entropy,config,policy,report,hook,logging}/
├── testdata/{fixtures,repos,malicious}/
├── vscode-extension/
│   ├── src/{extension.ts,engine/,hook/,model/,views/,commands/}
│   ├── engine/{manifest.json}            # checked in: version + per-target SHA-256
│   ├── engine/{win32-x64,win32-arm64,linux-x64,linux-arm64,darwin-x64,darwin-arm64}/  # build output, NOT committed
│   ├── package.json
│   └── test/
├── docs/{JSON-CONTRACT.md,adr/,threat-model.md}
├── scripts/            # build, cross-compile, package-vsix, fixture generation
├── .github/workflows/  # CI matrix, release
├── README.md ARCHITECTURE.md SECURITY.md ROADMAP.md TASKS.md CHANGELOG.md
└── go.mod
```

---

## 11. Key Technical Decisions (summary and rationale)

| # | Decision | Rationale | Alternatives rejected (and why) |
|---|---|---|---|
| D1 | Per-commit diff scanning with `-U0`, added lines only | Catches add-then-remove secrets; avoids false hits on unchanged code; smallest data volume. | Working-tree diff (misses committed content, wrong range); full-history scan (slow, noisy); whole-file scan (flags pre-existing, already-pushed secrets). |
| D2 | `rev-list --not --remotes=<remote>` for new refs | Correct for new branches without scanning full history; remote-tracking refs are the only local ground truth for "already remote". | `--not --all` (misses other remotes' knowledge, over-scans); full history on new branches (slow, blocks first push of a large history). |
| D3 | Stream one `git log -p` process per scan | Far cheaper than one Git process per commit on large pushes; bounded by parser limits. | One process per commit (process-spawn cost dominates small pushes); `git diff-tree` per commit (same cost, more parsers). |
| D4 | Hook is a shim with an embedded absolute engine path | Survives PATH changes; allows chaining; no repo-controlled string reaches a shell. | Symlink/copy of the binary (breaks on Windows, loses state); a `PATH` lookup (repo or shell can shadow it); a Go-implemented hook binary (an extra moving part, still needs a shim on Windows). |
| D5 | Fail closed on any uncertainty | A silent bypass is the worst possible failure for a security tool. | Fail open on error (a vulnerability that reports success); fail open with a warning (same gap, more noise). **Owner-approved as non-negotiable (Q3).** |
| D6 | JSON-only config and reports, stdlib only | No YAML/INI dependency; deterministic; easy to validate and test. | YAML config (dependency + parser edge cases); TOML (dependency, no stdlib); environment-variable config (untestable, invisible). |
| D7 | Detection stays exclusively in Go | Single tested implementation; the extension cannot drift. | Detection in the extension for responsiveness (two implementations to keep in sync, and a trivially bypassable one); a webview-based scanner (same problem, worse performance). |
| D8 | Last report written to `<git-dir>`, not the working tree | Keeps the repo clean and avoids committing report artifacts; survives worktrees correctly. | Working-tree file (would appear in diffs and get committed); OS temp dir (shared, unclear ownership, hard for the extension to find). |
| D9 | Deterministic finding IDs (hash, no raw secret) | Stable UI keys and diffable reports without leaking values. | Sequential IDs (unstable across runs and orders); raw-value IDs (leaks the secret). |
| D10 | Severity and confidence separate | Lets policy block real-risk/high-confidence findings while surfacing uncertain ones without noise. | Single severity score (conflates impact with certainty, so "possible critical" and "certain critical" block identically). |
| D11 | Asymmetric config merge: repo tightens only, user relaxes | Repository files are attacker-controlled; a cloned repo must not be able to disable its own protection. | Simple precedence repo > user > defaults (a malicious repo silently weakens or disables scanning). **Owner-approved (Q4).** |
| D12 | Tag pushes scanned through the same scope resolver | Tags are a realistic bypass path for branch protection and can expose unpushed history. | Branch-only scanning (leaves the tag path unprotected). **Owner-approved (Q6).** |
| D13 | **Bundled engine, provisioned to a stable store** (revised 2026-12-01) | One install step for the user: marketplace → open repo → protection. Removes the Go/CLI/path-configuration burden that made the earlier no-bundle design hostile to non-developers. Engine stays a standalone executable, so detection remains one tested Go implementation (D7). | Separate engine install (rejected by the owner: violates "no separate tool"); runtime download per platform (a network call in a tool whose promise is no network); running the binary straight from the extension install directory (breaks on every extension update, §7.1). **Owner-approved (Q22, revised).** |
| D14 | MIT License | Permissive, simple, compatible with a stdlib-only Go engine and a VS Code extension. | Apache-2.0 (patent grant, more text than v1 needs); no license (blocks distribution). **Owner-approved (Q14).** |
| D15 | Engine store: versioned directory under the OS user data dir, SHA-256-verified | Gives the hook a path that survives extension updates and does not depend on VS Code running; keeps writes out of the repository and the working tree. | Extension install dir as the run path (path changes per version ⇒ every push fails closed after an update); global `PATH` entry or `/usr/local/bin` copy (needs elevation, and is the separate installation the owner rejected); user temp dir (cleanable at any time ⇒ unpredictable blocks). |
| D16 | Per-target platform-specific `.vsix`, universal package as fallback | One binary per package keeps downloads small and turns an unavailable platform into an explicit, honest state instead of executing a mismatched binary. | Single universal package only (ships five binaries no user can run, invites arch confusion); per-platform download at runtime (network, and the owner forbade it). |
| D17 | Hook installed and refreshed by a consent-gated extension workflow | Writing a Git hook is a security-sensitive repository modification, so it must be explicit — but it must never require CLI knowledge or a second installation. | Silent auto-install on activation (unexpected repository mutation, unacceptable in untrusted workspaces); manual CLI hook install (reintroduces the separate-tool experience Q22 removed). |
| D18 | The extension never discovers an executable; the only runnable engine is the provisioned, hash-verified store copy | Discovery (`settings`, workspace `bin/`, `PATH`) would let a cloned repository nominate its own scanner and would reintroduce the path configuration Q22 removed. | Configurable `executablePath` (a bypass vector and the exact burden this decision removes); workspace/PATH lookup (repo-controlled execution). **Derived from Q22 (Q15 superseded).** |

---

## 12. Testing Strategy (architectural view)

- **Unit:** entropy math, masker, diff parser, range resolution, policy, config merge, hook state machine.
- **Fixture-driven:** golden repositories (generated by scripts) covering new branch, multi-commit, multi-ref, force push, rename, delete, binary, CRLF, large file, add-then-remove secret — each with expected findings.
- **Adversarial:** shell-metacharacter filenames/branches, `core.hooksPath` variations, modified hooks, truncated JSON, engine killed mid-scan, huge patch, Unicode paths, symlinks, `--no-verify`.
- **Contract:** Go tests validate emitted JSON against schema; TS tests validate parsing/rejection.
- **Integration (E2E):** real `git push` to a local bare remote with the hook installed, asserting push blocked/allowed and exit codes, on Windows, Linux, macOS in CI.
- **Packaged-extension:** install the real platform-specific `.vsix` into a clean VS Code profile per supported target, provision the bundled engine, run consent-gated setup, then block a secret push from an **external** terminal; plus the failure paths — corrupted bundled binary, mismatched manifest hash, missing store directory, unsupported platform, read-only store, extension upgraded while the hook is installed, and extension uninstalled while the hook is installed.
- **Package-content:** assert each target `.vsix` contains exactly one engine binary for its target (correct name and container path), the manifest hash matches that binary, no dev dependencies or source maps leak in, and no binary is fetched at install time (offline install test).

---

## 13. Threat Model Summary

Full model in `SECURITY.md`. In brief: assets are credentials in outgoing commits; adversaries are accidental exposure, malicious repository content (crafted paths/diffs) and environment tampering (hooks, PATH, config). Trust boundaries: Git → engine (untrusted diff text, untrusted paths), extension → engine (untrusted JSON), engine → filesystem (write only to git dir/config). The engine treats all repository content as hostile input: no shell, no path traversal outside the repo, no execution of repo scripts, bounded resource use.

---

## 14. Performance Budgets (Q21, approved 2026-11-30)

Approved initial budgets. They are **measured** in P14 before they are enforced, because an unmeasured budget is a wish:

| Budget | Value | Applies to |
|---|---|---|
| Typical small incremental scan | ≤1.5 s (median) | Hook-invoked scan of a 1-commit push in a repository of ordinary size |
| Normal scan workload | ≤30 s | 500 commits, 50 MB of patch text |
| Memory ceiling | ≤512 MB | Peak process memory during the 30 s workload |

**Conditions that must be defined before enforcement in CI (P14-T01):**

- Reference hardware (CPU model/class, RAM, storage type) and CI runner class recorded with every result.
- Repository definitions: file count, tracked bytes, history depth, and the exact commit/file/binary mix of each workload.
- Measurement method: median of N runs after one warm-up; whether process start-up, Git subprocess time, and report writing are included (the hook budget includes process start-up and Git's diff generation, excludes network transfer).
- Memory measurement definition per platform (Go `runtime.MemStats` peak vs OS working set), so results are comparable.
- Timeout behavior: the hook does **not** enforce a wall-clock timeout in v1; a hung engine blocks the push indefinitely (fail closed, never allow), which is a liveness risk documented in `SECURITY.md` §7 item 18. Each Git subprocess is bounded at 30 s. The extension spawn has a default 60 s timeout with kill escalation, configurable through `pushshield.scanTimeoutMs`. A hook-level timeout that still fails closed is a planned hardening item (P14-T05) and is excluded from the measured scan budget until it exists.
- Regression rule: CI fails when a benchmark exceeds the recorded baseline by more than 20% (P14-T06).

These budgets are targets to validate, not a promise: if measurement shows they cannot be met honestly, the numbers are renegotiated with the owner rather than reported as met.

---

## 15. License and Distribution

- **License: MIT** (Q14, approved). One `LICENSE` file at the repository root; the same license covers the Go engine and the VS Code extension; third-party notices are not required for a stdlib-only engine but are collected for extension dev dependencies (P13-T07).
- **The extension bundles the engine** (Q22, revised 2026-12-01). The product is: install the extension → open a Git repository → enable protection → pushes are scanned. There is no Go install, no separate CLI, no manual binary download, no executable-path configuration, and no additional runtime.
- **Packaging matrix.** One `.vsix` per target platform: `win32-x64`, `win32-arm64`, `linux-x64`, `linux-arm64`, `darwin-x64`, `darwin-arm64`. Each contains exactly one engine binary (static, `CGO_ENABLED=0`) plus the manifest with its SHA-256. A universal package (all binaries) is produced only as a fallback for self-hosted/side-loaded installs.
- **Release pipeline (P17).** Cross-compile the engine for the matrix (`-trimpath`, `CGO_ENABLED=0`, injected version/commit/date) → generate the integrity manifest from the built binaries → `vsce package --target <target>` per row of the matrix → assert each package contains exactly one engine binary for its target plus the matching manifest → install and smoke-test each packaged extension on its own OS → `vsce publish --target` per row, with SHA-256 checksums and the SBOM attached to the release. A universal `.vsix` is built from the same inputs for sideloading, never as a substitute for a missing target.

The build must be reproducible enough to trust: no timestamps in the manifest, `-trimpath` and fixed `GOFLAGS`, and a release job that rebuilds a tagged commit and compares hashes before publishing.
- **No network at runtime.** Nothing is fetched during install, activation, or scanning; the only network activity is the editor's own marketplace download, which is outside PushShield's code paths.
- Signing remains open (Q16) with a documented v1 default of SHA-256 checksums only. Because the bundled binary now executes from the user's machine, the signing decision also covers platform expectations (macOS Gatekeeper/notarization, Windows SmartScreen) rather than only release-artefact trust.
