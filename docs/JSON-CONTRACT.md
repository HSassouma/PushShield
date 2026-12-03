# PushShield JSON Contract v1

Status: **approved v1** (owner approval 2026-11-30; decisions in `docs/OPEN-QUESTIONS.md`)
Applies to: `pushshield` engine ≥ 0.1.0 and the VS Code extension
Transport: process exit code + a single JSON document on **stdout**

---

## 0. Principles

1. **stdout is reserved for the JSON document** in `--json` mode. Human-readable output and diagnostics go to stderr.
2. Exactly one JSON document per invocation, UTF-8, no BOM, no trailing garbage. It is always emitted in `--json` mode, including on error.
3. `schemaVersion` changes only on breaking changes. `engineVersion` changes freely.
4. Secrets are never present in any field. Only `maskedPreview`.
5. Fields may be added in minor contract revisions; consumers must ignore unknown fields. Consumers must reject an unknown **major** `schemaVersion` with a clear message.
6. The extension validates the payload at runtime before rendering (types, required fields, enum values). Invalid documents are treated as engine failure.

---

## 1. Envelope (all commands)

```jsonc
{
  "schemaVersion": "1.0",            // string, required, "MAJOR.MINOR"
  "tool": "pushshield",              // string, required, constant
  "engineVersion": "0.1.0",          // string, required, semver
  "command": "scan",                 // enum: scan | version | install-hook | uninstall-hook | config
  "result": "blocked",               // enum: allowed | blocked | error
  "generatedAt": "2026-11-30T12:00:00Z", // RFC3339 UTC, required
  "durationMs": 84,                  // integer, required
  "error": null,                     // ErrorObject | null, required (null unless result=error)

  "repository": {},                  // RepositoryObject, scan only
  "scan": {},                        // ScanObject, scan only
  "findings": [],                    // FindingObject[], scan only (also [] when clean)
  "summary": {},                     // SummaryObject, scan only
  "policy": {},                      // PolicyObject, scan only
  "warnings": [],                    // WarningObject[], optional
  "suppressedCount": 0,              // integer, scan only
  "hook": {},                        // HookObject, install-hook/uninstall-hook only
  "build": {}                        // BuildObject, version only
}
```

`result` semantics:

| Value | Meaning | Typical exit |
|---|---|---|
| `allowed` | Command completed; no blocking findings (or a non-scan command succeeded). | 0 |
| `blocked` | Scan completed **or was incomplete under fail-closed policy**, and the push must not proceed. | 1 |
| `error` | Command could not complete (usage, config, Git, internal). | 2–5 |

---

## 2. `scan` objects

### 2.1 RepositoryObject

```jsonc
{
  "root": "C:/dev/app",          // absolute path, required
  "gitDir": "C:/dev/app/.git",   // absolute path, required (worktree-aware)
  "remote": "origin",            // string|null, hook/CLI context
  "branch": "feature/login",     // string|null, current branch if known
  "head": "5f2c1a9…"             // full SHA|null
}
```

### 2.2 ScanObject

```jsonc
{
  "mode": "hook",                 // enum: hook | cli
  "strategy": "range",            // enum: range | unreachable-from-remote | mixed
  "refs": [
    {
      "localRef": "refs/heads/feature/login",
      "localOid": "5f2c1a9e…",     // full 40/64-char SHA, or "0000…" for deletion
      "remoteRef": "refs/heads/feature/login",
      "remoteOid": "a1b2c3d4…",
      "type": "update",            // enum: create | update | delete | unknown
      "commitsResolved": 3
    }
  ],
  "commits": [
    {
      "sha": "5f2c1a9e…",
      "shortSha": "5f2c1a9",
      "date": "2026-11-29T18:04:11Z",
      "filesChanged": 2,
      "addedLines": 37
    }
  ],
  "commitsScanned": 3,
  "filesInspected": 5,
  "addedLinesInspected": 112,
  "patchBytes": 18432,
  "limits": {
    "maxCommits": 500,
    "maxPatchBytes": 209715200,
    "maxFileBytes": 2097152,
    "maxLineBytes": 65536
  },
  "truncated": false,             // true if any limit was hit
  "incomplete": false             // true if a trustworthy scan was not possible
}
```

`incomplete=true` forces `result=blocked` when `policy.failClosed` is true, even with zero findings.

**Tag pushes (Q6).** Tags are scanned through the same path as branches, so a tag push appears in `scan.refs` with a `refs/tags/…` `localRef`. `type` describes the ref change (create/update/delete), not the object kind — the `localRef` prefix is what identifies a tag. Annotated tags are resolved to their commit before scope resolution; a tag whose commits are all already reachable from the remote yields `commitsResolved: 0` and an `allowed` result.

### 2.3 FindingObject

```jsonc
{
  "id": "f3a91c02b7d4",           // 12-char lowercase hex, deterministic
  "ruleId": "aws-access-key-id",  // string, required
  "detector": "pattern",          // enum: pattern | entropy | pattern+context
  "category": "cloud-credentials",// enum: cloud-credentials | api-key | private-key |
                                  //       database-credential | token | jwt | webhook | password | other
  "severity": "critical",         // enum: critical | high | medium | low
  "confidence": "high",           // enum: certain | high | medium | low
  "description": "AWS access key ID detected in an added line.", // short, no secret, required
  "file": "config/aws.env",       // repo-relative POSIX path, required
  "line": 12,                     // 1-based, required
  "column": 15,                   // 1-based, required
  "endLine": 12,                  // optional
  "endColumn": 35,                // optional
  "commit": "5f2c1a9e…",          // full SHA of the introducing commit, required
  "maskedPreview": "AKIA…7Q2F",   // string|null, required; null if preview disabled
  "remediation": "Remove the key from the commit, rotate it in AWS IAM, and purge it from history before pushing.",
  "suppressed": false,            // boolean, required
  "suppressionReason": null       // string|null
}
```

Rules:

- One finding per (rule, commit, file, line, match). The same secret added in two commits yields two findings, because both commits must be remediated.
- `id = first12(sha256(ruleId|file|line|commit|normalizedValue))`. Stable across runs; the raw value is not derivable in practice.
- `file` always uses `/` separators; it never starts with `/` or contains `..`.
- `maskedPreview` obeys the masking rules in `SECURITY.md` §3.
- `remediation` is rule-specific static guidance (rotate + remove + purge), never a command that executes automatically.

### 2.4 SummaryObject

```jsonc
{
  "critical": 1, "high": 0, "medium": 2, "low": 0,
  "total": 3,
  "blocking": 1
}
```

### 2.5 PolicyObject

```jsonc
{
  "blockSeverities": ["critical", "high"],
  "minConfidence": "medium",
  "failClosed": true,
  "blocked": true,
  "blockReason": "critical findings present",   // string|null
  "configSources": ["defaults", "user:config.json", "repo:.pushshield.json"],
  "relaxations": [                              // optional; every applied weakening
    { "key": "policy.failClosed", "from": true, "to": false, "source": "user" }
  ]
}
```

The effective policy is always echoed, so a user can see why a push was blocked even if the reason is configuration.

Rules for `policy`:

- **Repository config may only tighten.** A repository file may add blocking severities, raise `minConfidence`, or reduce limits; it may never remove a blocking severity, lower `minConfidence`, or set `failClosed: false` (Q4). Attempts are ignored and surface in `warnings` with code `repo-relaxation-rejected`.
- `failClosed` may be set to `false` **only** by user-level configuration (Q3); its `source` must never be attributable to the repository.
- `relaxations` lists every protection actually weakened in this invocation, with the layer that did it. An absent or empty list means "nothing was relaxed" — the report is then self-explanatory without extra tooling. A relaxation whose `source` is `repo` must never appear; if one does, it is an engine bug.
- `configSources` names every layer that contributed, using `defaults`, `user`, or `repo:` prefixes with the file path relative to the repository for repo entries.

### 2.6 WarningObject

```jsonc
{
  "code": "binary-skipped",       // stable enum-ish code
  "message": "Skipped binary file; not scanned.",
  "file": "assets/logo.png",      // optional
  "commit": "5f2c1a9e…"           // optional
}
```

Warnings never carry secret material. They are informational and do not block unless escalated by policy (`strictLargeFiles`).

Current warning codes: `binary-skipped`, `binary-credential-container` (a binary key container was added and could not be scanned; it sets `scan.unscannedContent`), `line-too-long`, `file-too-large`, `patch-too-large`, `block-window-too-large`, `commit-limit`, `invalid-path`, `commit-stream-mismatch`, `suppression-refused`, `repo-relaxation-rejected`, `scope-only`, and `scope-warning`.

---

## 3. `version`

```jsonc
{
  "schemaVersion": "1.0",
  "tool": "pushshield",
  "engineVersion": "0.1.0",
  "command": "version",
  "result": "allowed",
  "generatedAt": "2026-11-30T12:00:00Z",
  "durationMs": 1,
  "error": null,
  "build": {
    "commit": "abc1234",
    "date": "2026-11-30T10:00:00Z",
    "goVersion": "go1.27.4",
    "platform": "windows/amd64"
  }
}
```

---

## 4. `install-hook` / `uninstall-hook`

```jsonc
{
  "schemaVersion": "1.0",
  "tool": "pushshield",
  "engineVersion": "0.1.0",
  "command": "install-hook",
  "result": "allowed",
  "generatedAt": "2026-11-30T12:00:00Z",
  "durationMs": 4,
  "error": null,
  "hook": {
    "path": "C:/dev/app/.git/hooks/pre-push",
    "state": "installed",              // enum: installed | updated | unchanged | removed | not-installed
    "managed": true,
    "chainedHook": "pre-push.pushshield-chained", // string|null
    "previousHookDetected": true,
    "hooksPathSource": "default",      // enum: default | core.hooksPath | worktree
    "warnings": ["Existing pre-push hook was preserved and chained."]
  }
}
```

Conflict cases return `result: "error"` with `error.code` and a `hook` block describing the conflict; they never partially install.

---

## 5. ErrorObject

```jsonc
{
  "code": "E_HOOK_CONFLICT",
  "message": "An existing pre-push hook was found and could not be chained safely.",
  "details": "Use --force after reviewing .git/hooks/pre-push."   // string|null, never secret-bearing
}
```

| Code | Exit | Meaning |
|---|---|---|
| `E_USAGE` | 2 | Invalid arguments/flags. |
| `E_CONFIG_INVALID` | 3 | Config parse/schema error; includes key path. |
| `E_GIT_NOT_FOUND` | 4 | Git executable unavailable. |
| `E_NOT_A_REPO` | 4 | Not inside a Git repository. |
| `E_GIT_COMMAND_FAILED` | 4 | A Git subprocess failed; includes sanitized args + exit code. |
| `E_SCAN_INCOMPLETE` | 5 | Limits or unreadable data prevented a trustworthy scan. |
| `E_HOOK_CONFLICT` | 6 | Hook directory conflict (existing unmanaged hook, tampered managed hook). |
| `E_HOOK_UNSAFE_PATH` | 6 | `core.hooksPath` resolves outside the repository without explicit opt-in. |
| `E_INTERNAL` | 10 | Unexpected internal failure (panic recovered). |

**Exit-code contract**

| Exit | Meaning | Hook action |
|---|---|---|
| 0 | Success / allowed | Allow push |
| 1 | Blocking findings (or fail-closed block) | Block push |
| 2 | Usage error | Block push |
| 3 | Config error | Block push |
| 4 | Git/repository error | Block push |
| 5 | Incomplete scan | Block push |
| 6 | Hook management conflict | Block push (for install commands: no change made) |
| 10 | Internal error | Block push |

Anything not listed — including a signal, a missing executable, or an engine that never returns (there is no hook wall-clock timeout in v1) — is a block. The hook treats only `0` as allow.

---

## 6. Hook → Engine input

The hook does not send JSON. It forwards Git's stdin exactly as Git provided it, and passes context as arguments:

```
pushshield scan --hook --remote=<name> --url=<url> --json --report-file=<git-dir>/pushshield/last-report.json
```

Git stdin line format (documented by `githooks(5)`):

```
<local ref> SP <local sha> SP <remote ref> SP <remote sha> LF
```

- Empty stdin (e.g. `git push` with nothing to push) → scan exits 0 with an empty, `allowed` report.
- Malformed lines → exit 2 (`E_USAGE`), which the hook treats as a block.
- The engine also accepts the same lines from `--stdin-file=<path>` for testing, and from a normal `git push`-less CLI invocation where it derives scope from the current branch's upstream.

### 6.1 Report file

`--report-file` writes the identical JSON document atomically (temp file in the same directory + rename, mode 0600) to `<git-dir>/pushshield/last-report.json`. The extension reads this file for blocked-push reports. The path is always inside the git directory, never the working tree.

---

## 7. Extension-side failure mapping

| Condition | Extension behavior |
|---|---|
| Bundled engine absent for this platform, or provisioning/verification failed | Notification naming the platform, the reason (missing target, hash mismatch, read-only store), and the store path; actions "Reinstall extension" / "Show output"; status `Scanner unavailable`; **no hook is installed or refreshed**. |
| Provisioned engine missing at scan time (store deleted, quarantined by antivirus) | Spawn failure → `Scanner unavailable` with the remedy (reinstall/update the extension); the blocked push is reported by the hook's fail-closed message, not by the extension. |
| Spawn error | Error notification; log sanitized stderr; status `Error`. |
| Spawn timeout (extension, default 60 s; `pushshield.scanTimeoutMs`) | Kill process tree; message "Scan timed out"; offer retry. |
| Exit ≠ 0 with valid JSON | Render findings/error from JSON; never guess. |
| Exit ≠ 0 without valid JSON | "Scanner failed (exit N)" with output-channel link; no findings shown. |
| Unknown major `schemaVersion` | "Extension/engine version mismatch" with both versions; no rendering. |
| Invalid field types/enums | Validation error; drop the report; log code path only. |

### 7.1 Engine resolution (informative)

The extension does not discover an engine. The binary is shipped in the package (one target per platform-specific `.vsix`), provisioned into a versioned engine store, and executed from the SHA-256-verified store path — never from a setting, the workspace, or `PATH`, and never downloaded. There is no `executablePath` setting to document or support.

Consequences for consumers of this contract:

- `engineVersion` and `build` identify the engine actually executed; the extension refuses a store directory belonging to a different extension version rather than running it.
- Provisioning failures are extension-side states, not engine errors, so they do not produce this JSON envelope; they appear as `Scanner unavailable` with a message.
- The engine receives no arguments derived from repository content, so the hook/CLI invocation in §6 remains the only input surface.

---

## 8. Example: blocked scan

```json
{
  "schemaVersion": "1.0",
  "tool": "pushshield",
  "engineVersion": "0.1.0",
  "command": "scan",
  "result": "blocked",
  "generatedAt": "2026-11-30T12:00:00Z",
  "durationMs": 128,
  "error": null,
  "repository": {
    "root": "C:/dev/app",
    "gitDir": "C:/dev/app/.git",
    "remote": "origin",
    "branch": "feature/login",
    "head": "5f2c1a9e8b7d6c5f4e3d2c1b0a9f8e7d6c5b4a39"
  },
  "scan": {
    "mode": "hook",
    "strategy": "range",
    "refs": [
      {
        "localRef": "refs/heads/feature/login",
        "localOid": "5f2c1a9e8b7d6c5f4e3d2c1b0a9f8e7d6c5b4a39",
        "remoteRef": "refs/heads/feature/login",
        "remoteOid": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
        "type": "update",
        "commitsResolved": 1
      }
    ],
    "commits": [
      {
        "sha": "5f2c1a9e8b7d6c5f4e3d2c1b0a9f8e7d6c5b4a39",
        "shortSha": "5f2c1a9",
        "date": "2026-11-29T18:04:11Z",
        "filesChanged": 1,
        "addedLines": 4
      }
    ],
    "commitsScanned": 1,
    "filesInspected": 1,
    "addedLinesInspected": 4,
    "patchBytes": 312,
    "limits": { "maxCommits": 500, "maxPatchBytes": 209715200, "maxFileBytes": 2097152, "maxLineBytes": 65536 },
    "truncated": false,
    "incomplete": false
  },
  "findings": [
    {
      "id": "f3a91c02b7d4",
      "ruleId": "aws-access-key-id",
      "detector": "pattern",
      "category": "cloud-credentials",
      "severity": "critical",
      "confidence": "high",
      "description": "AWS access key ID added in this commit.",
      "file": "deploy/aws.env",
      "line": 3,
      "column": 23,
      "commit": "5f2c1a9e8b7d6c5f4e3d2c1b0a9f8e7d6c5b4a39",
      "maskedPreview": "AKIA…7Q2F",
      "remediation": "Remove the credential from the commit, rotate the key in AWS IAM, and purge it from history before pushing.",
      "suppressed": false,
      "suppressionReason": null
    }
  ],
  "summary": { "critical": 1, "high": 0, "medium": 0, "low": 0, "total": 1, "blocking": 1 },
  "policy": {
    "blockSeverities": ["critical", "high"],
    "minConfidence": "medium",
    "failClosed": true,
    "blocked": true,
    "blockReason": "critical findings present",
    "configSources": ["defaults"]
  },
  "warnings": [],
  "suppressedCount": 0
}
```

---

## 9. Compatibility Checklist

- [ ] Adding a field does not bump `schemaVersion` (this is how `policy.relaxations` was added).
- [ ] A relaxation of `failClosed` or a blocking threshold can never be attributed to repository configuration; changing that rule requires a `schemaVersion` major bump and an owner decision.
- [ ] Removing/renaming a field, or changing an enum value, requires `schemaVersion` major bump.
- [ ] Every enum value is documented here before implementation lands.
- [ ] The Go struct tags and the TypeScript types are generated/validated against this document in CI (contract tests).
