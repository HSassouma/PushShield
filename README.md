# PushShield

**Local-first Git security — blocks accidental credential leaks before they reach a remote.**

> **Status: implemented; engine runtime-verified on Windows x64, Linux x64 and macOS arm64; extension UI runtime-verified on Windows x64 only.** The Go engine, Git hook lifecycle, JSON contract, and VS Code extension exist and are tested. Local evidence (Windows 11, Go 1.27.4, Git 2.55.0): unit/integration tests, real-push E2E, the adversarial suite, five fuzz campaigns, a 77-case labeled accuracy corpus (100% recall, 2.6% FPR), and the extension inside a real VS Code Extension Development Host (activation, provisioning, SHA-256 verification, consent-gated hook install/removal, diagnostics, navigation, missing and corrupt engine paths). Hosted GitHub Actions evidence (`ubuntu-latest` x64, `macos-latest` arm64, `windows-latest` x64): the full engine suite on all three, plus the race detector, adversarial suite, accuracy gates, five fuzz targets, extension unit tests, packaging/checksums and the performance workloads — see `docs/VALIDATION-2026-12-03.md` §13 for run URLs. `win32-arm64`, `linux-arm64` and `darwin-x64` are compilation-verified only. Packaging produces seven `.vsix` files whose manifest hashes match their bundled binaries. No Marketplace release has been published and no artifact is code-signed. See `AUDIT.md` §10–§11 for evidence and remaining limitations.

---

## What PushShield does

PushShield sits between your working repository and `git push`:

1. You install the extension once. It provisions its own bundled Go engine — no separate CLI, no Go toolchain, no download.
2. After a one-time, consent-gated setup it installs a managed `pre-push` hook, which hands Git's ref list to that engine.
3. The engine resolves **exactly the commits being pushed** — not the working tree, not the full history — and extracts their added lines.
4. A modular detection engine applies pattern rules, entropy analysis, and context analysis, then classifies each finding by severity and confidence.
5. Critical/High findings at confidence ≥ medium block the push, with a masked report: file, line, rule, and remediation.
6. The same extension renders that JSON report and navigates to findings. It contains **no detection logic**: all scanning and enforcement stay in Go, which stays a standalone executable internally even though it is shipped and provisioned by the extension.

Everything runs locally. No network calls, no telemetry, no uploads, no servers, no database.

## What it will not do

- It does not rewrite history, delete files, or rotate credentials. It reports; you remediate.
- It does not scan already-pushed history outside the current push range.
- It does not decode binary content, Git LFS payloads, or submodule contents (documented limitations). Binary credential containers (`.p12`, `.pfx`, `.jks`, `.kdbx`, `.ppk`, …) are treated as unscanned, so the default policy blocks a push that adds one.
- It cannot stop `git push --no-verify` — local hooks are a guardrail, not a server-side control.
- It has no wall-clock scan timeout in the hook in v1. If the engine hangs, the push waits (fail-closed, never allowed) until you interrupt it; documented in `SECURITY.md` §7 item 18.
- It cannot be weakened by a repository you cloned: repository configuration may only *tighten* policy, while relaxations require your own user-level configuration.

See `SECURITY.md` §7 for the full, honest limitations list.

## Documentation map

| Document | Purpose |
|---|---|
| `ARCHITECTURE.md` | System design, module responsibilities, push-range algorithm, key decisions |
| `SECURITY.md` | Threat model, masking rules, severity criteria, fail-closed semantics, limitations |
| `docs/JSON-CONTRACT.md` | The engine ↔ extension contract: envelopes, fields, error codes, exit codes |
| `ROADMAP.md` | Phased plan with objectives, gates, and risk register |
| `TASKS.md` | **Live task board** — phases, task IDs, statuses, dependencies, acceptance criteria |
| `docs/OPEN-QUESTIONS.md` | Decisions required from the project owner |
| `docs/DETECTION-ACCURACY.md` | Labeled corpus, methodology and measured precision/recall/FPR |
| `docs/VALIDATION-2026-12-03.md` | Full evidence log: accuracy, adversarial, fuzz, performance, Extension Host, CI |
| `docs/RELEASE-SIGNING.md` | Windows/macOS/Linux signing requirements and current unsigned status |
| `docs/GITHUB-RELEASE-CHECKLIST.md` | Exact manual steps for the first public release |
| `CHANGELOG.md` | Meaningful changes |

## Install (packaged build)

1. Install a platform-specific PushShield package for Windows, Linux, or macOS on x64/arm64. Built packages are in `dist/release/` (`vsce install` a `.vsix`); Marketplace publishing has not happened yet.
2. Open a Git repository in VS Code; the extension provisions its bundled engine and verifies it.
3. Choose **Enable protection** once, when the extension asks. That step installs the `pre-push` hook and preserves any hook you already have.

From then on, pushes are scanned — from the VS Code terminal, an external terminal, or any client that runs Git hooks — with or without VS Code open. No Go install, no separate PushShield CLI, no executable path to configure, no network access needed for scanning.

The engine keeps a normal CLI surface for the extension to drive and for maintainers to test. It is not a user-facing installation step:

```sh
# Commands the extension invokes (engine CLI; not a separate install)
# Install the pre-push hook in the current repository
pushshield install-hook

# Scan what the next push would send
pushshield scan

# Machine-readable report
pushshield scan --json

# Inspect without scanning
pushshield scan --show-scope

# Hook health
pushshield hook status

# Configuration
pushshield config list
pushshield config set policy.minConfidence high

# Remove only the PushShield-managed hook
pushshield uninstall-hook
```

Exit codes are part of the contract: `0` allow, `1` blocking findings, `2` usage, `3` config, `4` Git/repository, `5` incomplete scan, `6` hook conflict, `10` internal. In hook context, anything other than `0` blocks the push.

## Repository layout

```
cmd/pushshield/            engine entrypoint
internal/                  cli, gitx, pushscope, diffscan, rules, entropy, config, policy, report, hook, logging
vscode-extension/          TypeScript orchestration + UI, bundled engine per target
docs/                      contract and open questions
scripts/                   build, test, lint, cross-compile, manifest, packaging
.github/workflows/         ci.yml (verified on hosted runners) + publish-marketplace.yml (OIDC, not yet run)
```

## Development prerequisites

These are **contributor** requirements only — a user of PushShield installs the extension and nothing else. Verified on the development machine:

| Tool | Version |
|---|---|
| Go | 1.27.4 |
| Node.js | 24.20.0 |
| npm | 11.19.0 |
| Git | 2.55.0 |

Target platforms: Windows, Linux, macOS. The engine targets the Go standard library only; the extension targets `@types/vscode` plus test tooling. All six engine targets cross-compile; runtime verification so far is Windows x64 only.

Accuracy and performance checks are reproducible: `go test ./internal/corpus -run TestDetectionAccuracy -v` and `PUSHSHIELD_PERF=1 go test ./internal/perf -v` (the latter generates a 500-commit / ~62 MB workload and takes a few minutes).

Day-to-day commands: `./scripts/build.sh`, `./scripts/test.sh`, `./scripts/lint.sh` (POSIX sh, works in Git Bash on Windows). Packaging: `./scripts/package-vsix.sh`. Running the extension from source needs the bundled engines first: `./scripts/cross.sh` writes the per-target binaries and regenerates `vscode-extension/engine/manifest.json` (both are ignored, never committed).

## Contributing

Work follows `TASKS.md`: read it, pick the next task whose dependencies are satisfied, implement only that scope, test it, then update the board with evidence. A task is complete only when its acceptance criteria are demonstrated — not when code is written. Security-relevant changes must pass the checklist in `SECURITY.md` §8.

## License

MIT — see `docs/OPEN-QUESTIONS.md` Q14 (approved 2026-11-30). The `LICENSE` file is added in P1-T01.
