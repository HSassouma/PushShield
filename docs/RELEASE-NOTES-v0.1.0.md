# PushShield v0.1.0 — local-first push protection

First public release. PushShield blocks accidental credential leaks before they reach a remote: a
consent-gated `pre-push` hook hands Git's ref list to a bundled Go engine, which scans exactly the
commits being pushed and blocks Critical/High findings at confidence ≥ medium with a masked report.
Everything runs locally — no network calls, no telemetry, no uploads.

> **Status of this build: unsigned.** Nothing is code-signed or notarized. Windows SmartScreen and
> macOS Gatekeeper may warn. Integrity is provided by SHA-256 checksums and per-package engine
> manifests only.

## What's in the box

| File | Target | Size class |
|---|---|---|
| `PushShield-0.1.0-win32-x64.vsix` | Windows x64 | ~1.7 MB |
| `PushShield-0.1.0-win32-arm64.vsix` | Windows arm64 | ~1.5 MB |
| `PushShield-0.1.0-linux-x64.vsix` | Linux x64 | ~1.7 MB |
| `PushShield-0.1.0-linux-arm64.vsix` | Linux arm64 | ~1.5 MB |
| `PushShield-0.1.0-darwin-x64.vsix` | macOS x64 (Intel) | ~1.7 MB |
| `PushShield-0.1.0-darwin-arm64.vsix` | macOS arm64 (Apple silicon) | ~1.6 MB |
| `PushShield-0.1.0-universal.vsix` | Sideloading fallback, six engines | ~9.6 MB |
| `SHA256SUMS` | Checksums for every package above | — |

Each package contains exactly one engine for its target; the universal package contains all six. Every
engine hash in every package matches its generated manifest (verified, see below).

## Supported platforms and what was actually executed

Runtime verification is not the same as a successful cross-compile. This table separates them.

| Target | Engine runtime | Extension UI runtime | Basis |
|---|---|---|---|
| `win32-x64` | **Verified** | **Verified** | Local Windows 11 suite + real Extension Development Host; hosted `windows-latest` CI |
| `linux-x64` | **Verified** | Not exercised | Hosted `ubuntu-latest` CI: full suite, race detector, adversarial, accuracy, fuzz, packaging |
| `darwin-arm64` | **Verified** | Not exercised | Hosted `macos-latest` (arm64) CI: full suite |
| `win32-arm64` | Not exercised | Not exercised | Cross-compiled, manifest-verified only |
| `linux-arm64` | Not exercised | Not exercised | Cross-compiled, manifest-verified only |
| `darwin-x64` | Not exercised | Not exercised | Cross-compiled, manifest-verified only |

The extension UI (findings tree, diagnostics, consent flow, provisioning, recovery) has runtime
evidence on Windows x64 only. No Marketplace installation has been tested on a clean machine.

## Verification evidence

CI runs on GitHub-hosted runners, latest passing run on the release commit:

- Push run: <https://github.com/HSassouma/PushShield/actions/runs/47128532987>
- `workflow_dispatch` run (includes performance workloads):
  <https://github.com/HSassouma/PushShield/actions/runs/47313647531>

Jobs passing: three-OS engine matrix (gofmt, vet, unit, integration, real-push E2E), race detector
(`go test -race ./...`, Linux), adversarial suite, 77-case labeled accuracy corpus, five fuzz targets,
extension type-check + 17 unit tests + six-engine manifest verification, seven-package
packaging/checksum verification, and the performance workloads.

Detection accuracy on the committed synthetic corpus: **TP=39 FN=0 FP=1 TN=37 — precision 97.5%,
recall 100%, FPR 2.6%**. The single false positive is a low/low-severity placeholder and does not block.
This is a 77-case synthetic corpus, not evidence of real-world completeness.

Performance, hosted `linux/amd64` (shared runner): 62.5 MB across 500 commits in 1.97 s p50
(31.8 MB/s), 4 Git subprocesses, 501 MB allocated; small incremental CLI scan p50 7.7 ms in-process,
20 ms end-to-end (1.5 s budget). Local Windows figures are in `docs/VALIDATION-2026-12-03.md` §4.
Hosted runners are shared hardware; treat these as order-of-magnitude, not benchmarks.

## Install (sideload)

```sh
code --install-extension PushShield-0.1.0-win32-x64.vsix   # use your platform's file
```

Open a Git repository, let the extension provision and SHA-256-verify its bundled engine, then accept
**Enable protection** once to install the managed `pre-push` hook. Any existing hook is preserved.
This build is not on the Marketplace, so no `--install-extension pushshield.pushshield` yet.

## Verify the download

```sh
sha256sum -c SHA256SUMS
# optional: confirm the engine inside a package matches its manifest
unzip -p PushShield-0.1.0-linux-x64.vsix extension/engine/manifest.json
```

Repository: <https://github.com/HSassouma/PushShield> · License: MIT

## Known limitations (read before relying on it)

1. **Unsigned.** No Authenticode, Developer ID, notarization, or GPG signature. SmartScreen/Gatekeeper
   may warn on first run. Checksums prove the download was not corrupted in transit; they do not
   authenticate the publisher. See `docs/RELEASE-SIGNING.md`.
2. **`git push --no-verify` bypasses the hook.** Local hooks are a guardrail, never a server-side
   control. There is a test asserting this limitation.
3. **No wall-clock scan timeout in the hook.** If the engine hangs, the push waits (fail-closed: never
   allowed) until you interrupt it. The VS Code client has a 60 s timeout; the hook does not.
4. **Scope is the current push range**, not full history. Already-pushed secrets are not found.
5. **Binary content, Git LFS payloads and submodule contents are not decoded.** Credential-container
   extensions (`.p12`, `.pfx`, `.jks`, `.kdbx`, `.ppk`, …) are treated as unscanned and block by
   default; an ordinary image does not.
6. **A cloned repository cannot weaken policy** — repository config may only tighten it. Relaxations
   require your own user-level configuration.
7. **Extension UI evidence is Windows-only**, and three of the six build targets have never been
   executed. If you run `win32-arm64`, `linux-arm64` or `darwin-x64`, you are the first.
8. **Accuracy is measured on a small synthetic corpus.** Recall 100% on 39 positives says nothing
   about unseen real-world secrets.
9. **Same-user tampering with the provisioned engine store is an accepted residual risk**; the manifest
   protects against corruption and packaging errors, not a malicious replacement of the package.

## Not yet done

- No Marketplace publication (publisher registration and Trusted Publishing policy are owner steps).
- No code signing or notarization.
- No clean-machine Marketplace install test.
- No tag or GitHub Release prior to this one; `v0.1.0` is the first.
