# First public GitHub release — checklist

Status: **steps 0–2 are complete.** The implementation is committed and pushed, and CI has passed on
hosted runners (see `docs/VALIDATION-2026-12-03.md` §13).

| Item | State |
|---|---|
| Repository | <https://github.com/HSassouma/PushShield> — **public** |
| Commits | `2f4f800` (0.1.0), `0894659`, `e263d54`, `ee9a9db`, `d297160`, `1538d46` (tagged) |
| CI | run 47326414709 on the tagged commit: all 14 jobs pass |
| Tag / Release | **`v0.1.0` published** — <https://github.com/HSassouma/PushShield/releases/tag/v0.1.0> (7 VSIX + `SHA256SUMS`) |
| Marketplace | **nothing published**; no publisher registered from this session |
| Signing | **unsigned**; checksums only |

Scope note: commits, the remote, pushes, the visibility change, and the tag/Release were authorized
and performed with the owner's explicit confirmation. **Marketplace publication is the one remaining
gated action** and has not been attempted.

## 0. Preconditions

- [ ] Windows x64 runtime evidence is the only runtime evidence: `go test ./...`, real-push E2E, the
      adversarial suite, five fuzz campaigns, the 77-case corpus, and both real Extension Development
      Host runs. Linux/macOS are cross-compiled only, and the race detector has not run (no cgo
      compiler here). Do not claim otherwise in release notes.
- [ ] Seven VSIX packages exist in `dist/release/`, and `sha256sum -c SHA256SUMS` passes.
- [ ] Every bundled engine hash matches its per-package manifest (verified).
- [ ] No credentials, private keys, `.env` files, local binaries, or temp files are present in what
      would be committed (`git status --ignored --short`, `git check-ignore -v`).
- [ ] Decide: publish **unsigned** now, or complete signing first (`docs/RELEASE-SIGNING.md`). Do not
      describe an unsigned build as signed or notarized.

## 1. Create the first commit and the GitHub repository — DONE

Performed 2026-12-03. 92 tracked files; `.freebuff/`, `bin/`, `dist/`, `tmp/`, `node_modules/`,
`*.exe`, `*.vsix`, the per-target engine binaries and the generated `engine/manifest.json` are
ignored and remain uncommitted.

```sh
git commit -m "PushShield 0.1.0: local-first push protection"   # 2f4f800
git remote add origin https://github.com/HSassouma/PushShield.git
git push -u origin main
```

- [x] No blocking finding; no `--no-verify` used for any release commit.
- [x] No Actions secrets, deploy keys, or personal data in the repository. No secrets are stored in
      the workflows; publishing is designed around OIDC (step 5) rather than a PAT.

Regenerate the engine manifest with `./scripts/cross.sh` when running from source.

## 2. Verify the first CI run — DONE

The workflow is `.github/workflows/ci.yml`. Observed results:

| Job | What it proves | Hosted result |
|---|---|---|
| `Engine (ubuntu-latest)` | gofmt, vet, unit/integration tests, real-push E2E | pass |
| `Engine (macos-latest)` | same, on arm64 | pass |
| `Engine (windows-latest)` | same, on x64 | pass |
| `Race detector` | `go test -race ./...` on Ubuntu with cgo | pass |
| `Adversarial suite` | hostile input, exit matrix, concurrency, leaks, binary containers | pass |
| `Detection accuracy` | 77-case corpus with the 95%/5% gates | pass |
| `Fuzz smoke` (5) | 20 s per target, no crashes | pass |
| `Extension unit tests and engines` | type-check, Node tests, six engines, manifest | pass |
| `Packaging and checksums` | seven VSIX, `SHA256SUMS`, per-package engine hashes | pass |
| `Performance workloads` | `workflow_dispatch` only | pass (run 47313647531) |

Final runs: <https://github.com/HSassouma/PushShield/actions/runs/47128532987> (push) and
<https://github.com/HSassouma/PushShield/actions/runs/47313647531> (`workflow_dispatch`, includes
performance).

- [x] Every failing log was read and reproduced; both failures were real cross-platform defects, fixed
      in source (`0894659`, `e263d54`) — no test was weakened. Details in
      `docs/VALIDATION-2026-12-03.md` §13.2.
- [x] Platforms marked verified only where a hosted matrix leg actually ran: `linux/amd64`,
      `darwin/arm64`, `windows/amd64`.
- [x] Run URLs, dates and per-job results recorded in `docs/VALIDATION-2026-12-03.md` §13.
- [x] `win32-arm64`, `linux-arm64` and `darwin-x64` are **not** claimed verified — no runner of those
      architectures exists in the matrix.
- [x] The Extension Development Host test is desktop-only, not part of CI, and remains a local
      Windows result.

## 3. Tag and draft the release

After CI is green (or after recording exactly which legs did not run):

```sh
git tag -a v0.1.0 -m "PushShield 0.1.0"
git push origin v0.1.0
```

Published 2026-12-04 on commit `1538d46` with all eight assets:

- [x] `PushShield-0.1.0-win32-x64.vsix`
- [x] `PushShield-0.1.0-win32-arm64.vsix`
- [x] `PushShield-0.1.0-linux-x64.vsix`
- [x] `PushShield-0.1.0-linux-arm64.vsix`
- [x] `PushShield-0.1.0-darwin-x64.vsix`
- [x] `PushShield-0.1.0-darwin-arm64.vsix`
- [x] `PushShield-0.1.0-universal.vsix`
- [x] `SHA256SUMS`
- [x] `win32-x64` and `linux-x64` re-downloaded anonymously from the release and checked against
      `SHA256SUMS`; both match, and the digest equals the locally built package.

Prepared notes: `docs/RELEASE-NOTES-v0.1.0.md`.

Release notes must state:

- Engine runtime-verified on Windows x64, Linux x64 and macOS arm64; `win32-arm64`, `linux-arm64`
  and `darwin-x64` are build-only; the extension UI is Windows x64-only.
- The build is unsigned unless signing was completed; SmartScreen/Gatekeeper may warn.
- The hook has no wall-clock timeout: a hung engine blocks the push indefinitely (fail-closed).
- `git push --no-verify` bypasses local enforcement by design.
- Binary/LFS/submodule contents are not scanned; binary credential containers block as unscanned.
- No Marketplace release exists until step 5 completes.
- Verification commands: `sha256sum -c SHA256SUMS` and the Windows/macOS signing checks in
  `docs/RELEASE-SIGNING.md` when signed.

## 4. Sign the artifacts (recommended before public announcement)

Follow `docs/RELEASE-SIGNING.md`. At minimum:

- [ ] Windows engine and package signed with Authenticode and timestamped; `signtool verify` passes.
- [ ] macOS engine signed with Developer ID + hardened runtime, notarized and stapled;
      `spctl --assess` passes.
- [ ] Linux `SHA256SUMS` signed with the release GPG key; fingerprint published.
- [ ] Manifests regenerated **after** signing and every package re-verified.
- [ ] If signing is not done, keep the assets labeled "unsigned" and expect OS warnings. Never claim
      "signed", "notarized", or "verified by Apple/Microsoft".

## 5. Publish to the VS Code Marketplace (only with explicit owner authorization)

Use **Trusted Publishing (OIDC)**. Azure DevOps global PATs were retired on 2026-12-01, so storing a
`VSCE_PAT` is no longer the supported path; no token belongs in this repository, CI secrets, or logs.

Already in place:

- [x] `publisher` is `PushShield` in `vscode-extension/package.json`.
- [x] `repository`, `bugs`, `homepage`, `license`, `README.md`, `CHANGELOG.md` and `LICENSE` are all
      present and included in the package.
- [x] `.github/workflows/publish.yml`: manual-only (`workflow_dispatch`), `confirm_publish` defaults
      to false, `id-token: write` only on the publish job, no GitHub environment, no stored
      credential. It rebuilds and verifies all seven packages, then publishes the six
      platform-specific VSIXs with one `vsce publish --oidc --skip-duplicate --packagePath <file>`
      per platform (`--target` is rejected together with `--packagePath`). The universal package is
      never published. Full detail: `docs/MARKETPLACE-TRUSTED-PUBLISHING.md`.
- [x] Icon: `vscode-extension/icon.png` (128×128 PNG) is referenced by `icon` in `package.json`,
      copied by the packaging script, bundled in all seven packages, and referenced from each
      `extension.vsixmanifest` (`Icon>extension/icon.png`).

Owner actions:

- [ ] Confirm the `PushShield` publisher exists at <https://marketplace.visualstudio.com/manage>.
- [ ] Publisher page → **Trusted Publishing** → **Create** with: repository owner `HSassouma`,
      repository `PushShield`, workflow `publish.yml`, environment **empty**. The policy is bound to
      these exact strings, so do not rename the workflow file, and do not add a GitHub environment
      without updating the policy to match.
- [ ] Run **Actions → Publish to VS Code Marketplace → Run workflow** with `version: 0.1.0` and
      `confirm_publish` unchecked first. The version must equal `package.json`; the workflow builds
      and verifies the packages from the selected ref.
- [ ] Re-run the same workflow with `confirm_publish` checked only after the dry run is green and the
      publication is explicitly authorized.

Manual equivalent, if the workflow cannot be used (requires `@vscode/vsce` ≥ 4.1.0, Node ≥ 22, and a
GitHub Actions OIDC context):

```sh
npx --yes @vscode/vsce@4.1.1 publish --oidc --skip-duplicate \
  --packagePath dist/release/PushShield-0.1.0-win32-x64.vsix
# …repeat for win32-arm64, linux-x64, linux-arm64, darwin-x64, darwin-arm64
```

Do **not** publish `PushShield-0.1.0-universal.vsix`: it bundles six engines (≈9.6 MB) and exists for
sideloading and unsupported platforms. The workflow has no input that includes it.

- [ ] Install from the Marketplace on a clean Windows machine, enable protection, and confirm a known
      `aws-access-key-id` test commit is blocked. Never test with a real credential. This has **not**
      been done — no clean-machine installation evidence exists yet.
- [ ] Verify the listing links the repository, license, changelog, and the honest limitations.

## 6. After release

- [ ] Open issues for the remaining gaps: hook scan timeout, code signing, Linux/macOS runtime,
      race-detector evidence, and `detection.scanCommitMessages` (present but unused).
- [ ] Protect `main`: require the CI checks, disallow force pushes.
- [ ] Regenerate `SHA256SUMS` for every rebuild and re-verify every package.
- [ ] Keep `AUDIT.md`, `docs/VALIDATION-2026-12-03.md`, and `CHANGELOG.md` current with the CI run
      and signing status.

## 7. Rollback

- Unpublish a bad version: `npx @vscode/vsce unpublish PushShield.pushshield@0.1.0`.
- Delete the GitHub release and, only with explicit intent, the tag; a deleted tag breaks existing
  clones' references.
- An installed extension cannot be recalled; publish a fixed version and document the issue.

## 8. Never claim in the announcement

- "Verified on Windows, Linux, and macOS" when only Windows ran.
- "Race-free" when the race detector has not run.
- "Signed" or "notarized" without the signatures and notarization tickets.
- "Scans all secrets" or "no false positives"; the corpus is synthetic and small.
- "Cannot be bypassed" while `--no-verify` exists.
- "Timeout-protected" while the hook has no wall-clock timeout.
