# First public GitHub release — checklist

Status when this checklist was written: the implementation is complete locally, all local checks pass,
and the repository has **no commits, no remote, no tags, and no Marketplace publisher**. Nothing is
signed. Follow the steps in order; do not skip the verification steps.

Scope note: this repository's owner has **not** authorized commits, pushes, tag creation, releases, or
VSIX publication from the coding session. Every step below is a manual action for the maintainer.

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

## 1. Create the first commit and the GitHub repository

The repository has no history. From the project root, on a clean local build:

```sh
git status --short                 # expect only intended source/docs
git add -A
git status --short                 # review every file; ~90 source/doc files expected
git ls-files | wc -l               # sanity check
git commit -m "PushShield 0.1.0: local-first push protection"
```

`vscode-extension/engine/manifest.json`, per-target engine binaries, `dist/`, `node_modules/`,
`tmp/`, `bin/`, `*.exe`, and `*.vsix` are ignored. Regenerate the manifest with
`./scripts/cross.sh` when running from source.

Then create the repository **private first**:

```sh
git remote add origin https://github.com/<owner>/pushshield.git
git push -u origin main
```

- [ ] The first push is scanned by the installed PushShield hook. Resolve any blocking finding
      before pushing; never bypass with `--no-verify` for the release commit.
- [ ] Confirm the GitHub repository has no Actions secrets, deploy keys, or personal data.

## 2. Verify the first CI run

The workflow is `.github/workflows/ci.yml`. On the first push it must start these jobs:

| Job | What it proves | Expected |
|---|---|---|
| `engine` (ubuntu, macOS arm64, Windows x64) | gofmt, vet, unit/integration tests, real-push E2E on three OSes | pass |
| `race` | `go test -race ./...` on Ubuntu with cgo | pass |
| `security` | hostile hook input, engine exit matrix, concurrency, leaks, binary containers | pass |
| `accuracy` | 77-case labeled corpus with the 95%/5% gates | pass |
| `fuzz` (5 targets) | 20 s per target, no crashes | pass |
| `extension` | type-check, Node unit tests, six engines, manifest verification | pass |
| `packaging` | seven VSIX, checksums, per-package engine hashes | pass |
| `performance` | only on `workflow_dispatch` | run manually once |

- [ ] Read every failing log and reproduce it locally with the same command before changing code.
- [ ] Do not mark a platform verified until its matrix leg has passed on the hosted runner.
- [ ] Record the run URL, date, and each job's result in `docs/VALIDATION-2026-12-03.md` (replace the
      "not executed" statements with the observed result, or add a new dated section).
- [ ] If macOS or Windows ARM64 runners are unavailable or fail for infrastructure reasons, report
      that leg as **unverified**, not as passed.
- [ ] The Extension Development Host test is desktop-only; it is not part of CI and stays reported as a
      local Windows result.

## 3. Tag and draft the release

After CI is green (or after recording exactly which legs did not run):

```sh
git tag -a v0.1.0 -m "PushShield 0.1.0"
git push origin v0.1.0
```

Draft a GitHub release for `v0.1.0` and attach:

- [ ] `PushShield-0.1.0-win32-x64.vsix`
- [ ] `PushShield-0.1.0-win32-arm64.vsix`
- [ ] `PushShield-0.1.0-linux-x64.vsix`
- [ ] `PushShield-0.1.0-linux-arm64.vsix`
- [ ] `PushShield-0.1.0-darwin-x64.vsix`
- [ ] `PushShield-0.1.0-darwin-arm64.vsix`
- [ ] `PushShield-0.1.0-universal.vsix`
- [ ] `SHA256SUMS`

Release notes must state:

- Windows x64 is the only runtime-tested platform (plus whatever the hosted CI run adds).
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

- [ ] Create the `pushshield` publisher (or change the `publisher` field in
      `vscode-extension/package.json` to the real publisher).
- [ ] Add a `repository` field to `vscode-extension/package.json` pointing at the public repo.
- [ ] Store a Marketplace PAT only as a CI secret (`VSCE_PAT`); never in the repository or logs.
- [ ] Publish the universal package and each platform package:

```sh
cd vscode-extension
npx @vscode/vsce publish --packagePath ../dist/release/PushShield-0.1.0-universal.vsix
npx @vscode/vsce publish --packagePath ../dist/release/PushShield-0.1.0-win32-x64.vsix
# …repeat for each target that should be installable
```

- [ ] Install from the Marketplace on a clean machine, enable protection, and confirm a known
      `aws-access-key-id` test commit is blocked. Never test with a real credential.
- [ ] Verify the listing links the repository, license, changelog, and the honest limitations.

## 6. After release

- [ ] Open issues for the remaining gaps: hook scan timeout, code signing, Linux/macOS runtime,
      race-detector evidence, and `detection.scanCommitMessages` (present but unused).
- [ ] Protect `main`: require the CI checks, disallow force pushes.
- [ ] Regenerate `SHA256SUMS` for every rebuild and re-verify every package.
- [ ] Keep `AUDIT.md`, `docs/VALIDATION-2026-12-03.md`, and `CHANGELOG.md` current with the CI run
      and signing status.

## 7. Rollback

- Unpublish a bad version: `npx @vscode/vsce unpublish pushshield.pushshield@0.1.0`.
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
