# Publishing to the VS Code Marketplace with Trusted Publishing

This document describes how PushShield is published to the Visual Studio Code
Marketplace. Publication uses **Marketplace Trusted Publishing**: GitHub Actions
mints a short-lived OpenID Connect (OIDC) token, the Marketplace exchanges it
for a publishing credential valid for at most 15 minutes, and `vsce` uses that
credential once. **No Personal Access Token (PAT), publisher secret, or any
other long-lived Marketplace credential is stored in this repository, in
Actions secrets, or in the workflow.**

Sources of truth:

- <https://code.visualstudio.com/api/working-with-extensions/publishing-extension#publish-with-github-actions-and-trusted-publishing>
- <https://aka.ms/vsm/trustedpublishing>

Both were checked on 2026-12-04. Trusted Publishing for VS Code extensions
currently supports **GitHub Actions only**; other OIDC providers are not
supported.

## Architecture

```
GitHub Actions (workflow_dispatch)
  └─ job "validate"            contents: read
       build engine → test extension → cross-compile six engines
       → package seven VSIX → verify checksums/manifests → upload artifact
  └─ job "publish"             contents: read, id-token: write
       only if confirm_publish == true and "validate" succeeded
       download the same artifacts → re-verify
       → for each of six platforms:
            vsce publish --oidc --skip-duplicate --packagePath <vsix>
              ├─ GET  $ACTIONS_ID_TOKEN_REQUEST_URL?audience=marketplace.visualstudio.com
              │       (Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN)
              ├─ POST /_apis/gallery/token?api-version=7.2-preview.1
              │       Authorization: FederatedToken <GitHub JWT>
              │       body: { "publisherName": "PushShield" }
              └─ publish under the returned 15-minute credential
```

There is no fallback to a PAT: if the OIDC token cannot be requested or
exchanged, `vsce publish --oidc` fails and nothing is published.

## Fixed identities

These values are bound together. Changing any of them requires changing the
Marketplace policy as well.

| Item | Value |
|---|---|
| Marketplace publisher ID | `PushShield` |
| GitHub repository owner | `HSassouma` |
| GitHub repository name | `PushShield` |
| Workflow filename (policy field) | `publish.yml` |
| Workflow path in repository | `.github/workflows/publish.yml` |
| GitHub environment | **none** |
| Extension identity | `PushShield.pushshield` |
| Version | `vscode-extension/package.json` → `version` |

`vscode-extension/package.json` declares `"publisher": "PushShield"`, which
`vsce` copies into each VSIX identity and sends as `publisherName` during the
OIDC exchange. The workflow re-checks that every VSIX declares both the expected
publisher and the expected target platform before publishing anything.

## Required GitHub Actions permissions

The workflow sets least-privilege permissions explicitly:

```yaml
permissions:
  contents: read        # workflow-wide default

jobs:
  publish:
    permissions:
      contents: read
      id-token: write   # mints the OIDC token; the only elevated permission
```

`id-token: write` is granted **only** to the `publish` job, which is the only
job that touches the Marketplace. The `validate` job, all build steps and all
artifact handling run with `contents: read` only. No repository secret is read
anywhere in the workflow, and no token is written to logs or the job summary.

## Marketplace policy configuration

The policy is created once by the publisher owner in the Marketplace UI. It is
**not** created by this repository and must not be committed anywhere.

Publisher page → **Trusted Publishing** → **Create**:

| Policy field | Exact value |
|---|---|
| Policy name | anything descriptive, for example `PushShield release workflow` |
| Repository owner | `HSassouma` |
| Repository | `PushShield` |
| Workflow | `publish.yml` |
| Environment | **leave empty** |

The **Workflow** field takes the filename only, not a path.

The **Environment** field must be empty because this workflow does **not** use a
GitHub environment. If a value is entered there, the OIDC `sub` claim will not
match and the token exchange fails with `401`/`403`. A GitHub environment is not
required for Trusted Publishing, so none is configured and publication is gated
by the `confirm_publish` input plus the `validate` job instead. If an approval
gate is added later, two changes must land together: `environment: <name>` on
the `publish` job **and** the same name in this policy field.

The policy is bound to the workflow filename. Renaming or moving
`.github/workflows/publish.yml` silently breaks authentication until the policy
is updated.

The repository is public, so the 48-hour activation window that applies to
private repositories does not apply. The first successful token exchange
activates the policy.

## Validate without publishing

Use this for every dry run. Nothing contacts the Marketplace.

1. **Actions → Publish to VS Code Marketplace → Run workflow**.
2. Select a ref that contains `.github/workflows/publish.yml` (normally `main`).
3. `version`: the committed version, for example `0.1.0`.
4. Leave **confirm_publish** unchecked (default `false`).
5. Run.

Result: the `validate` job builds the engine, runs the Go tests, type-checks and
tests the extension, cross-compiles all six engines, packages all seven VSIXs,
runs `node scripts/verify-vsix.mjs`, confirms the exact publication set, and
uploads the packages as the `pushshield-vsix` artifact. The `publish` job is
**skipped** and no OIDC token is requested.

Runs are serialized by `concurrency: marketplace-publish` and a publication is
never cancelled mid-way, so the platform packages cannot end up on different
versions.

## Authorize an actual publication

Only after a green `validate` run and only with explicit intent:

1. **Actions → Publish to VS Code Marketplace → Run workflow**.
2. Ref: the branch/commit whose packages should be published.
3. `version`: must equal `vscode-extension/package.json` (currently `0.1.0`).
4. Check **confirm_publish**.
5. Run.

What the workflow does before contacting the Marketplace:

- re-runs `scripts/verify-vsix.mjs` on the downloaded artifact (checksums,
  engine hashes, engine counts, declared target platforms);
- reads each of the six VSIX manifests and refuses to continue unless
  `Publisher="PushShield"`, `Version` equals the input, and
  `TargetPlatform` equals the filename target;
- asserts the universal package is absent from the publish loop.

It then publishes exactly these six packages, one `vsce publish --oidc` call
each, with `--skip-duplicate` so a retried run is idempotent per platform:

```
dist/release/PushShield-0.1.0-win32-x64.vsix
dist/release/PushShield-0.1.0-win32-arm64.vsix
dist/release/PushShield-0.1.0-linux-x64.vsix
dist/release/PushShield-0.1.0-linux-arm64.vsix
dist/release/PushShield-0.1.0-darwin-x64.vsix
dist/release/PushShield-0.1.0-darwin-arm64.vsix
```

`dist/release/PushShield-0.1.0-universal.vsix` is **never** published. It
bundles all six engines (~9.6 MB) and exists only for sideloading on platforms
the Marketplace has no target package for. The workflow has no input that
includes it.

Two `vsce` constraints are respected deliberately:

- `--target` **cannot** be combined with `--packagePath`
  (`Both options not supported simultaneously: 'packagePath' and 'target'`).
  The target platform is read from each VSIX identity instead, which is why the
  packages are built with `vsce package --target <t>` first.
- each `vsce publish` invocation requests its own OIDC token, because a GitHub
  OIDC token can be exchanged only once. Do not cache or replay the exchanged
  credential; it expires after 15 minutes.

## Verify successful publication

- Workflow summary: version, commit, authentication method and package list.
- Marketplace listing:
  <https://marketplace.visualstudio.com/items?itemName=PushShield.pushshield>
- CLI, which reads the public gallery and needs no credential:

  ```sh
  npx --yes @vscode/vsce@4.1.1 show PushShield.pushshield
  ```

- In VS Code, the extension's version selector lists the six platform-specific
  packages. A clean-machine install (`code --install-extension
  PushShield.pushshield`) is still an untested step.

## Troubleshooting authentication

| Symptom | Cause and fix |
|---|---|
| `GitHub Actions did not provide an OIDC token request URL and token. Add 'permissions: id-token: write'...` | The job that runs `vsce publish --oidc` lacks `id-token: write`, or job-level `permissions` overrode it. It must be on the `publish` job. |
| `No supported OIDC provider was detected` | Not running on GitHub Actions, or `ACTIONS_ID_TOKEN_REQUEST_URL` was stripped from the environment. |
| `Marketplace OIDC token exchange failed with 401`/`403` | Policy mismatch: repository owner, repository, workflow filename, or environment. All four must match exactly; the environment must be **empty**. |
| Exchange succeeds but publish is rejected as unauthorized | The VSIX `Publisher` does not match the publisher that owns the policy. The workflow checks `Publisher="PushShield"` before publishing. |
| `The '--oidc' and '--pat' options cannot be used together` | A `VSCE_PAT`/`--pat` value leaked into the environment. Remove it; this repository intentionally has none. |
| `Both options not supported simultaneously: 'packagePath' and 'target'` | Do not add `--target` to a `--packagePath` publish. Rebuild with `package-vsix.sh` if a package is missing. |
| `... already exists.` even though the platform differs | `--skip-duplicate` compares version **and** target platform, so this means the same platform/version was already published. |
| `Version ... already published. Skipping publish.` | Expected on a retried run; `--skip-duplicate` made it idempotent. |
| Node version error from `vsce` | `vsce` 4.x requires Node.js ≥ 22; the workflow uses Node 24. |
| Publication worked, listing shows only one platform | The publish loop stopped early; re-run the same workflow. Published platforms are skipped, the rest are attempted. |

Never "fix" an authentication failure by adding a PAT. If the OIDC path cannot
be made to work, stop and report it instead.

## Evidence status

Be precise about what has been executed:

- `scripts/verify-vsix.mjs` and every build/package step in `validate` are
  executed locally and by the existing CI packaging job.
- **The `publish` job has never run.** OIDC authentication and Marketplace
  publication are unverified until an authorized `workflow_dispatch` run with
  `confirm_publish: true` succeeds. Do not describe the extension as published,
  or the workflow as proven, before that run URL exists.
