# PushShield for VS Code

PushShield scans the commits that a Git push would send and blocks pushes when its Go engine finds a credential that meets the configured blocking policy. All scanning is local. The extension contains no detection rules and makes no network requests.

## Install

Install the platform-specific VSIX for the host that runs Git, or use the universal VSIX for a local sideload:

- Windows: win32-x64 or win32-arm64
- Linux: linux-x64 or linux-arm64
- macOS: darwin-x64 or darwin-arm64

In Remote-SSH, WSL, and dev containers, install the package matching the remote workspace host.

## Enable protection

1. Open a trusted Git repository in VS Code.
2. Wait for PushShield to verify and provision the bundled engine.
3. Select Enable protection when prompted. This installs a managed pre-push hook; an existing hook is preserved and runs first.
4. Run PushShield: Scan Outgoing Changes to inspect the next push.

The hook continues to protect pushes from VS Code, external terminals, and Git clients that run hooks. The no-verify push flag bypasses local hooks.

## Commands

- PushShield: Scan Outgoing Changes
- PushShield: Show Last Report
- PushShield: Enable Protection
- PushShield: Disable Protection
- PushShield: Show Output

## Privacy and limitations

The engine scans added lines in commits in the push range. It does not scan binaries, Git LFS payloads, submodule contents, or already-pushed history. Reports contain masked previews only. See the repository SECURITY.md for the full threat model and limitations.
