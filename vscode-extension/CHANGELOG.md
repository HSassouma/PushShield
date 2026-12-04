# Changelog

All notable changes to the PushShield VS Code extension are recorded here. The Go engine and the
extension are versioned together; the JSON contract version is independent.

## 0.1.0 — unreleased

First packaged version.

### Added

- Extension icon (128×128 PNG) bundled in every package.
- Bundled, hash-verified Go engine provisioned per platform target (win32-x64, win32-arm64,
  linux-x64, linux-arm64, darwin-x64, darwin-arm64), with a universal sideload package.
- Consent-gated managed `pre-push` hook install and removal that preserves an existing hook.
- Commands: Scan Outgoing Changes, Show Last Report, Enable Protection, Disable Protection,
  Open Finding, Copy Finding Remediation, Show Output.
- Findings tree, inline diagnostics, and status bar reporting backed by the engine's JSON contract.
- Fail-closed handling when the engine is missing, corrupt, or fails verification.

### Notes

- The engine is runtime-verified on Windows x64, Linux x64 and macOS arm64 (local Windows runs plus
  hosted GitHub Actions). win32-arm64, linux-arm64 and darwin-x64 are cross-compiled and
  manifest-verified only. The extension UI itself has runtime evidence on Windows x64 only.
- The engine binary is unsigned. Expect SmartScreen/Gatekeeper warnings.
- Local hooks cannot stop `git push --no-verify`, and the hook has no wall-clock scan timeout.
- The universal package is intended for local sideloading only.
