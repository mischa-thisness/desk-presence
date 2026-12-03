# Changelog

All notable changes to DeskPresence are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The release number lives in the `VERSION` file. `python3 scripts/check-version.py` (run by CI) fails when any
component reports a different number; `python3 scripts/check-version.py --set X.Y.Z` updates every copy.
Releases are tagged `vX.Y.Z` on the commit that carries the matching `VERSION`.

## [Unreleased]

### Added
- A single `VERSION` file and `scripts/check-version.py`; the Windows daemon, Credential Provider DLL,
  macOS app, Android app and Python server now all report the same release number.
- A file version resource on `DeskPresenceCP.dll`, and a real file version on the Windows daemon.
- This changelog.

### Changed
- Security hardening of the loopback agent API, the Credential Provider pipe, the BLE beacon protocol
  (payload v2 with per-purpose derived keys; v1 frames are still accepted) and unlock guardrails.
  See the commit history since `v1.2.1` and `SECURITY.md` for details.
- The Windows daemon targets .NET 10 LTS.

### Fixed
- Many correctness fixes across the Windows, macOS, Android and Python implementations; see the commit
  history since `v1.2.1`.

## [1.2.1] - 2026-11-30

### Fixed
- Android: undocking no longer removes Extend Unlock / biometric unlock.
- Windows: the Credential Provider supports the Windows 11 lock screen logon scenario (`CPUS_LOGON`).

### Known issues
- The Windows daemon, macOS app and Python server in this release still report version 1.2.0;
  only the Android app reports 1.2.1.

## [1.2.0] - 2026-11-29

### Added
- First public release: signed-HMAC BLE proximity lock, display wake and unlock across a Windows PC,
  a Mac and an Android phone, Bedtime Sleep Mode, and an embedded MCP / REST / OpenAPI / SSE agent server
  with a zero-dependency Python fallback.

[Unreleased]: https://github.com/mischa-thisness/desk-presence/compare/v1.2.1...HEAD
[1.2.1]: https://github.com/mischa-thisness/desk-presence/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/mischa-thisness/desk-presence/releases/tag/v1.2.0
