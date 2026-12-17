# Changelog

All notable changes to **DeskPresence** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [v1.5.0] — 2026-12-16

### Changed
- **Android Beacon Consolidated into `mischa-thisness/pixel` (`android/Homelab`):** Retired the legacy standalone `android/` DeskBeacon sources and replaced them with `android/README.md` pointing to the canonical Material 3 `Homelab` Android application (`us.thisness.sovereigndeck`, `:1822` bridge + signed-HMAC BLE proximity) in [`mischa-thisness/pixel`](https://github.com/mischa-thisness/pixel/tree/main/android/Homelab).
- **CI Cleanup (`.github/workflows/ci.yml`):** Removed the obsolete standalone Android build job; desktop macOS, Windows, and MCP verification gates remain active.

## [v1.4.2] — 2026-12-16

### Security
- **Localhost DNS-Rebinding Guard (`4897618`, `windows/DeskPresenceService/AgentServer.cs`):** Enforced strict `Host` header allowlist validation (`127.0.0.1`, `localhost`, `::1` on loopback; IP literals / `*.ts.net` on authenticated remote peers) and duplicate-`Host` header rejection (`403 invalid_host_header`) alongside existing browser `Origin:` rejection.

### Changed
- **OLED × Google Neon Visual Rebrand & Technical Copy Polish (`README.md`, `docs/assets/`, `llms.txt`, `SECURITY.md`, `mcp/README.md`, `skills/`):** Regenerated hero banner, GitHub social preview, luminous vector icon, architecture blueprint, and showcase frames in true `#000000` OLED Neon styling, and refined repo descriptions, badges, and docs to focus on concrete engineering specifications and technical differentiators.
- **Documentation & MCP Metadata Parity (`README.md`, `SECURITY.md`, `mcp/README.md`, `llms.txt`, `AGENTS.md`, `mcp/desk_presence_mcp.py`):** Documented the Windows `DeskPresenceService` `Host` header DNS-rebinding allowlist alongside `Origin:` CSRF rejection, updated `llms.txt` and `AGENTS.md` with the `v1.3.0` Tailscale Android HTTP bridge (`:1822`), Bedtime Sleep Mode, stable macOS Apple Dev signing, and throttled `status.json` writes, and synced `mcp/README.md` and `mcp/desk_presence_mcp.py` to `v1.4.2`.

## [v1.4.1] — 2026-12-05

### Fixed
- **macOS Build Stable Signing (`b974968`, `macos/build.sh`):** Honors `CODESIGN_IDENTITY` / `SIGN_IDENTITY` (or auto-detects the local `Apple Development:` identity) before replacing `/Applications/DeskPresence.app` and bootstrapping the LaunchAgent, eliminating the brief ad-hoc-signed launch race during automated updates.

### Changed
- **Documentation & Showcase Refresh (`2026-12-05`):** Updated `README.md` (`v1.4.1`) with stable macOS signing guidance and refreshed `docs/assets/showcase-desktop.png` with exact `DeskBridgeServer` (`:1822`) route paths and clean header spacing.

## [v1.4.0] — 2026-12-04

### Highlights
- **Visual Showcase & CI Hygiene:** Added 2-panel `showcase-desktop.png`, upgraded CI to Node 24-compatible Actions (`@v7`/`@v6`) with concurrency/timeouts, normalized `.gitattributes`, and added Dependabot & Issue/PR templates.

### Added
- **Native Tailscale-Only Android HTTP Bridge (`v1.3.0`, `9f060d8`):** Added a local Tailscale-scoped Android HTTP bridge (`:1822`) inside `DeskBeacon` for zero-ADB clipboard sync, Bluetooth/AirPods A2DP handoff, and system toggles.

### Changed
- **Documentation & Visuals (`f6b12ea`):** Documented the `v1.3.0` Tailscale Android HTTP bridge in `README.md` and refreshed the architecture schematic and GitHub social preview.

### Fixed & Hardened
- **Disk Write Throttling & Silent Keychain Hardening (`f836c1a`):** Throttled `status.json` disk writes to 60 s intervals (or immediate write on state change) and hardened silent macOS Keychain secret lookup against interactive prompts.

## [v1.2.1] — 2026-11-30

### Fixed
- **Android Extend Unlock & Windows 11 Lock Screen (`587c785`):** Preserved Android Extend Unlock/biometrics on undock and added support for the Windows 11 `CPUS_LOGON` lock-screen Credential Provider scenario.

### Changed
- **Documentation & Visual Showcase (`72fae83`, `b3c96e5`):** Added hero art, hardware icons, architecture schematics, cross-OS screenshots, and an evergreen README hero banner.

## [v1.2.0] — 2026-11-29

### Added
- **Initial MIT Public Release (`fada835`, `83b56fc`, `2eeef76`):**
  - 3-node signed-HMAC BLE proximity lock, wake, and unlock suite spanning macOS (`DeskPresence.app`), Windows 11 (`DeskPresenceService` + `DeskPresenceCP.dll`), and Android (`DeskBeacon`).
  - 15-byte truncated HMAC-SHA256 BLE wire protocol (`protocol/PROTOCOL.md`) with replay window, RSSI hysteresis calibration, and Bedtime Sleep Mode.
  - Native embedded Streamable HTTP MCP, REST API v1, OpenAPI 3.1, and SSE server (`127.0.0.1:18431`), standalone stdio MCP proxy, portable AI agent skill (`skills/desk-presence/SKILL.md`), `llms.txt`, `AGENTS.md`, `SECURITY.md`, and `CONTRIBUTING.md`.
