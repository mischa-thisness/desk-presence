<!-- oled-neon:hero:start -->
<p align="center">
  <img src="docs/assets/hero-banner.png" alt="DeskPresence — CRYPTOGRAPHIC BLE PROXIMITY" width="100%" />
</p>
<!-- oled-neon:hero:end -->

# DeskPresence — 3-Node Signed BLE Proximity, Bedtime Sleep, Tailscale Android Bridge & AI-Native MCP Suite (v1.5.0)

[![Release](https://img.shields.io/github/v/release/mischa-thisness/desk-presence?style=flat-square)](https://github.com/mischa-thisness/desk-presence/releases)
[![CI](https://github.com/mischa-thisness/desk-presence/actions/workflows/ci.yml/badge.svg)](https://github.com/mischa-thisness/desk-presence/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Windows%2011%20%7C%20Android-222222?style=flat-square)](#quick-start)
[![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP%20%26%20Stdio-6E56CF?style=flat-square)](#ai-agent--mcp-integration)
[![BLE Crypto](https://img.shields.io/badge/BLE_Auth-Rotating_HMAC--SHA256-00FF94?style=flat-square)](#security-model)

Cryptographically authenticated 3-node rotating HMAC-SHA256 BLE proximity lock, display wake, hands-free unlock, **Bedtime Sleep Mode**, and **native embedded MCP / REST / OpenAPI 3.1 / SSE AI-agent server** across **Android**, **macOS**, and **Windows 11** — zero Bluetooth pairing, zero audio interference, and ~0.0% idle CPU.

[Highlights](#highlights) · [AI Agent & MCP](#ai-agent--mcp-integration) · [Repository Layout](#repository-layout) · [Quick Start](#quick-start) · [Configuration](#configuration-configdesk-presenceconfigjson) · [Security Model](#security-model) · [Documentation](#documentation) · [Changelog](CHANGELOG.md)

Licensed under the [MIT License](LICENSE).

---

## Highlights

- **AI-Native / Full MCP Controllability (Zero Dependencies):**
  - **Embedded Streamable HTTP MCP (`http://127.0.0.1:18431/mcp`):** Built directly into both macOS `DeskPresence.app` (Swift POSIX sockets) and Windows `DeskPresenceService.exe` (C# `.NET 8`) — connect Claude Code, Cursor, Antigravity, Codex, VS Code, Windsurf, or OpenAI Agents with zero extra installs.
  - **Universal Stdio & Standalone HTTP MCP (`mcp/desk_presence_mcp.py`):** Pure Python 3.9+ stdlib (zero pip packages) supporting fast-path proxy to `:18431/mcp`, full offline config/IPC/HMAC fallback, `--http` mode, `--print-config`, and isolated `--self-test`.
  - **10 Intent-Shaped Tools + 4 Live Resources + 3 Prompts:** Full read/write control over live proximity telemetry, transition logs, Bedtime Sleep Mode, timed pause/resume, RSSI hysteresis calibration, peer management, cryptographic BLE frame verification, sanitized config, diagnostics, and strictly gated power actions.
  - **Local REST API v1 + OpenAPI 3.1 + Live SSE Events:** `/api/v1/*`, `/openapi.json`, `/.well-known/agent.json`, and `/api/v1/events` real-time SSE stream, plus repo-root [llms.txt](llms.txt), [AGENTS.md](AGENTS.md), and portable [skills/desk-presence/SKILL.md](skills/desk-presence/SKILL.md).
  - **Built-In Security Guardrails:** Loopback-only (`127.0.0.1`) default, browser `Origin:` CSRF rejection (`403 browser_origin_forbidden`), Windows `DeskPresenceService` strict `Host:` header DNS-rebinding allowlist (`403 invalid_host_header`), `Cache-Control: no-store`, optional constant-time Bearer token auth, `agent_mcp_enabled` kill switch, double-gated unlock (`agent_allow_unlock: false` by default + `confirm: true`), and zero secret leakage.

- **Cryptographically Signed BLE Beacons (Zero Pairing · ~0.0% Idle CPU):**
  - 15-byte canonical payload (`version || node_id || flags || 30s_time_bucket || HMAC-SHA256[:8]`) over Service UUID `0xFD43` / Company ID `0x4D47` (Manufacturer Data on Android/Windows; Base64URL `DP...` LocalName on macOS). See [protocol/PROTOCOL.md](protocol/PROTOCOL.md).
  - Constant-time HMAC verification and tight replay-window enforcement across Java, Swift, C#, C++20 CNG, and Python.

- **Bedtime Sleep Mode (1-Tap Full Mute + Dark Displays):**
  - Trigger from the Android Home Screen Widget, Quick Settings Tile, notification action, desktop CLI (`--sleep-on` / `--sleep-off` / `--sleep-toggle`), or AI Agent MCP (`presence_sleep_mode`).
  - Mutes all audio outputs (CoreAudio on macOS & WASAPI COM on Windows), powers off all monitors, holds a system-only sleep assertion so BLE scanning stays live, and blocks accidental monitor wakes via OS display watchdogs until toggled off.

- **Native Tailscale-Only Android HTTP Bridge (`DeskBridgeServer`, default `:1822` — v1.3.0):**
  - Embedded directly inside `DeskBeaconService` with zero third-party automation apps (replaces external Tasker HTTP servers), bound strictly to the phone's Tailscale CGNAT IPv4 address (`100.64.0.0/10`) with constant-time `Authorization: Bearer` authentication (leaving `:1821` free for Termux mesh probes).
  - Exposes `/ping`, `/status`, `/clipboard/get` & `/clipboard/set`, `/bt/devices` + `/airpods/connect` & `/airpods/disconnect` (A2DP handoff), `/sleep/toggle` & `/sleep/set`, `/system/media`, `/system/brightness`, `/system/dnd`, and `/adb/status` & `/adb/enable`.

- **Walk-Away Lock, Walk-Back Wake/Unlock & Wireless-Dock Stay-Unlocked:**
  - **Android (`DeskBeacon`):** Extends phone lock timeout (`24h`) while wirelessly docked near either workstation (with 5-minute full-battery trickle hysteresis canceled immediately by `TYPE_SIGNIFICANT_MOTION`), reverting to `5s` when lifted off the dock or out of range without calling `DevicePolicyManager.lockNow()` by default — keeping Android Extend Unlock, Face Unlock, and Fingerprint intact (optional `"forceLockOnUndock": true` for strict shared-office lockdown).
  - **macOS (`DeskPresence.app`):** Native `SACLockScreenImmediate` + `pmset displaysleepnow` walk-away lock, `IOPMAssertionDeclareUserActivity` display wake, throttled `status.json` persistence (60s / on state change for minimal SSD wear), and optional stock Keychain (`LAContext.interactionNotAllowed = true` silent read) + Accessibility unlock (zero PAM / zero `authdb` modifications; main-thread `UCKeyTranslate` safe on macOS 14+).
  - **Windows 11 (`DeskPresenceService` + `DeskPresenceCP.dll`):** WinRT BLE daemon paired with a native C++20 Credential Provider V2 (`ICredentialProviderSetUserArray` + `ICredentialProviderCredential2::GetUserSid`, handling both `CPUS_UNLOCK_WORKSTATION` and Windows 10/11 Fast-User-Switching `CPUS_LOGON` with 0 tiles at boot/idle — Windows Hello, TPM, PIN, and Password stay completely untouched).

---

## AI Agent & MCP Integration

Whenever `DeskPresence.app` (macOS) or `DeskPresenceService.exe` (Windows) is running — or via `python3 mcp/desk_presence_mcp.py --http` — your proximity state, Bedtime Sleep Mode, thresholds, and power actions are immediately controllable over **Streamable HTTP MCP**, **stdio MCP**, or **REST + SSE**.

### 1-Step MCP Connection

**Option A — Embedded Streamable HTTP MCP (Recommended · Zero Dependencies):**
Works with Antigravity, Cursor, Claude Code, Codex, Windsurf, and OpenAI Agents:
```json
{
  "mcpServers": {
    "desk-presence": {
      "url": "http://127.0.0.1:18431/mcp"
    }
  }
}
```
For **VS Code** (`.vscode/mcp.json`), use `"servers": { "desk-presence": { "type": "http", "url": "http://127.0.0.1:18431/mcp" } }`.

**Option B — Universal Stdio MCP (Claude Desktop / Offline Fallback / Linux):**
```json
{
  "mcpServers": {
    "desk-presence": {
      "command": "python3",
      "args": ["/absolute/path/to/desk-presence/mcp/desk_presence_mcp.py"]
    }
  }
}
```
Generate client snippets automatically with `python3 mcp/desk_presence_mcp.py --print-config [http|stdio|claude|cursor|antigravity|codex|vscode]`, `desk-presence --mcp-config http`, or `DeskPresenceService.exe --mcp-config http`.

### MCP Tools, Resources & Prompts

| Tool | Read-Only | Destructive | Controls |
|---|---:|---:|---|
| `presence_status` | Yes | No | Unified proximity state, EMA RSSI, beacon age, lock/sleep mode, peers, thresholds, guardrails |
| `presence_events` | Yes | No | Recent proximity transitions, lock/unlock/wake/sleep events, and anomaly logs |
| `presence_sleep_mode` | No | No | `get` / `enable` / `disable` / `toggle` Bedtime Sleep Mode (mute audio + keep displays dark) |
| `presence_pause` | No | No | `status` / `pause` (indefinite or `duration_minutes` auto-resume) / `resume` auto-lock |
| `presence_thresholds` | No | No | Read or calibrate RSSI hysteresis (`lock_rssi_dbm`, `unlock_rssi_dbm`, `desk_present_rssi_dbm`) & timers |
| `presence_power_action` | No | Yes | `lock`, `display_off`, `wake`, or `unlock` (`unlock` strictly gated by `agent_allow_unlock: true` + `confirm: true`) |
| `presence_peers` | No | No | `list` / `upsert` / `remove` configured workstation and mobile beacon peer nodes |
| `presence_verify_packet` | Yes | No | Cryptographically verify a 15B hex, 17B mfg hex, or macOS `DP...` LocalName frame via HMAC-SHA256 |
| `presence_config` | No | No | `get` (secrets redacted) or `set` non-secret daemon & guardrail settings |
| `presence_diagnostics` | Yes | No | Run BLE, Credential Provider / LaunchAgent, secret-hygiene, and config self-check |

- **4 Live Resources (`resources/read`):** `presence://status`, `presence://events`, `presence://peers`, `presence://config` *(all keys & tokens strictly redacted)*.
- **3 Built-In Prompts (`prompts/get`):** `tune-rssi-thresholds`, `bedtime-lockdown`, `diagnose-proximity`.

### What Your AI Agent Can Do (Example Prompts)

- **Diagnose false locks & BLE signal drift (Read):** *"Why did my workstation lock while I was still nearby? Inspect live EMA RSSI, beacon age, recent transition events, and run diagnostics on the BLE scanner and Credential Provider / LaunchAgent."* → calls `presence_status`, `presence_events`, and `presence_diagnostics`.
- **Calibrate RSSI hysteresis safely (Write):** *"Widen my lock/unlock hysteresis to `-86 dBm` / `-70 dBm` with a 20-second absent timer so brief pocket drops never lock the desk."* → calls `presence_thresholds` (enforcing safe hysteresis bounds).
- **Toggle Bedtime Sleep Mode or pause auto-lock (Write):** *"Turn on Bedtime Sleep Mode — mute all audio outputs and keep the monitors dark until morning"* or *"Pause proximity auto-lock for 60 minutes while I present."* → calls `presence_sleep_mode(action="enable")` or `presence_pause(action="pause", duration_minutes=60)`.
- **Cryptographically verify BLE frames (Read):** *"Validate this captured 15-byte hex BLE payload against my configured 256-bit HMAC-SHA256 secret and check its 30-second time bucket."* → calls `presence_verify_packet` without ever exposing raw key material.
- **Double-gated workstation unlock (Guardrail):** *"Lock my desk now"* succeeds via `presence_power_action(action="lock")`, whereas *"Unlock my workstation"* is blocked unless BOTH `agent_allow_unlock: true` is explicitly enabled in `~/.config/desk-presence/config.json` AND `confirm: true` is supplied.

### Local REST API v1, OpenAPI 3.1 & Real-Time SSE

All capabilities are also exposed as standard HTTP endpoints on `http://127.0.0.1:18431`:
- **Discovery & Live Stream (`GET`):** `/.well-known/agent.json`, `/openapi.json`, `/api/v1/status`, `/api/v1/events` (`text/event-stream` SSE), `/api/v1/history`, `/api/v1/peers`, `/api/v1/config`, `/api/v1/diagnostics`.
- **Control (`POST`):** `/api/v1/sleep-mode`, `/api/v1/pause`, `/api/v1/thresholds`, `/api/v1/power`, `/api/v1/peers`, `/api/v1/verify-packet`, `/api/v1/config`, `/api/v1/tool/<name>`.

```bash
# Inspect live proximity & power status
curl -s http://127.0.0.1:18431/api/v1/status

# Pause proximity auto-lock for 45 minutes
curl -s -X POST http://127.0.0.1:18431/api/v1/pause \
  -H "Content-Type: application/json" \
  -d '{"action":"pause","duration_minutes":45}'

# Subscribe to real-time SSE state updates
curl -N http://127.0.0.1:18431/api/v1/events
```

See [mcp/README.md](mcp/README.md) for complete schemas, remote Bearer token auth, and self-test instructions (`python3 mcp/desk_presence_mcp.py --self-test`).

---

<!-- oled-neon:arch:start -->
## Architecture & Signal Flow

<p align="center">
  <img src="docs/assets/architecture.png" alt="DeskPresence Architecture & Signal Flow" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/showcase-desktop.png" alt="DeskPresence v1.4.1 — Android DeskBeacon, Tailscale Bridge & Desktop Daemons" width="100%" />
</p>

<!-- oled-neon:arch:end -->

---

## Repository Layout

```text
desk-presence/
├── android/
│   └── README.md                      # Consolidated in mischa-thisness/pixel (android/Homelab, :1822 + BLE)
├── macos/
│   ├── Sources/
│   │   ├── Protocol.swift             # 15B HMAC-SHA256 BLE wire codec & LocalName encoder
│   │   ├── DeskPresenceAgentServer.swift  # Embedded Streamable HTTP MCP/REST/OpenAPI/SSE (:18431)
│   │   └── main.swift                 # CoreBluetooth daemon, CoreAudio mute, Keychain unlock & CLI
│   ├── Info.plist                     # App bundle metadata & Bluetooth usage string
│   └── build.sh                       # Compiles, signs (Apple Dev cert or ad-hoc) & installs LaunchAgent
├── windows/
│   ├── DeskPresenceService/
│   │   ├── Protocol.cs                # 15B BLE + named-pipe HMAC-SHA256 protocol
│   │   ├── AgentServer.cs             # Embedded Streamable HTTP MCP/REST/OpenAPI/SSE (:18431)
│   │   └── Program.cs                 # .NET 8 WinRT BLE daemon, CoreAudio, Win32 power monitor & CLI
│   ├── DeskPresenceCP/                # C++20 COM Credential Provider V2 (CPUS_UNLOCK_WORKSTATION)
│   ├── build.ps1                      # Builds .NET 8 service + MSVC C++20 Credential Provider DLL
│   ├── register-cp.ps1                # Registers CP V2 & installs elevated \DeskPresence task
│   └── unregister-cp.ps1              # Cleanly removes CP V2, task & DPAPI credential
├── mcp/
│   ├── desk_presence_mcp.py           # Universal zero-dependency Python 3.9+ stdio & HTTP MCP server
│   └── README.md                      # MCP client setup, tool schemas & guardrails
├── skills/
│   └── desk-presence/SKILL.md         # Portable cross-agent skill definition
├── config/
│   └── config.example.json            # Full ~/.config/desk-presence/config.json schema
├── protocol/
│   └── PROTOCOL.md                    # Canonical BLE & Windows pipe wire specification
├── tests/windows/
│   └── TestDeskPresenceCP.cpp         # End-to-end COM + Pipe + DPAPI + LSA test harness
├── scripts/                           # Hardware verification scripts (macOS & Windows)
├── llms.txt                           # Machine-readable AI discovery index
├── AGENTS.md                          # Coding-agent quick workspace context
├── SECURITY.md                        # Threat model, DPAPI/Keychain storage & MCP guardrails
├── CONTRIBUTING.md                    # Contribution guide & local verification checklist
└── LICENSE                            # MIT License
```

---

## Quick Start

### 1. Generate & Provision Your Shared 256-Bit Secret

Generate a cryptographically random 32-byte (64-hex-char) shared key once and store it in your password manager:

```bash
openssl rand -hex 32 > ~/.config/desk-presence/secret.hex
chmod 600 ~/.config/desk-presence/secret.hex
```

Place the identical `secret.hex` on each participating node:
- **macOS (`mac-workstation`):** `~/.config/desk-presence/secret.hex` (`chmod 600`)
- **Windows 11 (`win-workstation`):** `%USERPROFILE%\.config\desk-presence\secret.hex` (and synced to `C:\ProgramData\DeskPresence\secret.hex` via `--sync-system-secret` with `SYSTEM` + `Administrators` ACL)
- **Android (`phone-beacon`):** Stage temporarily to `/sdcard/Android/data/us.thisness.sovereigndeck/files/.seed_secret.hex` (or provision via `ProvisionReceiver`) — `DeskBeaconService` inside [**`mischa-thisness/pixel` (`android/Homelab`)**](https://github.com/mischa-thisness/pixel/tree/main/android/Homelab) automatically ingests it into device-protected private storage (`0600`) and deletes the staged file.

### 2. Build & Install Per Platform

#### Android (`phone-beacon` — consolidated in [`mischa-thisness/pixel`](https://github.com/mischa-thisness/pixel/tree/main/android/Homelab))
As of `v1.5.0`, the Android BLE beacon and `:1822` Tailscale HTTP bridge live inside the canonical Material 3 **`Homelab`** Android companion (`us.thisness.sovereigndeck`) in `mischa-thisness/pixel`:
```zsh
git clone https://github.com/mischa-thisness/pixel.git
cd pixel/android/Homelab && ./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
# Optional: grant WRITE_SECURE_SETTINGS for wireless-dock extended lock timeout
adb shell pm grant us.thisness.sovereigndeck android.permission.WRITE_SECURE_SETTINGS
```
Long-press the home screen → **Widgets** → **Homelab** → drag **Desk Sleep** onto the home screen (or add the **Desk Sleep** Quick Settings tile).

#### macOS (`mac-workstation`)
Requires macOS 14+ and Xcode Command Line Tools (`swiftc`):
```zsh
./macos/build.sh
desk-presence --self-test
desk-presence --diagnose
```
`macos/build.sh` automatically honors `CODESIGN_IDENTITY` / `SIGN_IDENTITY` (or auto-detects a local `Apple Development:` certificate) and verifies the bundle signature before replacing `/Applications/DeskPresence.app` and bootstrapping the LaunchAgent, preserving TCC Accessibility and Keychain grants across automated rebuilds (falling back to ad-hoc signing when no identity is present). Optional hands-free unlock setup (zero PAM/authdb changes): grant `/Applications/DeskPresence.app` Accessibility access (`desk-presence --request-accessibility`) and save your verified login password in Keychain (`desk-presence --set-unlock-password`).

#### Windows 11 (`win-workstation`)
Requires Windows 11 (x64), [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0), and Visual Studio 2022 C++ Build Tools:
```powershell
# 1) Build DeskPresenceService.exe + DeskPresenceCP.dll
powershell -ExecutionPolicy Bypass -File .\windows\build.ps1

# 2) Run non-destructive self-test
.\windows\publish\service\DeskPresenceService.exe --self-test

# 3) Register Credential Provider V2 & install elevated \DeskPresence Scheduled Task (Admin PowerShell)
powershell -ExecutionPolicy Bypass -File .\windows\register-cp.ps1

# Optional: store DPAPI-encrypted unlock credential (verified via LogonUserW)
.\windows\publish\service\DeskPresenceService.exe --set-unlock-password
```
Uninstall cleanly at any time with `powershell -ExecutionPolicy Bypass -File .\windows\unregister-cp.ps1`.

---

## Configuration (`~/.config/desk-presence/config.json`)

Both macOS and Windows daemons and `mcp/desk_presence_mcp.py` share a unified config schema at `~/.config/desk-presence/config.json` (see [config/config.example.json](config/config.example.json)) and automatically accept `snake_case`, `camelCase`, or `PascalCase` keys for seamless backwards compatibility.

| Key | Default | Purpose |
|---|---:|---|
| `node_name` | OS hostname | Display label reported in `status.json`, MCP, and SSE (e.g. `mac-workstation`, `win-workstation`) |
| `enabled` | `true` | Master toggle for proximity walk-away lock and walk-back wake/unlock |
| `lock_rssi_dbm` / `unlock_rssi_dbm` | `-84` / `-70` | BLE EMA RSSI thresholds (keep >= 10 dB hysteresis margin) |
| `absent_lock_sec` / `docked_absent_lock_sec` | `15` / `60` | Absence timers before walk-away lock (longer when phone is wirelessly docked) |
| `local_input_grace_sec` / `weak_rssi_input_grace_sec` | `45` / `10` | Active keyboard/mouse input grace timers to prevent false locks |
| `skip_walk_away_when_displays_off` | `true` | Never trigger walk-away lock if monitors are already powered off |
| `peers` | `[]` | Configured workstation & mobile beacon nodes (`id`, `name`, `role`, `node_id`, `host`, `notes`) |
| `agent_mcp_enabled` | `true` | Master kill switch for embedded `/mcp` and `/api/v1/*` endpoints (`503` when `false`) |
| `agent_mcp_port` | `18431` | Local HTTP port (overridable via `DESK_PRESENCE_MCP_PORT`) |
| `agent_allow_lock` | `true` | Allow AI agents to lock the workstation via `presence_power_action` |
| `agent_allow_unlock` | `false` | Opt-in gate for AI-triggered workstation unlock (also requires explicit `confirm: true`) |
| `agent_remote_token` | `""` | Leave blank for loopback-only; set a strong secret to authorize remote `Bearer` clients |

---

## Security Model

- **Stateless Zero-Pairing BLE & Tailscale-Only Bridge:** All proximity advertisements are stateless, non-connectable BLE frames authenticated with 256-bit `HMAC-SHA256` and 30-second rolling time buckets. The embedded Android `DeskBridgeServer` (`:1822`) binds strictly to Tailscale CGNAT (`100.64.0.0/10`) and enforces constant-time Bearer token auth.
- **OS-Native Credential Isolation:** Windows unlock credentials use `LocalMachine` DPAPI + `secret.hex` entropy under a `SYSTEM` + `Administrators`-only directory and single-use `SecureZeroMemory` wiping; macOS uses stock login Keychain silent reads (`LAContext.interactionNotAllowed = true`).
- **Hardened Loopback MCP Plane:** Strict `127.0.0.1` bind by default, browser `Origin:` CSRF rejection (`403 browser_origin_forbidden`), Windows `DeskPresenceService` strict `Host:` header DNS-rebinding allowlist (`127.0.0.1`, `localhost`, `::1` on loopback; IP literals / `*.ts.net` on authenticated remote peers; rejects duplicate or untrusted `Host:` headers with `403 invalid_host_header`), `Cache-Control: no-store`, constant-time Bearer auth, automatic secret redaction in `presence://config`, and double-gated `unlock` protection.

Read the full threat model in [SECURITY.md](SECURITY.md).

---

## AI Authorship & Provenance

This project — including its native platform implementations, embedded & stdio MCP/REST/OpenAPI/SSE server, CLI tooling, test suites, CI workflows, and documentation — was generated and built by **Gemini 4 Neon (Extra High / XHigh reasoning effort)** in **Google Antigravity**, under the direction, testing, and architectural review of Mischa.

---

## Documentation

- [mcp/README.md](mcp/README.md) — Streamable HTTP & stdio MCP setup, 10 tools, 4 resources, 3 prompts, REST/SSE API, and guardrails.
- [llms.txt](llms.txt) — Concise machine-readable index for LLMs and autonomous coding agents.
- [AGENTS.md](AGENTS.md) — Coding-agent quick workspace context and invariants.
- [skills/desk-presence/SKILL.md](skills/desk-presence/SKILL.md) — Drop-in portable AI agent skill.
- [protocol/PROTOCOL.md](protocol/PROTOCOL.md) — 15-byte BLE wire specification, Windows pipe protocol, and cross-platform test vector.
- [config/config.example.json](config/config.example.json) — Complete configuration template.
- [CHANGELOG.md](CHANGELOG.md) — Release history and notable changes.
- [SECURITY.md](SECURITY.md) — Cryptographic threat model and vulnerability disclosure policy.
- [CONTRIBUTING.md](CONTRIBUTING.md) — Contribution guide and local verification checklist.
- [LICENSE](LICENSE) — MIT License.
