<!-- sovereign-studio:hero:start -->
<p align="center">
  <img src="docs/assets/hero-banner.png" alt="DeskPresence — CRYPTOGRAPHIC BLE PROXIMITY" width="100%" />
</p>
<!-- sovereign-studio:hero:end -->

# DeskPresence — 3-Node Signed BLE Proximity, Bedtime Sleep & AI-Native MCP Suite (v1.2.1)

[![Release](https://img.shields.io/github/v/release/mischa-thisness/desk-presence?style=flat-square)](https://github.com/mischa-thisness/desk-presence/releases)
[![CI](https://github.com/mischa-thisness/desk-presence/actions/workflows/ci.yml/badge.svg)](https://github.com/mischa-thisness/desk-presence/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Windows%2011%20%7C%20Android-222222?style=flat-square)](#quick-start)
[![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP%20%26%20Stdio-6E56CF?style=flat-square)](#ai-agent--mcp-integration)
[![Zero Cloud](https://img.shields.io/badge/Cloud-Zero%20Cloud%20Local%20BLE-16A34A?style=flat-square)](#security-model)

Zero-cloud, cryptographically authenticated 3-node BLE proximity lock, display wake, hands-free unlock, **Bedtime Sleep Mode**, and **native embedded MCP / REST / OpenAPI 3.1 / SSE AI-agent server** across **Android**, **macOS**, and **Windows 11** — zero Bluetooth pairing, zero audio interference, and ~0.0% idle CPU.

[Highlights](#highlights) · [AI Agent & MCP](#ai-agent--mcp-integration) · [Repository Layout](#repository-layout) · [Quick Start](#quick-start) · [Configuration](#configuration-configdesk-presenceconfigjson) · [Security Model](#security-model) · [Documentation](#documentation)

Licensed under the [MIT License](LICENSE).

---

## Highlights

- **AI-Native / Full MCP Controllability (Zero Dependencies):**
  - **Embedded Streamable HTTP MCP (`http://127.0.0.1:18431/mcp`):** Built directly into both macOS `DeskPresence.app` (Swift POSIX sockets) and Windows `DeskPresenceService.exe` (C# `.NET 10`) — connect Claude Code, Cursor, Antigravity, Codex, VS Code, Windsurf, or OpenAI Agents with zero extra installs.
  - **Universal Stdio & Standalone HTTP MCP (`mcp/desk_presence_mcp.py`):** Pure Python 3.10+ stdlib (zero pip packages) supporting fast-path proxy to `:18431/mcp`, full offline config/IPC/HMAC fallback, `--http` mode, `--print-config`, and isolated `--self-test`.
  - **11 Intent-Shaped Tools + 4 Live Resources + 3 Prompts:** Full read/write control over live proximity telemetry, transition logs, Bedtime Sleep Mode, timed pause/resume, RSSI hysteresis calibration, peer management, cryptographic BLE frame verification, sanitized config, diagnostics, and strictly gated power actions.
  - **Local REST API v1 + OpenAPI 3.1 + Live SSE Events:** `/api/v1/*`, `/openapi.json`, `/.well-known/agent.json`, and `/api/v1/events` real-time SSE stream, plus repo-root [llms.txt](llms.txt), [AGENTS.md](AGENTS.md), and portable [skills/desk-presence/SKILL.md](skills/desk-presence/SKILL.md).
  - **Built-In Security Guardrails:** Loopback-only (`127.0.0.1`) default, browser `Origin:` CSRF rejection and `Host:` allow-list against DNS rebinding (`403`), `Cache-Control: no-store`, per-install Bearer token on every route, `agent_mcp_enabled` kill switch, gated unlock (`agent_allow_unlock: false` by default, file-only opt-in + `confirm: true` + phone proximity), file-only security guardrails, and zero secret leakage.

- **Cryptographically Signed BLE Beacons (Zero Pairing · Zero Cloud):**
  - 15-byte canonical v2 payload (`version || encrypted(node_id || flags) || 30s_time_bucket || HMAC-SHA256[:8]`; legacy v1 frames with cleartext flags are still accepted) over Service UUID `0xFD43` / Company ID `0x4D47` (Manufacturer Data on Android/Windows; Base64URL `DP...` LocalName on macOS). See [protocol/PROTOCOL.md](protocol/PROTOCOL.md).
  - Constant-time HMAC verification and tight replay-window enforcement across Java, Swift, C#, C++20 CNG, and Python.

- **Bedtime Sleep Mode (1-Tap Full Mute + Dark Displays):**
  - Trigger from the Android Home Screen Widget, Quick Settings Tile, notification action, desktop CLI (`--sleep-on` / `--sleep-off` / `--sleep-toggle`), or AI Agent MCP (`presence_sleep_mode`).
  - Mutes all audio outputs (CoreAudio on macOS & WASAPI COM on Windows), powers off all monitors, holds a system-only sleep assertion so BLE scanning stays live, and blocks accidental monitor wakes via OS display watchdogs until toggled off.

- **Walk-Away Lock, Walk-Back Wake/Unlock & Wireless-Dock Stay-Unlocked:**
  - **Android (`DeskBeacon`):** Extends phone lock timeout (`24h`) while wirelessly docked near either workstation (with 5-minute full-battery trickle hysteresis canceled immediately by `TYPE_SIGNIFICANT_MOTION`), restoring the phone's own lock-after-timeout (recorded before extending, and restored on the next start if the app was killed or the phone rebooted while extended) when lifted off the dock or out of range without calling `DevicePolicyManager.lockNow()` in general — keeping Android Extend Unlock, Face Unlock, and Fingerprint intact. The one exception: if the screen went off while the extension was applied, Android has already scheduled the lock 24 h out and restoring the setting does not reschedule it, so with device admin active (button in the app) the phone is locked when it leaves (`"relockAfterDockedSleep"`, default `true`). Without device admin that phone stays unlocked until it is woken, and `status.json` reports `relock_needs_device_admin`. Optional `"forceLockOnUndock": true` locks on every screen-off undock for strict shared-office lockdown.
  - **macOS (`DeskPresence.app`):** Native `SACLockScreenImmediate` + `pmset displaysleepnow` walk-away lock, `IOPMAssertionDeclareUserActivity` display wake, and optional stock Keychain + Accessibility unlock (zero PAM / zero `authdb` modifications; main-thread `UCKeyTranslate` safe on macOS 14+).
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
      "url": "http://127.0.0.1:18431/mcp",
      "headers": { "Authorization": "Bearer REPLACE_WITH_CONTENTS_OF_agent_token" }
    }
  }
}
```
For **VS Code** (`.vscode/mcp.json`), use `"servers": { "desk-presence": { "type": "http", "url": "http://127.0.0.1:18431/mcp", "headers": { "Authorization": "Bearer ..." } } }`.

Every request to the local control plane must carry the **per-install token** as `Authorization: Bearer <token>`, loopback included (`401` otherwise). The daemon creates the token on first start in `~/.config/desk-presence/agent_token` (readable by your user only). The stdio server in Option B reads that file by itself, so it needs no token in its client config.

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
Generate client snippets automatically with `python3 mcp/desk_presence_mcp.py --print-config [http|stdio|claude|cursor|antigravity|codex|vscode]`, `desk-presence --mcp-config http`, or `DeskPresenceService.exe --mcp-config http`. HTTP snippets carry a placeholder for the token; add `--include-token` to embed the real one (it is then printed to your terminal).

### MCP Tools, Resources & Prompts

| Tool | Read-Only | Destructive | Controls |
|---|---:|---:|---|
| `presence_status` | Yes | No | Unified proximity state, EMA RSSI, beacon age, lock/sleep mode, peers, thresholds, guardrails |
| `presence_events` | Yes | No | Recent proximity transitions, lock/unlock/wake/sleep events, and anomaly logs |
| `presence_clear_history` | No | Yes | Delete the stored presence history (`events.log`, `events.log.1`); refused unless the on-disk `agent_allow_clear_history: true` is set, and requires `confirm: true` |
| `presence_sleep_mode` | No | Yes | `get` / `enable` / `disable` / `toggle` Bedtime Sleep Mode (mute audio + keep displays dark) |
| `presence_pause` | No | Yes | `status` / `pause` (indefinite or `duration_minutes` auto-resume) / `resume` auto-lock |
| `presence_thresholds` | No | Yes | Read or calibrate RSSI hysteresis (`lock_rssi_dbm`, `unlock_rssi_dbm`, `desk_present_rssi_dbm`) & timers |
| `presence_power_action` | No | Yes | `lock`, `display_off`, `wake`, or `unlock` (`unlock` gated by the on-disk `agent_allow_unlock: true`, `confirm: true`, and phone proximity) |
| `presence_peers` | No | Yes | `list` / `upsert` / `remove` configured workstation and mobile beacon peer nodes |
| `presence_verify_packet` | Yes | No | Cryptographically verify a 15B hex, 17B mfg hex, or macOS `DP...` LocalName frame via HMAC-SHA256 |
| `presence_config` | No | Yes | `get` (secrets redacted) or `set` allow-listed tunables (security guardrails are file-only) |
| `presence_diagnostics` | Yes | No | Run BLE, Credential Provider / LaunchAgent, secret-hygiene, and config self-check |

- **4 Live Resources (`resources/read`):** `presence://status`, `presence://events`, `presence://peers`, `presence://config` *(all keys & tokens strictly redacted)*.
- **3 Built-In Prompts (`prompts/get`):** `tune-rssi-thresholds`, `bedtime-lockdown`, `diagnose-proximity`.

### What Your AI Agent Can Do (Example Prompts)

- **Diagnose false locks & BLE signal drift (Read):** *"Why did my workstation lock while I was still nearby? Inspect live EMA RSSI, beacon age, recent transition events, and run diagnostics on the BLE scanner and Credential Provider / LaunchAgent."* → calls `presence_status`, `presence_events`, and `presence_diagnostics`.
- **Calibrate RSSI hysteresis safely (Write):** *"Widen my lock/unlock hysteresis to `-86 dBm` / `-70 dBm` with a 20-second absent timer so brief pocket drops never lock the desk."* → calls `presence_thresholds` (enforcing safe hysteresis bounds).
- **Toggle Bedtime Sleep Mode or pause auto-lock (Write):** *"Turn on Bedtime Sleep Mode — mute all audio outputs and keep the monitors dark until morning"* or *"Pause proximity auto-lock for 60 minutes while I present."* → calls `presence_sleep_mode(action="enable")` or `presence_pause(action="pause", duration_minutes=60)`.
- **Cryptographically verify BLE frames (Read):** *"Validate this captured 15-byte hex BLE payload against my configured 256-bit HMAC-SHA256 secret and check its 30-second time bucket."* → calls `presence_verify_packet` without ever exposing raw key material.
- **Gated workstation unlock (Guardrail):** *"Lock my desk now"* succeeds via `presence_power_action(action="lock")`, whereas *"Unlock my workstation"* is blocked unless `agent_allow_unlock: true` has been edited into `~/.config/desk-presence/config.json` on disk (it cannot be set through the API), `confirm: true` is supplied, and the phone is at the desk.

### Local REST API v1, OpenAPI 3.1 & Real-Time SSE

All capabilities are also exposed as standard HTTP endpoints on `http://127.0.0.1:18431`. Every route, including discovery and OpenAPI, requires `Authorization: Bearer <per-install token>`:
- **Discovery & Live Stream (`GET`):** `/.well-known/agent.json`, `/openapi.json`, `/api/v1/status`, `/api/v1/events` (`text/event-stream` SSE), `/api/v1/history`, `/api/v1/peers`, `/api/v1/config`, `/api/v1/diagnostics`.
- **Control (`POST`):** `/api/v1/sleep-mode`, `/api/v1/pause`, `/api/v1/thresholds`, `/api/v1/power`, `/api/v1/peers`, `/api/v1/verify-packet`, `/api/v1/config`, `/api/v1/tool/<name>`.

```bash
# Per-install token (PowerShell: $TOKEN = Get-Content "$HOME\.config\desk-presence\agent_token")
TOKEN="$(cat ~/.config/desk-presence/agent_token)"

# Inspect live proximity & power status
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:18431/api/v1/status

# Pause proximity auto-lock for 45 minutes
curl -s -X POST http://127.0.0.1:18431/api/v1/pause \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"action":"pause","duration_minutes":45}'

# Subscribe to real-time SSE state updates
curl -N -H "Authorization: Bearer $TOKEN" http://127.0.0.1:18431/api/v1/events
```

See [mcp/README.md](mcp/README.md) for complete schemas, remote Bearer token auth, and self-test instructions (`python3 mcp/desk_presence_mcp.py --self-test`).

---

<!-- sovereign-studio:arch:start -->
## Architecture & Signal Flow

<p align="center">
  <img src="docs/assets/architecture.png" alt="DeskPresence Architecture & Signal Flow" width="100%" />
</p>
<!-- sovereign-studio:arch:end -->

---

## Repository Layout

```text
desk-presence/
├── android/
│   ├── AndroidManifest.xml            # DeskBeacon APK manifest (QS Tile, Widget, Device Admin)
│   ├── src/us/thisness/deskbeacon/    # Pure-Java BLE beacon, dock hysteresis & Sleep Mode UI
│   ├── res/                           # Drawables, widget layout & strings
│   └── build.sh                       # Auto-discovering aapt2/javac/d8/apksigner build script
├── macos/
│   ├── Sources/
│   │   ├── Protocol.swift             # 15B HMAC-SHA256 BLE wire codec & LocalName encoder
│   │   ├── DeskPresenceAgentServer.swift  # Embedded Streamable HTTP MCP/REST/OpenAPI/SSE (:18431)
│   │   ├── PresenceStateMachine.swift # Walk-away / walk-back / Sleep Mode decisions (no OS calls)
│   │   └── main.swift                 # CoreBluetooth daemon, CoreAudio mute, Keychain unlock & CLI
│   ├── Info.plist                     # App bundle metadata & Bluetooth usage string
│   └── build.sh                       # Compiles, signs (Hardened Runtime) & installs LaunchAgent
├── windows/
│   ├── DeskPresenceService/
│   │   ├── Protocol.cs                # 15B BLE + named-pipe HMAC-SHA256 protocol
│   │   ├── AgentServer.cs             # Embedded Streamable HTTP MCP/REST/OpenAPI/SSE (:18431)
│   │   ├── PresenceStateMachine.cs    # Walk-away / walk-back / Sleep Mode decisions (no OS calls)
│   │   └── Program.cs                 # .NET 10 WinRT BLE daemon, CoreAudio, Win32 power monitor & CLI
│   ├── DeskPresenceCP/                # C++20 COM Credential Provider V2 (CPUS_UNLOCK_WORKSTATION + CPUS_LOGON)
│   ├── build.ps1                      # Builds .NET 10 service + MSVC C++20 Credential Provider DLL
│   ├── register-cp.ps1                # Registers CP V2, installs to %ProgramFiles% & the elevated task
│   └── unregister-cp.ps1              # Removes CP V2, task, install & ProgramData (-RemoveUserState: profile)
├── mcp/
│   ├── desk_presence_mcp.py           # Universal zero-dependency Python 3.10+ stdio & HTTP MCP server
│   └── README.md                      # MCP client setup, tool schemas & guardrails
├── skills/
│   └── desk-presence/SKILL.md         # Portable cross-agent skill definition
├── config/
│   └── config.example.json            # Full ~/.config/desk-presence/config.json schema
├── protocol/
│   ├── PROTOCOL.md                    # Canonical BLE & Windows pipe wire specification
│   ├── config.schema.json             # JSON Schema for config.json (canonical snake_case keys)
│   └── state-files.md                 # Encoding & write rules for config/state files shared on a machine
├── tests/
│   ├── fixtures/config/               # Golden config files every self-test must decode identically
│   └── windows/TestDeskPresenceCP.cpp # End-to-end COM + Pipe + DPAPI + LSA test harness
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

All nodes share one random 32-byte key, `secret.hex`. Every protocol purpose (each node's BLE tags, the BLE encryption, the Windows LogonUI pipe, the DPAPI entropy) uses its own HKDF-derived key from it (`protocol/PROTOCOL.md`, "Key derivation").

**Recommended: pairing code.** Once the apps are installed (step 2):

1. On the first workstation run `DeskPresence --pair` (macOS, `/Applications/DeskPresence.app/Contents/MacOS/DeskPresence`) or `DeskPresenceService.exe --pair` (Windows; from an elevated prompt once the Credential Provider is installed). It creates `secret.hex` (`0600` / owner-only ACL) if there is none and prints a `DPK1-XXXX-...` pairing code; macOS also draws it as a QR code.
2. On the phone open DeskBeacon > **Pair with desk** and type the code, or scan the QR code with the camera, copy the text and paste it. The app clears the clipboard after importing.
3. On the other workstation run `--pair-import` and type the code at the hidden prompt (or pipe it in on stdin). Windows also refreshes the `C:\ProgramData\DeskPresence` copy and re-encrypts a stored unlock credential.
4. Clear the terminal: the code *is* the key.

**Rotating the key** (a lost phone, a retired machine, or a key that was shown somewhere): run `--rotate-secret` on one workstation (elevated on Windows; it re-encrypts `cred.dpapi` for the new key), then enter the new code on the phone and run `--pair-import` on the other workstation. Until every node has the new key the others' beacons do not verify: workstations treat the phone as absent (they may lock) and nothing is auto-unlocked. Restart the Windows `\DeskPresence` task afterwards; the macOS daemon reloads the key by itself.

**Manual path (advanced):** generate a cryptographically random 32-byte (64-hex-char) shared key once and store it in your password manager:

```bash
openssl rand -hex 32 > ~/.config/desk-presence/secret.hex
chmod 600 ~/.config/desk-presence/secret.hex
```

On Windows without OpenSSL, use PowerShell 7 and write the file as ASCII (a `>` redirect in Windows PowerShell 5.1 writes UTF-16):

```powershell
[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLower() | Set-Content -Encoding ascii "$env:USERPROFILE\.config\desk-presence\secret.hex"
```

Place the identical `secret.hex` on each participating node:
- **macOS (`mac-workstation`):** `~/.config/desk-presence/secret.hex` (`chmod 600`; the daemon removes group/other permissions before reading it and refuses a key file owned by another account)
- **Windows 11 (`win-workstation`):** `%USERPROFILE%\.config\desk-presence\secret.hex` (and synced to `C:\ProgramData\DeskPresence\secret.hex` via `--sync-system-secret` with `SYSTEM` + `Administrators` ACL; it exits with code 2 and syncs nothing while there is no user `secret.hex` yet, and `register-cp.ps1` then warns that auto-unlock stays off until you run `--pair` or `--pair-import` elevated)
- **Android (`phone-beacon`):** Stage temporarily to `/sdcard/Android/data/us.thisness.deskbeacon/files/.seed_secret.hex` — `DeskBeaconService` ingests it into credential-encrypted private storage (`0600`) as soon as the file is closed (and on its 5 s tick as a fallback), then overwrites and deletes the staged file. Keep the phone unlocked and the app running while you push it, so the key does not wait in external storage. The app is not direct-boot aware: after a reboot it starts advertising only once the phone has been unlocked.

### 2. Build & Install Per Platform

#### Android (`phone-beacon`)
Requires Android SDK (API 33+ platform & `build-tools`) + JDK 17/21 + `adb`. `build.sh` signs with `~/.config/desk-presence/deskbeacon-release.keystore` (override with `DESKBEACON_KEYSTORE`) and needs its password in `DESKBEACON_KEYSTORE_PASS`; there is no built-in default, and the password reaches `keytool`/`apksigner` through the environment, not their command lines. The first build creates the keystore with the password you set. A keystore created by an earlier build uses the old built-in default (see `git log -p android/build.sh`): either export that value, or change it once with `keytool -storepasswd -keystore <keystore>` and `keytool -keypasswd -alias deskbeacon -keystore <keystore>` (the signing key stays the same, so `adb install -r` keeps working).
```zsh
read -rs "DESKBEACON_KEYSTORE_PASS?Keystore password: " && export DESKBEACON_KEYSTORE_PASS
./android/build.sh
adb install -r -g android/dist/DeskBeacon.apk
# -g grants the runtime permissions (Nearby devices + notifications). Without it, open the app
# once and allow the prompts; on Android 14+ the beacon service cannot start until Nearby devices is granted.
# Optional: grant WRITE_SECURE_SETTINGS for wireless-dock extended lock timeout
adb shell pm grant us.thisness.deskbeacon android.permission.WRITE_SECURE_SETTINGS
# Recommended with WRITE_SECURE_SETTINGS: activate device admin (force-lock policy only), so a phone
# lifted off the dock after its screen went off is locked instead of waking unlocked. The app's
# "Enable re-lock when lifted off the dock" button does the same on the phone.
adb shell dpm set-active-admin us.thisness.deskbeacon/.DeskAdminReceiver
# Optional (Android 14+ does not grant it by default): exact wake-up alarms, so the beacon's 30 s time
# bucket is rotated on time while the phone sleeps. Without it an inexact alarm is used, which can be
# up to ~20 s late but still keeps the beacon valid. Same as Settings > Apps > Special app access >
# Alarms & reminders. status.json reports bucket_alarms_exact.
adb shell appops set us.thisness.deskbeacon SCHEDULE_EXACT_ALARM allow
```
DeskBeacon `config.json` keys (`/sdcard/Android/data/us.thisness.deskbeacon/files/config.json`): `extendedTimeoutMs` (default `86400000`, clamped to 60 s–24 h), `normalTimeoutMs` (only used when the phone's own lock-after-timeout could not be recorded; default `5000`, max `1800000`), `relockAfterDockedSleep` (default `true`), `forceLockOnUndock` (default `false`), `dockUnlockRssiDbm` (default `-78`, clamped to -100…-30), `peerStaleMs` (default `20000`, 2–120 s), `trickleHysteresisMs` (default `300000`, max 30 min), `advertiseOnlyNearDesk` (default `false`; when `true` the phone only advertises while it has heard a verified workstation beacon within `nearDeskWindowMs`, default `900000`, clamped to 1 min–24 h, so it is not broadcasting a recognisable beacon away from the desk; walk-back can then take a few seconds longer because the phone's screen-off scan has to hear a workstation first). Files over 64 KiB are ignored. Manual test plan for the dock → lift → power-button path: `tests/android/dock-relock.md`.
Long-press the home screen → **Widgets** → **DeskBeacon** → drag **Desk Sleep** onto the home screen (or add the **Desk Sleep** Quick Settings tile).

#### macOS (`mac-workstation`)
Requires macOS 14+ and Xcode Command Line Tools (`swiftc`):
```zsh
./macos/build.sh
desk-presence --self-test
desk-presence --diagnose
```
Optional hands-free unlock setup (zero PAM/authdb changes): grant `/Applications/DeskPresence.app` Accessibility access (`desk-presence --request-accessibility`) and save your verified login password in Keychain (`desk-presence --set-unlock-password`).

**After a macOS password change:** if the login window rejects the stored password (the whole password was typed and submitted, yet the screen stayed locked), DeskPresence stops typing at once instead of retrying, writes `credential_rejected` to the state dir and posts a notification. Walk-backs only wake the displays until you run `desk-presence --set-unlock-password` again, which verifies and stores the current password and deletes the marker (`--clear-unlock-password` deletes it too). `presence_status` / `presence_diagnostics` report `credential_state: "rejected"` (issue `stored_credential_rejected`) and `last_unlock_outcome: "credential_rejected"` meanwhile.

`build.sh` signs the app ad-hoc with Hardened Runtime (`codesign --options runtime`) and stops if the flag is missing. To sign with your own Developer ID instead, run `DESK_PRESENCE_SIGN_IDENTITY="Developer ID Application: <name> (<TEAMID>)" ./macos/build.sh`. Because the Keychain item trusts the app's signature, re-run `desk-presence --set-unlock-password` after the first rebuild with Hardened Runtime if `--diagnose` shows `Keychain readable silently: FAIL`.

#### Windows 11 (`win-workstation`)
Requires Windows 11 (x64), [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) (10.0.100 or a later 10.0 feature band, pinned by `global.json`), and Visual Studio 2022 C++ Build Tools:
```powershell
# 1) Build DeskPresenceService.exe + DeskPresenceCP.dll
#    (optional: -SignCertThumbprint <thumbprint> [-TimestampServer <url>] Authenticode-signs both)
powershell -ExecutionPolicy Bypass -File .\windows\build.ps1

# 2) Run non-destructive self-test
.\windows\publish\service\DeskPresenceService.exe --self-test

# 3) Register Credential Provider V2, install the service to %ProgramFiles%\DeskPresence
#    and create the elevated \DeskPresence Scheduled Task (Admin PowerShell)
powershell -ExecutionPolicy Bypass -File .\windows\register-cp.ps1

# Optional: store DPAPI-encrypted unlock credential (verified via LogonUserW). Run it from an elevated
#    (Admin) PowerShell while signed in as the account to unlock; local, domain and Entra ID accounts are
#    stored with their own domain. --set-unlock-password-stdin reads a piped password as UTF-8.
& "$env:ProgramFiles\DeskPresence\DeskPresenceService.exe" --set-unlock-password
```
**After a Windows password change** (including a Microsoft-account password): the first auto-unlock with the old stored password fails once. The Credential Provider then records the rejection in `C:\ProgramData\DeskPresence\cred.rejected`, shows "the stored Windows password was rejected" on the lock screen, drops its tile and refuses further unlocks, so the old password is never resubmitted toward the account-lockout threshold. Walk-backs only wake the displays until you sign in and run `--set-unlock-password` again, which stores the current password and deletes the marker. `presence_status` / `presence_diagnostics` report `credential_state: "rejected"` (issue `stored_credential_rejected`) and `last_unlock_outcome: "credential_rejected"` meanwhile; `--diagnose` shows the NTSTATUS.

Uninstall cleanly at any time with `powershell -ExecutionPolicy Bypass -File .\windows\unregister-cp.ps1` (Admin PowerShell). It removes the task, the provider, `%ProgramFiles%\DeskPresence` and all of `C:\ProgramData\DeskPresence` (DPAPI credential, system copy of the secret, `cp.log`, `cp.log.1`) and reports what it removed. Your `%USERPROFILE%\.config\desk-presence` is kept unless you add `-RemoveUserState`; the same `secret.hex` lives on your other nodes, so rotate it everywhere when retiring a machine.

**Install location and elevation:** the `\DeskPresence` task runs elevated, so `register-cp.ps1` copies the published service into `%ProgramFiles%\DeskPresence` (writable only by Administrators) and the task starts that exe directly under `conhost.exe --headless`, with no PowerShell host and no repo path. After every rebuild, re-run `register-cp.ps1`; the task never runs `windows\publish\service`. While elevated the service ignores the `DESK_PRESENCE_CONFIG_DIR`, `DESK_PRESENCE_MCP_PORT`, `DESK_PRESENCE_BIND_ALL` and `DESK_PRESENCE_TOKEN` environment overrides (set `agent_mcp_port` / `agent_remote_token` in `config.json` instead), does not load `DOTNET_STARTUP_HOOKS` or a runtime found through `DOTNET_ROOT`, and refuses to start when `%USERPROFILE%\.config` or `%USERPROFILE%\.config\desk-presence` is a junction, symlink or mount point (replace it with a real directory).

**Upgrading from a repo-path install:** older versions pointed the task at `windows\publish\service` through `powershell.exe -Command`. Re-run `register-cp.ps1` in an Admin PowerShell: it stops the old task, installs to `%ProgramFiles%\DeskPresence` and replaces the task action. Config, `secret.hex`, `agent_token` and the DPAPI credential are unchanged.

**Which build is running:** `desk-presence --version`, `DeskPresenceService.exe --version` and `python3 mcp/desk_presence_mcp.py --version` print the release number (from `VERSION`), the git commit when the build recorded one, and the beacon protocol version, without touching any state. The Android app shows its version under the title, and every `status.json` carries `version` and `protocol_version`. Changes per release are in [CHANGELOG.md](CHANGELOG.md).

**Upgrading an existing .NET 8 install:** .NET 8 left support on 10 Nov 2026, so the service now targets .NET 10 (LTS). Install the .NET 10 SDK (it includes the .NET 10 runtime the `\DeskPresence` task needs), stop the task (`Stop-ScheduledTask -TaskName DeskPresence` in an Admin PowerShell), re-run `build.ps1`, then re-run `register-cp.ps1`. Config, `secret.hex`, `agent_token` and the DPAPI credential are unchanged.

---

## Configuration (`~/.config/desk-presence/config.json`)

Both macOS and Windows daemons and `mcp/desk_presence_mcp.py` share a unified config schema at `~/.config/desk-presence/config.json` (see [config/config.example.json](config/config.example.json) and [protocol/config.schema.json](protocol/config.schema.json)). Every component writes UTF-8 without a BOM and still reads the `camelCase` and `PascalCase` keys older builds wrote. Saves (pause, thresholds, peers, `presence_config`, `--pause`) merge into the existing file: keys you wrote keep their spelling, keys the software does not know are kept, and missing settings are added in `snake_case`. The exact rules for this and the other shared files are in [protocol/state-files.md](protocol/state-files.md).

| Key | Default | Purpose |
|---|---:|---|
| `node_name` | OS hostname | Display label reported in `status.json`, MCP, and SSE (e.g. `mac-workstation`, `win-workstation`) |
| `enabled` | `true` | Master toggle for proximity walk-away lock and walk-back wake/unlock |
| `lock_rssi_dbm` / `unlock_rssi_dbm` | `-84` / `-70` | BLE EMA RSSI thresholds (keep >= 10 dB hysteresis margin) |
| `absent_lock_sec` / `docked_absent_lock_sec` | `15` / `60` | Absence timers before walk-away lock (longer when phone is wirelessly docked) |
| `local_input_grace_sec` / `weak_rssi_input_grace_sec` | `45` / `10` | Active keyboard/mouse input grace timers to prevent false locks |
| `skip_walk_away_when_displays_off` | `true` | Never trigger walk-away lock if monitors are already powered off |
| `walk_back_require_phone_unlocked` | `true` | Walk-back only enters the stored password if the phone's verified beacon reports `device_unlocked` now or within `walk_back_phone_unlocked_within_sec`; otherwise the displays wake and the desk waits until you unlock the phone. Set `false` to restore RSSI-only walk-back unlock |
| `walk_back_phone_unlocked_within_sec` | `300` | How long after the last beacon with `device_unlocked` set the phone still counts as unlocked (`0` = must be unlocked right now, max `86400`) |
| `peers` | `[]` | Configured workstation & mobile beacon nodes (`id`, `name`, `role`, `node_id`, `host`, `notes`) |
| `agent_mcp_enabled` | `true` | Master kill switch for embedded `/mcp` and `/api/v1/*` endpoints (`503` when `false`) |
| `agent_mcp_port` | `18431` | Local HTTP port (overridable via `DESK_PRESENCE_MCP_PORT`, which the elevated Windows service ignores) |
| `agent_allow_lock` | `true` | Allow AI agents to lock the workstation via `presence_power_action` |
| `agent_allow_unlock` | `false` | Opt-in gate for AI-triggered workstation unlock (also requires explicit `confirm: true`) |
| `agent_unlock_requires_proximity` | `true` | Agent unlock additionally needs a fresh verified phone beacon at unlock range; set `false` only if you really want unlock without the phone nearby |
| `agent_remote_token` | `""` | Leave blank for loopback-only; set a strong secret to authorize remote `Bearer` clients |
| `event_retention_days` | `14` | Presence history kept in `events.log` / `events.log.1`, in days (`1`-`365`); older lines are dropped at least hourly. File-only |
| `agent_allow_clear_history` | `false` | Lets agents delete the presence history through `presence_clear_history` (with `confirm: true`). File-only; `--clear-history` always works for you |

### Environment Variables

| Variable | Used by | Purpose |
|---|---|---|
| `DESK_PRESENCE_CONFIG_DIR` | Windows, macOS, Python | Use another directory instead of `~/.config/desk-presence` (ignored by the elevated Windows task) |
| `DESK_PRESENCE_STATE_DIR` | macOS, Python | Directory for state files such as `status.json` and `events.log` (default `~/.local/state/desk-presence` on macOS, the config directory elsewhere) |
| `DESK_PRESENCE_MCP_PORT` | Windows, macOS, Python | Agent HTTP port instead of `agent_mcp_port` (ignored by the elevated Windows task) |
| `DESK_PRESENCE_TOKEN` | Windows, macOS, Python | Remote bearer token instead of `agent_remote_token`; the stdio proxy also sends it to `DESK_PRESENCE_URL` (ignored by the elevated Windows task) |
| `DESK_PRESENCE_BIND_ALL` | Windows, macOS | `1` listens on all interfaces when a remote token is set. **Plain HTTP, no TLS**: see `SECURITY.md` before using it (ignored by the elevated Windows task) |
| `DESK_PRESENCE_URL` | Python stdio proxy | Daemon base URL (default `http://127.0.0.1:<port>`, where the port is `DESK_PRESENCE_MCP_PORT`, else `mcp_port` from a fresh `status.json`, else `agent_mcp_port`) |
| `DESK_PRESENCE_ALLOW_INSECURE_REMOTE` | Python stdio proxy | `1` lets the proxy send `DESK_PRESENCE_TOKEN` over plain `http://` to a non-loopback `DESK_PRESENCE_URL`; only for links that are already encrypted (WireGuard/Tailscale). Without it such a URL must use `https://` or an SSH tunnel to `127.0.0.1` |
| `DESK_PRESENCE_STANDALONE` | Python | `1` never proxies to the daemon and always uses the offline implementation |
| `DESK_PRESENCE_DRY_RUN` | Python | `1` reports OS power actions instead of performing them (used by `--self-test`) |

The agent port is never swapped for another one: if it is taken (by another program or a second daemon), the agent API stays off, `events.log` records `agent_mcp_start_error` (Windows) or `agent_mcp_start_failed` (macOS), and the daemon retries every 10 s for about five minutes.

Only one daemon runs per account: a second `DeskPresenceService.exe` (for example a manual run next to the logon task) exits with status `4` and logs `service_already_running` while another instance holds `%USERPROFILE%\.config\desk-presence\daemon.lock`, and a second macOS `DeskPresence` exits with status `3` while another instance holds `~/.config/desk-presence/daemon.lock` (the LaunchAgent restarts it once the other instance is gone).

The per-install token that local clients present is not a `config.json` key: it lives in `~/.config/desk-presence/agent_token` (created automatically, owner-only). To rotate it, delete the file and restart the daemon, then update your HTTP client configs.

If `config.json` stops parsing (a trailing comma, a missing quote), the daemons keep running on the last good config, log `config_parse_error` to `events.log`, report it under `issues` in `presence_diagnostics`, and refuse every save, so the file is never replaced by defaults. Mutating tools (`presence_pause`, `presence_thresholds`, `presence_peers`, `presence_config`) return `config_parse_error` until the file is fixed.

Security guardrails are **file-only**: `agent_allow_unlock`, `agent_allow_lock`, `agent_mcp_enabled`, `agent_mcp_port`, `agent_unlock_requires_proximity`, `walk_back_auto_unlock_enabled`, `walk_back_require_phone_unlocked`, `walk_back_phone_unlocked_within_sec`, `sleep_mode_auto_unlock_on_wake`, `event_retention_days`, `agent_allow_clear_history` (and all tokens) can only be changed by editing `config.json`; `presence_config` and `POST /api/v1/config` reject them with `guardrail_file_only`.

### Privacy: what is stored locally

DeskPresence keeps a local record of when you were at your desk. Nothing leaves the machine, but other local software that can read your files, or that holds the agent token, can read it:

- `events.log` (and the rotated `events.log.1`): timestamped lock, unlock, walk-away, walk-back, Sleep Mode and agent events. Lines older than `event_retention_days` (default 14) are removed at least hourly, and each file rotates at 1 MiB.
- `status.json`: the live state (idle seconds, lock state, phone signal strength and flags), overwritten every second.
- macOS only: the LaunchAgent `stdout.log` / `stderr.log`, emptied when they pass 1 MiB or are older than the retention window.
- Windows only: `C:\ProgramData\DeskPresence\cp.log` (Credential Provider diagnostics, rotated to `cp.log.1` at 64 KB; it never records the account name or SID).

Delete the history at any time with `desk-presence --clear-history` (macOS), `DeskPresenceService.exe --clear-history` (Windows) or `python3 mcp/desk_presence_mcp.py --clear-history`; a single `history_cleared` line is kept so the purge itself is visible. Agents can only do the same through `presence_clear_history` after you set `"agent_allow_clear_history": true` in `config.json`, because `events.log` is also the record of what agents did.

---

## Security Model

- **Zero Cloud / Zero Pairing:** All proximity advertisements are stateless, non-connectable BLE frames authenticated with 256-bit `HMAC-SHA256` and 30-second rolling time buckets.
- **OS-Native Credential Isolation:** Windows unlock credentials use `LocalMachine` DPAPI + entropy derived from `secret.hex` (HKDF `dpapi-entropy` key) under a `SYSTEM` + `Administrators`-only directory and single-use `SecureZeroMemory` wiping; macOS uses stock login Keychain silent reads (`LAContext.interactionNotAllowed = true`).
- **Hardened Loopback MCP Plane:** Strict `127.0.0.1` bind by default, a per-install Bearer token required on every request (`401` otherwise, loopback included), browser `Origin:` CSRF rejection and DNS-rebinding `Host:` check (`403`), `Cache-Control: no-store`, constant-time token comparison, automatic secret redaction in `presence://config`, file-only guardrails, and proximity-gated `unlock` protection.

Read the full threat model in [SECURITY.md](SECURITY.md).

---

## AI Authorship & Provenance

This project — including its native platform implementations, embedded & stdio MCP/REST/OpenAPI/SSE server, CLI tooling, test suites, CI workflows, and documentation — was generated and built by **Gemini 4 Neon (Extra High / XHigh reasoning effort)** in **Google Antigravity**, under the direction, testing, and architectural review of Mischa.

---

## Documentation

- [mcp/README.md](mcp/README.md) — Streamable HTTP & stdio MCP setup, 11 tools, 4 resources, 3 prompts, REST/SSE API, and guardrails.
- [llms.txt](llms.txt) — Concise machine-readable index for LLMs and autonomous coding agents.
- [AGENTS.md](AGENTS.md) — Coding-agent quick workspace context and invariants.
- [skills/desk-presence/SKILL.md](skills/desk-presence/SKILL.md) — Drop-in portable AI agent skill.
- [protocol/PROTOCOL.md](protocol/PROTOCOL.md) — 15-byte BLE wire specification, Windows pipe protocol, and cross-platform test vector.
- [config/config.example.json](config/config.example.json) — Complete configuration template.
- [SECURITY.md](SECURITY.md) — Cryptographic threat model and vulnerability disclosure policy.
- [CONTRIBUTING.md](CONTRIBUTING.md) — Contribution guide and local verification checklist.
- [LICENSE](LICENSE) — MIT License.
