# DeskPresence — Workspace Context for AI & Coding Agents

Read `README.md`, `protocol/PROTOCOL.md`, and `SECURITY.md` for architecture, wire protocol, and threat-model details.

## Quick Orientation
- **Public Repo (MIT):** `https://github.com/mischa-thisness/desk-presence`
- **Components:**
  - **Android (`android/`):** Pure-Java Android 13+ (API 33+) companion (`us.thisness.deskbeacon`, `DeskBeacon.apk`) with BLE HMAC advertiser/scanner, wireless-dock stay-unlocked hysteresis (`TYPE_SIGNIFICANT_MOTION`), Bedtime Sleep Home Screen Widget, and Quick Settings Tile (`./android/build.sh`).
  - **macOS (`macos/`):** Swift + CoreBluetooth + CoreAudio + CryptoKit menu-bar/LaunchAgent daemon (`DeskPresence.app`, `macos/Sources/Protocol.swift`, `macos/Sources/DeskPresenceAgentServer.swift`, `macos/Sources/main.swift`, `./macos/build.sh`) with embedded Streamable HTTP MCP/REST/OpenAPI/SSE on `127.0.0.1:18431`.
  - **Windows 11 (`windows/`):** `.NET 8` WinRT BLE daemon + CoreAudio + Win32 power monitor + embedded MCP/REST/OpenAPI/SSE (`windows/DeskPresenceService/Program.cs`, `Protocol.cs`, `AgentServer.cs`) paired with a native C++20 Credential Provider V2 DLL (`windows/DeskPresenceCP/DeskPresenceCP.cpp`, `CPUS_UNLOCK_WORKSTATION` + Windows 11 `CPUS_LOGON` lock screen, 0 tiles at idle/boot, ACL-locked named pipe `\\.\pipe\DeskPresenceCP` + DPAPI credential vault; `windows/build.ps1`, `windows/register-cp.ps1`, E2E test in `tests/windows/TestDeskPresenceCP.cpp`).
  - **AI / MCP (`mcp/`, `skills/`, `llms.txt`):** Universal zero-dependency Python 3.9+ stdlib MCP server (`mcp/desk_presence_mcp.py`, stdio proxy + offline fallback + `--http` mode + `--self-test`), portable skill (`skills/desk-presence/SKILL.md`), and embedded HTTP MCP (`http://127.0.0.1:18431/mcp`) in both desktop daemons.
- **Configuration & Secrets Hygiene:**
  - User-specific node names, peers, thresholds, and agent guardrails (`agent_mcp_enabled`, `agent_mcp_port`, `agent_allow_lock`, `agent_allow_unlock`, `agent_unlock_requires_proximity`, `agent_remote_token`) live strictly outside git in `~/.config/desk-presence/config.json` and are file-only (never writable through `presence_config` or REST) (schema in `config/config.example.json`). Both `PascalCase`, `camelCase`, and `snake_case` keys are accepted cleanly across Windows, macOS, and Python.
  - The 256-bit shared key lives strictly in `~/.config/desk-presence/secret.hex` (`0600` / SYSTEM+Admins ACL / Android credential-encrypted storage). **Never** read, print, commit, or return `secret.hex`, `cred.dpapi`, or `agent_remote_token`.
  - The local control plane requires a per-install bearer token on every route, loopback included. It lives in `~/.config/desk-presence/agent_token` (owner-only, created by the daemon or the Python server on first start, identical format in all three implementations). Never log, print (outside `--include-token`), commit, or return it.
- **Wire Protocol & Local Control Plane:**
  - BLE Service UUID `0xFD43`, Company ID `0x4D47`, 15-byte signed payload (`version || node_id || flags || bucket_be4 || hmac_sha256[:8]`, 30s time buckets), macOS LocalName `"DP" + base64url_nopad(15B)`.
  - Local HTTP `127.0.0.1:18431` (override via `DESK_PRESENCE_MCP_PORT`): `/mcp` (Streamable HTTP MCP), `/api/v1/*` (REST + `/api/v1/events` SSE), `/openapi.json` (OpenAPI 3.1.0), `/.well-known/agent.json` (Agent Manifest). All routes answer `401` without `Authorization: Bearer <agent_token>`.
