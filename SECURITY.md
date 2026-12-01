# Security Policy & Threat Model

## Reporting a Vulnerability

If you discover a security vulnerability in **DeskPresence**, please **do not** open a public issue with exploit details. Instead, use GitHub's private **Security Advisories** feature (`Security` → `Report a vulnerability`) on `mischa-thisness/desk-presence`. Include reproduction steps, affected platform (`android`, `macos`, `windows`, or `mcp`), and any suggested remediation.

---

## Cryptographic & OS Security Architecture

### 1. BLE Wire Authentication (`HMAC-SHA256` + 30s Replay Window)
- Every 15-byte BLE advertisement carries a 1-byte version (`0x01`), 1-byte `node_id`, 1-byte `flags` bitmask, 4-byte big-endian 30-second time bucket (`floor(epoch / 30)`), and an 8-byte truncated `HMAC-SHA256` tag computed over `b"DP1" || node_id || flags || bucket_be4` using a shared 256-bit secret (`secret.hex`).
- All three receivers (Android Java `MessageDigest.isEqual`, macOS Swift constant-time XOR loop, Windows C# `CryptographicOperations.FixedTimeEquals`, Windows C++ CNG `BCrypt`, Python `hmac.compare_digest`) verify tags in constant time and reject stale time buckets (`|bucket - now_bucket| > 2` on workstations; `> 1` on Android).
- **Mitigated threats:** passive BLE spoofing, arbitrary beacon injection, and replay of captured advertisements older than ~60–90 seconds.
- **Residual trade-off:** An attacker within close BLE range who captures a live advertisement could replay it within the active 30-second time bucket while the phone is nearby. Proximity hysteresis (`unlock_rssi_dbm`, `unlock_hold_sec`, `cooldown_sec`) and explicit auto-unlock opt-in further narrow this window.

### 2. Credential Storage & OS Unlock Boundaries
- **Windows 11 (`DeskPresenceCP.dll` V2 Credential Provider):**
  - Implements `ICredentialProvider` + `ICredentialProviderSetUserArray` + `ICredentialProviderCredential2::GetUserSid` for `CPUS_UNLOCK_WORKSTATION` and `CPUS_LOGON` (Windows 10/11 invokes `CPUS_LOGON` on lock screens when Fast User Switching is enabled), packing `KerbWorkstationUnlockLogon` or `KerbInteractiveLogon` respectively. Returns `0` tiles at idle and cold boot (when `DeskPresenceService.exe` is not running), leaving boot logon, Windows Hello, TPM, PIN, and Password completely untouched.
  - Unlock credentials are encrypted with Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`) bound with the 32-byte `secret.hex` as additional entropy and stored under `C:\ProgramData\DeskPresence\` with an explicit `SYSTEM` + `BUILTIN\Administrators`-only ACL (inheritance disabled).
  - Commands from `DeskPresenceService.exe` to `LogonUI.exe` traverse `\\.\pipe\DeskPresenceCP` (SDDL `D:(A;;GA;;;SY)(A;;GA;;;BA)`) signed with full 256-bit `HMAC-SHA256` (`DP1-<VERB>:<unix_ts>:<mac>`, `|now - ts| <= 15s`).
  - Passwords are wiped from heap memory with `SecureZeroMemory` immediately after LSA `KERB_INTERACTIVE_UNLOCK_LOGON` packing (single-use credential object) and are never logged to `cp.log`.
- **macOS (`DeskPresence.app`):**
  - Requires zero PAM or `authdb` modifications. Stores the optional unlock password in the user's login Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) after verifying it via `dscl -authonly`, and reads it silently via `LAContext.interactionNotAllowed = true`.
- **Android (`DeskBeacon`):**
  - Stores `secret.hex` in device-protected private app storage (`0600`) and immediately deletes any temporary staged seed file after ingestion.
  - Reverts `lock_screen_lock_after_timeout` to `5000ms` when lifted off the wireless dock or out of range without invoking `DevicePolicyManager.lockNow()` by default (preserving Android Extend Unlock and Face/Fingerprint biometric unlock instead of forcing Strong Auth PIN); strict immediate lock via `dpm.lockNow()` remains opt-in via `"forceLockOnUndock": true`.

### 3. AI Agent / MCP Security Guardrails (`127.0.0.1:18431`)
- **Loopback-Only by Default:** Embedded HTTP MCP servers (Windows C#, macOS Swift) and `mcp/desk_presence_mcp.py --http` bind strictly to `127.0.0.1` by default.
- **Browser CSRF & DNS-Rebinding Defense:** Every HTTP endpoint rejects requests carrying a browser `Origin:` header with `403 browser_origin_forbidden` and emits `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- **Constant-Time Remote Auth:** Non-loopback requests require an exact constant-time `Authorization: Bearer <agent_remote_token>` match (`401` otherwise). Remote binding is refused unless a token is explicitly configured.
- **Master Kill Switch:** Setting `"agent_mcp_enabled": false` in `~/.config/desk-presence/config.json` immediately disables all `/mcp` and `/api/v1/*` routes (`503`).
- **Explicit Gated Unlock:** `presence_power_action(action="unlock")` is **disabled by default** (`"agent_allow_unlock": false`). It requires the opt-in edited into `config.json` on disk, `"confirm": true` in the tool invocation, and (unless `"agent_unlock_requires_proximity": false` is also set on disk) a fresh verified phone beacon at unlock range.
- **File-Only Guardrails:** `agent_allow_unlock`, `agent_allow_lock`, `agent_mcp_enabled`, `agent_mcp_port`, `agent_unlock_requires_proximity`, `walk_back_auto_unlock_enabled`, `sleep_mode_auto_unlock_on_wake` can only be changed by editing `~/.config/desk-presence/config.json`. `presence_config(action="set")` and `POST /api/v1/config` accept an explicit allow-list of tunables (`node_name`, `enabled`, `walk_away_lock_enabled`, `walk_back_wake_enabled`, `sleep_mode_keep_ble_awake`, `sleep_mode_locks_screen`) and answer `guardrail_file_only` for every gate, so an API caller can never lift its own restrictions.
- **One Unlock Policy, Proximity Required:** Every unlock goes through a single gate that requires a verified phone beacon no older than 2.5 s at `unlock_rssi_dbm` (or docked at `desk_present_rssi_dbm`). Leaving Sleep Mode only auto-unlocks when the phone itself cleared the flag while unlocked and at the desk; `presence_sleep_mode`, `--sleep-off` and a queued `sleep_mode.json` command wake the displays and nothing more, and clearing a Sleep Mode that was not active does nothing. No automatic unlock runs while automation is paused (`enabled: false` / `paused_until_ms`) or `walk_back_wake_enabled` is `false`.
- **Conservative Tool Annotations:** Every MCP tool that changes state (`presence_sleep_mode`, `presence_pause`, `presence_thresholds`, `presence_power_action`, `presence_peers`, `presence_config`) is annotated `destructiveHint: true`, so clients that auto-approve non-destructive tools still ask first. Only the four read-only tools are annotated as safe.
- **Untrusted Free Text:** Node names, peer `id`/`name`/`role`/`host`/`notes` and log lines can be written by any API caller or local process. They are stripped of control and invisible format characters, collapsed to one line and length-limited (64 / 32 / 255 / 256 / 512 characters) both when stored and when returned, and are only ever returned inside JSON string fields. Agents must treat them as data, never as instructions.
- **Zero Secret Exposure or Remote Mutation:** `secret.hex`, Windows DPAPI `cred.dpapi`, macOS Keychain passwords, and `agent_remote_token` are never returned by any MCP tool, resource, SSE event, or diagnostic log. `presence_config(action="set")` rejects any attempt to modify tokens or secrets over MCP.
