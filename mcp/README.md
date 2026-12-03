# MCP & AI Agent Integration (`desk-presence` v1.2.1)

`desk-presence` ships as an **AI-agent-native proximity & workstation power platform** with zero cloud dependencies. Whenever `DeskPresence.app` (macOS) or `DeskPresenceService.exe` (Windows 11) is running — or when running the standalone Python server — it exposes:

- **Embedded Streamable HTTP MCP:** `POST http://127.0.0.1:18431/mcp` (zero runtime dependencies)
- **Universal Stdio & HTTP MCP:** `python3 mcp/desk_presence_mcp.py` (macOS / Windows / Linux, pure Python 3.10+ stdlib, zero pip packages; proxies live `:18431/mcp` with full standalone config/IPC/HMAC fallback)
- **Local REST API v1 + OpenAPI 3.1:** `GET http://127.0.0.1:18431/openapi.json` & `/api/v1/*`
- **Live Server-Sent Events (SSE):** `GET http://127.0.0.1:18431/api/v1/events`
- **Agent Discovery Manifest:** `GET http://127.0.0.1:18431/.well-known/agent.json`

Override the port or auth token via environment variables `DESK_PRESENCE_MCP_PORT`, `DESK_PRESENCE_URL`, and `DESK_PRESENCE_TOKEN` (all variables are listed under [Environment Variables](../README.md#environment-variables)). The proxy sends `DESK_PRESENCE_TOKEN` to a non-loopback `DESK_PRESENCE_URL` only over `https://`, or over plain `http://` when `DESK_PRESENCE_ALLOW_INSECURE_REMOTE=1` is set; otherwise it answers with a JSON-RPC error and makes no request.

Without `DESK_PRESENCE_URL`, the stdio proxy and `--print-config` pick the daemon port in this order: `DESK_PRESENCE_MCP_PORT`, the `mcp_port` a running daemon reports in a fresh (under 15 s old) `status.json`, `agent_mcp_port` from `config.json`, then `18431`. `--http` without `--port` listens on `DESK_PRESENCE_MCP_PORT` or `agent_mcp_port`.

When the daemon cannot be reached, the proxy answers from the offline fallback and does not dial it again for 30 seconds (the first check is a 0.3 s loopback connect, so a stopped daemon no longer costs about 2 s per message on Windows). Proxied requests time out after 5 seconds. A daemon answer that is not JSON-RPC (a `401` for a wrong token, a `503` while `agent_mcp_enabled=false`) reaches the client as a JSON-RPC error with code `-32001`, the daemon's error string as the message and the original request id.

In the offline fallback, `presence_power_action(action="lock")` locks macOS through `SACLockScreenImmediate` (the daemon's lock call) and answers `lock_unavailable` with `ok: false` when it cannot be loaded; it never reports display sleep as a lock. On Windows, `display_off` sends `SC_MONITORPOWER` to a private window like the daemon, not to every window.

---

## 1-Step Client Setup

### Option A — Embedded Streamable HTTP MCP (Recommended · Zero Dependencies)
Works with **Antigravity, Cursor, Claude Code, Codex, Windsurf, OpenAI Agents SDK**:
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

**VS Code (`.vscode/mcp.json`):**
```json
{
  "servers": {
    "desk-presence": {
      "type": "http",
      "url": "http://127.0.0.1:18431/mcp",
      "headers": { "Authorization": "Bearer REPLACE_WITH_CONTENTS_OF_agent_token" }
    }
  }
}
```

The token is the content of `~/.config/desk-presence/agent_token` (Windows: `%USERPROFILE%\.config\desk-presence\agent_token`), created by the daemon on first start and readable by your user only. Requests without it get `401 unauthorized`, on loopback too.

### Option B — Universal Stdio MCP (Claude Desktop / Offline Fallback / Linux)
Pure Python 3.10+ stdlib (zero pip installs). It reads `agent_token` itself when proxying to the local daemon, so this config needs no token:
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

### CLI Config Generators
```bash
python3 mcp/desk_presence_mcp.py --print-config http          # Cursor / Antigravity / Claude Code / Codex
python3 mcp/desk_presence_mcp.py --print-config claude        # Claude Desktop (stdio)
python3 mcp/desk_presence_mcp.py --print-config vscode        # VS Code .vscode/mcp.json
desk-presence --mcp-config http                               # macOS native CLI
DeskPresenceService.exe --mcp-config http                     # Windows native CLI
```
HTTP snippets contain the placeholder `REPLACE_WITH_CONTENTS_OF_agent_token`. Append `--include-token` to any of the commands above to embed the real token instead (it is then written to your terminal, so avoid that in shared or recorded sessions).

### Upgrading From a Version Without the Token
Existing HTTP client configs and scripts start receiving `401 unauthorized` after the upgrade. Start the new daemon once (it creates `agent_token`), then add the `Authorization` header to each HTTP client, or switch the client to the stdio config above, which needs no change. To rotate the token, delete `agent_token`, restart the daemon and update the clients.

### Standalone HTTP Mode (Headless / Daemon Closed)
```bash
python3 mcp/desk_presence_mcp.py --http --port 18431
```
The standalone server enforces the same per-install token (it creates `agent_token` if the daemon has not done so yet).

---

## MCP Capabilities

### 11 Tools (with MCP Annotations & `structuredContent`)

| Tool | Read-Only | Destructive | What It Controls |
|---|---:|---:|---|
| `presence_status` | Yes | No | Unified live proximity state, smoothed BLE RSSI, beacon age, lock/sleep state, peers, thresholds, guardrails |
| `presence_events` | Yes | No | Recent proximity transitions, walk-away locks, walk-back wakes/unlocks, sleep mode changes, anomaly logs |
| `presence_clear_history` | No | Yes | Delete the stored presence history (`events.log`, `events.log.1`); refused unless the on-disk `agent_allow_clear_history: true` is set, and requires `confirm: true` |
| `presence_sleep_mode` | No | Yes | `get` / `enable` / `disable` / `toggle` Bedtime Sleep Mode (mute all outputs + displays dark + BLE awake) |
| `presence_pause` | No | Yes | `status` / `pause` (optional `duration_minutes` auto-resume) / `resume` proximity auto-lock |
| `presence_thresholds` | No | Yes | Inspect or tune RSSI hysteresis (`lock_rssi_dbm`, `unlock_rssi_dbm`, `desk_present_rssi_dbm`) & timers |
| `presence_power_action` | No | Yes | `lock`, `display_off`, `wake`, or `unlock` (**strictly gated** by the on-disk `agent_allow_unlock: true`, `confirm: true`, and phone proximity) |
| `presence_peers` | No | Yes | `list` / `upsert` / `remove` configured workstation and mobile beacon nodes in `config.json` |
| `presence_verify_packet` | Yes | No | Cryptographically verify a 15B hex payload, 17B mfg frame, or macOS `DP...` LocalName via HMAC-SHA256 |
| `presence_config` | No | Yes | `get` sanitized `config.json` (secrets redacted) or `set` allow-listed tunables (security guardrails are file-only) |
| `presence_diagnostics` | Yes | No | Non-destructive BLE, Credential Provider / LaunchAgent, secret-presence, and config hygiene check |

### 4 Live Resources (`resources/read`)
- `presence://status` — Live unified status JSON
- `presence://events` — Recent proximity transition log (last 50 entries)
- `presence://peers` — Configured peer workstations & mobile beacons
- `presence://config` — Sanitized `~/.config/desk-presence/config.json` *(all tokens/secrets strictly redacted)*

### 3 Built-In Prompts (`prompts/get`)
- `tune-rssi-thresholds` — Calibrate lock/unlock RSSI margins from live telemetry
- `bedtime-lockdown` — Engage Bedtime Sleep Mode cleanly
- `diagnose-proximity` — End-to-end BLE, unlock provider, and event-log triage

---

## Local REST API v1 & Live SSE

```bash
# Per-install token, required on every request
TOKEN="$(cat ~/.config/desk-presence/agent_token)"
AUTH="Authorization: Bearer $TOKEN"

# Live unified status
curl -s -H "$AUTH" http://127.0.0.1:18431/api/v1/status

# Enable Bedtime Sleep Mode
curl -s -X POST http://127.0.0.1:18431/api/v1/sleep-mode \
  -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"action":"enable"}'

# Pause proximity auto-lock for 30 minutes
curl -s -X POST http://127.0.0.1:18431/api/v1/pause \
  -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"action":"pause","duration_minutes":30}'

# Verify a signed BLE beacon frame (PROTOCOL.md test vector)
curl -s -X POST http://127.0.0.1:18431/api/v1/verify-packet \
  -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"local_name":"DPAraGA5FygPco0VnXK_zR","now_epoch_sec":1795910410}'

# Subscribe to real-time SSE proximity/power updates
curl -N -H "$AUTH" http://127.0.0.1:18431/api/v1/events
```

---

## Safety & Security Guardrails

- **Loopback-Only Default (`127.0.0.1:18431`):** Rejects any browser `Origin:` header (`403 browser_origin_forbidden`) against CSRF, rejects any `Host:` other than `localhost:<port>` or an IP literal on the listening port (`403 host_not_allowed`) against DNS rebinding, and returns `Cache-Control: no-store`. Clients behind a reverse proxy must forward `Host: 127.0.0.1:<port>`.
- **Per-Install Token on Every Route:** All routes (`/mcp`, `/api/v1/*`, SSE, `/openapi.json`, `/.well-known/agent.json`) require `Authorization: Bearer <contents of agent_token>` and answer `401` otherwise, loopback included. The token is never logged or returned by any tool, and the stdio proxy only sends it to a loopback daemon.
- **Constant-Time Remote Auth:** Optional `"agent_remote_token"` in `config.json` (or `DESK_PRESENCE_TOKEN` env var) enforces constant-time `Authorization: Bearer <token>` on remote requests. Remote mode is plain HTTP without TLS, so the token is visible to anyone on that network: prefer an SSH tunnel to `127.0.0.1:18431` or a TLS reverse proxy, and see `SECURITY.md`.
- **Strict HTTP Framing & Deadlines:** `/mcp` takes `POST` (JSON-RPC) and `DELETE` only. `GET /mcp` answers `405` with `Allow: POST, DELETE` because no server-initiated SSE stream is offered on it (live updates are on `/api/v1/events`). Request bodies must carry `Content-Length`: `Transfer-Encoding` (chunked included) is `411 length_required`, a malformed or conflicting `Content-Length` is `400`, more than 256 KiB is `413`. The daemons require a request to arrive completely within 10 s and cap concurrent connections (64 on Windows, 32 on macOS); the Python `--http` server drops a connection that stays silent for 10 s. Every connection is closed after its response (no keep-alive). `HEAD /api/v1/events` returns the stream headers only. Advertised MCP revisions: `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25` (unknown revisions negotiate `2025-11-25`).
- **No Port Fallback:** When port `18431` (or `agent_mcp_port`) is taken, the servers never move to another port; the agent API stays off and the daemons retry for about five minutes. `--http` exits with status `2`.
- **Master Kill Switch (`agent_mcp_enabled`, default `true`):** Set `"agent_mcp_enabled": false` in `~/.config/desk-presence/config.json` to immediately return `503` on `/mcp` and `/api/v1/*`. The stdio fallback honours it too: `tools/call` and `resources/read` answer with the JSON-RPC error `agent_mcp_disabled`.
- **Gated Unlock (`agent_allow_unlock`, default `false`):** `presence_power_action(action="unlock")` is blocked by default unless you opt in by editing `"agent_allow_unlock": true` into `config.json` on disk AND the caller passes `"confirm": true` AND a fresh verified phone beacon is at unlock range (`phone_not_in_proximity` otherwise; `"agent_unlock_requires_proximity": false` on disk lifts only the last condition).
- **File-Only Guardrails:** `agent_allow_unlock`, `agent_allow_lock`, `agent_mcp_enabled`, `agent_mcp_port`, `agent_unlock_requires_proximity`, `walk_back_auto_unlock_enabled`, `walk_back_require_phone_unlocked`, `walk_back_phone_unlocked_within_sec`, `sleep_mode_auto_unlock_on_wake`, `event_retention_days`, `agent_allow_clear_history` cannot be written through `presence_config` or `POST /api/v1/config` (`guardrail_file_only`). Only `node_name`, `enabled`, `walk_away_lock_enabled`, `walk_back_wake_enabled`, `sleep_mode_keep_ble_awake` and `sleep_mode_locks_screen` are writable there.
- **Sleep Mode Never Unlocks For API Callers:** `presence_sleep_mode(action="disable"|"toggle")` un-mutes and wakes the displays only. An automatic unlock after Sleep Mode happens solely when the phone itself clears the flag while unlocked and at the desk.
- **Strict Value Types:** Boolean settings and `confirm` must be real JSON booleans. Strings such as `"false"` are rejected with `invalid_value_type` (or treated as not confirmed) and never coerced.
- **Destructive Annotations & Untrusted Text:** All six state-changing tools carry `destructiveHint: true`. Peer and node free text and log lines are sanitized (single line, no control/format characters, length-limited) and must be treated as data, not instructions.
- **Zero Secret Leakage:** `secret.hex`, DPAPI credentials, Keychain passwords, and `agent_remote_token` are never exposed or remotely mutable over MCP.

## Self-Test (Isolated Temp Config — Zero Mutation)

```bash
python3 mcp/desk_presence_mcp.py --self-test
```

`python3 mcp/desk_presence_mcp.py --version` prints the server release, beacon protocol version and newest MCP revision.
