# MCP & AI Agent Integration (`desk-presence` v1.4.2)

`desk-presence` ships with an embedded **Streamable HTTP MCP, REST v1, OpenAPI 3.1, and SSE proximity control server** (`127.0.0.1:18431`). Whenever `DeskPresence.app` (macOS) or `DeskPresenceService.exe` (Windows 11) is running — or when running the standalone Python server — it exposes:

- **Embedded Streamable HTTP MCP:** `POST http://127.0.0.1:18431/mcp` (zero runtime dependencies)
- **Universal Stdio & HTTP MCP:** `python3 mcp/desk_presence_mcp.py` (macOS / Windows / Linux, pure Python 3.9+ stdlib, zero pip packages; proxies live `:18431/mcp` with full standalone config/IPC/HMAC fallback)
- **Local REST API v1 + OpenAPI 3.1:** `GET http://127.0.0.1:18431/openapi.json` & `/api/v1/*`
- **Live Server-Sent Events (SSE):** `GET http://127.0.0.1:18431/api/v1/events`
- **Agent Discovery Manifest:** `GET http://127.0.0.1:18431/.well-known/agent.json`

Override the port or auth token via environment variables `DESK_PRESENCE_MCP_PORT`, `DESK_PRESENCE_URL`, and `DESK_PRESENCE_TOKEN`.

---

## 1-Step Client Setup

### Option A — Embedded Streamable HTTP MCP (Recommended · Zero Dependencies)
Works with **Antigravity, Cursor, Claude Code, Codex, Windsurf, OpenAI Agents SDK**:
```json
{
  "mcpServers": {
    "desk-presence": {
      "url": "http://127.0.0.1:18431/mcp"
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
      "url": "http://127.0.0.1:18431/mcp"
    }
  }
}
```

### Option B — Universal Stdio MCP (Claude Desktop / Offline Fallback / Linux)
Pure Python 3.9+ stdlib (zero pip installs):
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

### Standalone HTTP Mode (Headless / Daemon Closed)
```bash
python3 mcp/desk_presence_mcp.py --http --port 18431
```

---

## MCP Capabilities

### 10 Tools (with MCP Annotations & `structuredContent`)

| Tool | Read-Only | Destructive | What It Controls |
|---|---:|---:|---|
| `presence_status` | Yes | No | Unified live proximity state, smoothed BLE RSSI, beacon age, lock/sleep state, peers, thresholds, guardrails |
| `presence_events` | Yes | No | Recent proximity transitions, walk-away locks, walk-back wakes/unlocks, sleep mode changes, anomaly logs |
| `presence_sleep_mode` | No | No | `get` / `enable` / `disable` / `toggle` Bedtime Sleep Mode (mute all outputs + displays dark + BLE awake) |
| `presence_pause` | No | No | `status` / `pause` (optional `duration_minutes` auto-resume) / `resume` proximity auto-lock |
| `presence_thresholds` | No | No | Inspect or tune RSSI hysteresis (`lock_rssi_dbm`, `unlock_rssi_dbm`, `desk_present_rssi_dbm`) & timers |
| `presence_power_action` | No | Yes | `lock`, `display_off`, `wake`, or `unlock` (**strictly gated** by `agent_allow_unlock: true` + `confirm: true`) |
| `presence_peers` | No | No | `list` / `upsert` / `remove` configured workstation and mobile beacon nodes in `config.json` |
| `presence_verify_packet` | Yes | No | Cryptographically verify a 15B hex payload, 17B mfg frame, or macOS `DP...` LocalName via HMAC-SHA256 |
| `presence_config` | No | No | `get` sanitized `config.json` (secrets redacted) or `set` non-secret daemon & guardrail fields |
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
# Live unified status
curl -s http://127.0.0.1:18431/api/v1/status

# Enable Bedtime Sleep Mode
curl -s -X POST http://127.0.0.1:18431/api/v1/sleep-mode \
  -H "Content-Type: application/json" \
  -d '{"action":"enable"}'

# Pause proximity auto-lock for 30 minutes
curl -s -X POST http://127.0.0.1:18431/api/v1/pause \
  -H "Content-Type: application/json" \
  -d '{"action":"pause","duration_minutes":30}'

# Verify a signed BLE beacon frame (PROTOCOL.md test vector)
curl -s -X POST http://127.0.0.1:18431/api/v1/verify-packet \
  -H "Content-Type: application/json" \
  -d '{"local_name":"DPAQEVA5FygNzbR5_bqR1W","now_epoch_sec":1795910410}'

# Subscribe to real-time SSE proximity/power updates
curl -N http://127.0.0.1:18431/api/v1/events
```

---

## Safety & Security Guardrails

- **Loopback-Only Default & DNS-Rebinding Guard (`127.0.0.1:18431`):** Rejects any browser `Origin:` header (`403 browser_origin_forbidden`) and returns `Cache-Control: no-store`. On Windows, `DeskPresenceService` additionally enforces a strict `Host:` header allowlist (`127.0.0.1`, `localhost`, `::1` on loopback; IP literals / `*.ts.net` on authenticated remote peers) and rejects duplicate or untrusted `Host:` headers (`403 invalid_host_header`) against localhost DNS rebinding.
- **Constant-Time Remote Auth:** Optional `"agent_remote_token"` in `config.json` (or `DESK_PRESENCE_TOKEN` env var) enforces constant-time `Authorization: Bearer <token>` on remote requests.
- **Master Kill Switch (`agent_mcp_enabled`, default `true`):** Set `"agent_mcp_enabled": false` in `~/.config/desk-presence/config.json` to immediately return `503` on `/mcp` and `/api/v1/*`.
- **Double-Gated Unlock (`agent_allow_unlock`, default `false`):** `presence_power_action(action="unlock")` is blocked by default unless you explicitly opt in (`"agent_allow_unlock": true`) AND the caller passes `"confirm": true`.
- **Zero Secret Leakage:** `secret.hex`, DPAPI credentials, Keychain passwords, and `agent_remote_token` are never exposed or remotely mutable over MCP.

## Self-Test (Isolated Temp Config — Zero Mutation)

```bash
python3 mcp/desk_presence_mcp.py --self-test
```
