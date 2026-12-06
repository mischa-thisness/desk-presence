# Contributing to DeskPresence

Thank you for contributing to **DeskPresence**!

## Development Principles
1. **Direct BLE & Loopback Boundary:** Keep all proximity sensing, unlock signaling, and MCP/REST/SSE traffic on direct BLE advertisements and loopback HTTP/IPC without external relays or telemetry.
2. **Cross-Platform Wire Parity:** Any change to the 15-byte BLE protocol in `protocol/PROTOCOL.md` must stay bit-for-bit identical across:
   - `android/src/us/thisness/deskbeacon/Protocol.java`
   - `macos/Sources/Protocol.swift`
   - `windows/DeskPresenceService/Protocol.cs`
   - `mcp/desk_presence_mcp.py`
3. **Zero PII & Zero Secrets in Git:** Never commit personal hostnames, LAN/Tailscale IPs, serial numbers, passwords, `.keystore` files, `secret.hex`, `cred.dpapi`, or live `config.json` files. Use RFC 5737 / RFC 6598 documentation IPs (`192.168.1.x`, `100.64.0.x`) and generic node names (`phone-beacon`, `mac-workstation`, `win-workstation`) in docs and examples.
4. **AI-Native Parity:** Keep all 10 MCP tools, 4 resources, 3 prompts, OpenAPI 3.1 paths, and security guardrails synchronized across Windows (`AgentServer.cs`), macOS (`DeskPresenceAgentServer.swift`), and Python (`mcp/desk_presence_mcp.py`).

## Running Local Checks Before Opening a PR

### Python MCP & Hygiene Self-Test (macOS / Windows / Linux)
```bash
python3 -m py_compile mcp/desk_presence_mcp.py
python3 mcp/desk_presence_mcp.py --self-test
```

### Windows (.NET 8 + MSVC C++20)
```powershell
dotnet build windows\DeskPresenceService\DeskPresenceService.csproj -c Release
.\windows\DeskPresenceService\bin\Release\net8.0-windows10.0.22621.0\DeskPresenceService.exe --self-test
```

### macOS (Apple Silicon / Intel Swift)
```zsh
./macos/build.sh
desk-presence --self-test
```

### Android (API 33+ SDK + JDK 17/21)
```zsh
./android/build.sh
```

## Pull Requests
- Keep changes focused and include self-test coverage for any new guardrail, threshold, or MCP tool.
- Ensure GitHub Actions CI passes across macOS, Windows, Android, and Python MCP & PII hygiene jobs.
