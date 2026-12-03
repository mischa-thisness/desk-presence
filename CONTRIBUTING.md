# Contributing to DeskPresence

Thank you for contributing to **DeskPresence**!

## Development Principles
1. **Zero Cloud & Zero Telemetry:** All proximity sensing, unlock signaling, and AI agent MCP/REST/SSE traffic must remain strictly local (BLE + loopback HTTP/IPC).
2. **Cross-Platform Wire Parity:** Any change to the 15-byte BLE protocol in `protocol/PROTOCOL.md` must stay bit-for-bit identical across:
   - `android/src/us/thisness/deskbeacon/Protocol.java`
   - `macos/Sources/Protocol.swift`
   - `windows/DeskPresenceService/Protocol.cs`
   - `mcp/desk_presence_mcp.py`
3. **Zero PII & Zero Secrets in Git:** Never commit personal hostnames, LAN/Tailscale IPs, serial numbers, passwords, `.keystore` files, `secret.hex`, `cred.dpapi`, or live `config.json` files. Use RFC 5737 / RFC 6598 documentation IPs (`192.168.1.x`, `100.64.0.x`) and generic node names (`phone-beacon`, `mac-workstation`, `win-workstation`) in docs and examples.
4. **AI-Native Parity:** Keep all 11 MCP tools, 4 resources, 3 prompts, OpenAPI 3.1 paths, and security guardrails synchronized across Windows (`AgentServer.cs`), macOS (`DeskPresenceAgentServer.swift`), and Python (`mcp/desk_presence_mcp.py`).
5. **Presence State Machine Parity:** Walk-away, walk-back and Sleep Mode decisions live only in `windows/DeskPresenceService/PresenceStateMachine.cs` and its line-for-line twin `macos/Sources/PresenceStateMachine.swift` (no OS calls: time is passed in, OS state comes through probes, side effects go out as intents). Change both together and add a row to `tests/fixtures/presence/scenarios.json`; both `--self-test` modes replay that table and fail on any difference.

## Running Local Checks Before Opening a PR

### Python MCP & Hygiene Self-Test (macOS / Windows / Linux)
```bash
python3 -m py_compile mcp/desk_presence_mcp.py
python3 mcp/desk_presence_mcp.py --self-test
python3 scripts/check-version.py
```

### Windows (.NET 10 + MSVC C++20)
```powershell
dotnet restore windows\DeskPresenceService\DeskPresenceService.csproj -r win-x64 --locked-mode
dotnet build windows\DeskPresenceService\DeskPresenceService.csproj -c Release --no-restore
.\windows\DeskPresenceService\bin\Release\net10.0-windows10.0.22621.0\DeskPresenceService.exe --self-test
```
The SDK is pinned by `global.json` (10.0.1xx or a later 10.0 feature band) and NuGet packages by
`windows/DeskPresenceService/packages.lock.json`; CI restores with `--locked-mode`. After changing a
`PackageReference`, run `dotnet restore windows\DeskPresenceService\DeskPresenceService.csproj -r win-x64 --force-evaluate`
and commit the updated lock file.

### Windows Credential Provider E2E harness (`tests/windows/TestDeskPresenceCP.cpp`)
CI runs this harness on a throwaway runner. It only accepts a **test build** of the DLL,
compiled with `/DDESKPRESENCE_CP_TEST_HOOKS`; that build reads
`DESKPRESENCE_CP_TEST_DATA_DIR` and `DESKPRESENCE_CP_TEST_PIPE_NAME`, which the harness sets
to a private `%TEMP%\DeskPresenceCP-test-*` directory (deleted afterwards) and a unique pipe
name. It never touches `C:\ProgramData\DeskPresence` or `\\.\pipe\DeskPresenceCP-<session>`, and it
exits with code `2` if given a production DLL. Never register the test DLL with LogonUI.
From a VS 2022 x64 Developer prompt:
```powershell
New-Item -ItemType Directory -Force windows\publish\cp | Out-Null
cl /nologo /O2 /MT /W4 /WX /sdl /guard:cf /EHsc /std:c++20 /LD /DUNICODE /D_UNICODE /DDESKPRESENCE_CP_TEST_HOOKS windows\DeskPresenceCP\DeskPresenceCP.cpp /Fe:windows\publish\cp\DeskPresenceCP-test.dll /Fo:windows\publish\cp\DeskPresenceCP-test.obj /link /guard:cf /CETCOMPAT /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /DEF:windows\DeskPresenceCP\DeskPresenceCP.def /IMPLIB:windows\publish\cp\DeskPresenceCP-test.lib advapi32.lib bcrypt.lib crypt32.lib ole32.lib secur32.lib shlwapi.lib user32.lib
cl /nologo /O2 /MT /EHsc /std:c++20 /DUNICODE /D_UNICODE tests\windows\TestDeskPresenceCP.cpp /Fe:windows\publish\cp\TestDeskPresenceCP.exe /Fo:windows\publish\cp\TestDeskPresenceCP.obj /link advapi32.lib bcrypt.lib crypt32.lib ole32.lib shlwapi.lib
.\windows\publish\cp\TestDeskPresenceCP.exe windows\publish\cp\DeskPresenceCP-test.dll
```

### macOS (Apple Silicon / Intel Swift)
```zsh
./macos/build.sh
desk-presence --self-test
```

### Android (API 33+ SDK + JDK 17/21)
```zsh
export DESKBEACON_KEYSTORE_PASS=...   # signing keystore password; no default (see README)
./android/build.sh
```

## Pull Requests
- Keep changes focused and include self-test coverage for any new guardrail, threshold, or MCP tool.
- Ensure GitHub Actions CI passes across macOS, Windows, Android, and Python MCP & PII hygiene jobs.
- CodeQL (`.github/workflows/codeql.yml`) and the gitleaks secret scan must stay clean. Never allowlist a real secret in `.gitleaks.toml`; only published test vectors and placeholders belong there.
- Workflow actions are pinned to full commit SHAs with the tag in a comment, and the workflow token is read-only. Keep both when adding a step; Dependabot proposes pin updates.

## Versions and Releases
- The release number lives only in `VERSION`. The Windows daemon reads it at build time; the Python, Swift and C# server constants, `macos/Info.plist`, `android/AndroidManifest.xml`, `windows/DeskPresenceCP/DeskPresenceCP.rc` and the README/llms.txt headings carry copies that `python3 scripts/check-version.py` checks (CI fails on any difference).
- To release: run `python3 scripts/check-version.py --set X.Y.Z` (it also raises the Android versionCode and macOS CFBundleVersion), move the `[Unreleased]` notes in `CHANGELOG.md` under a new `## [X.Y.Z] - YYYY-MM-DD` heading, commit, then tag that commit `vX.Y.Z`.
- Note every user-visible change, and every change to lock or unlock behaviour, under `[Unreleased]` in `CHANGELOG.md` in the same PR.
