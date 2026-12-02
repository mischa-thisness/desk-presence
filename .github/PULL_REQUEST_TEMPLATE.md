## Summary

<!-- What changed and why. -->

## Checklist

- [ ] Self-tests / harness cover the change (Windows `--self-test`, macOS `--self-test`, `python3 mcp/desk_presence_mcp.py --self-test`, `tests/windows/TestDeskPresenceCP.cpp` for Credential Provider changes).
- [ ] Spec and docs updated in the same PR when behaviour changed (`protocol/PROTOCOL.md`, `README.md`, `SECURITY.md`, `AGENTS.md`, `mcp/README.md`).
- [ ] Wire protocol, MCP tools and config keys stay in parity across Windows, macOS, Python and Android.
- [ ] No personal hostnames, addresses, secrets, `secret.hex`, `cred.dpapi` or live `config.json` committed.
