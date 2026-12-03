# DeskPresence on-disk file formats

This document defines the files the Windows daemon (`windows/DeskPresenceService`), the macOS daemon
(`macos/Sources`) and the Python MCP server (`mcp/desk_presence_mcp.py`) share on one machine. Every
writer must produce exactly this format; every reader must accept it plus the legacy variants listed
under each file. The BLE wire format is in [PROTOCOL.md](PROTOCOL.md).

## Locations

| Directory | Default | Override |
|---|---|---|
| Config dir | `~/.config/desk-presence` (`%USERPROFILE%\.config\desk-presence` on Windows) | `DESK_PRESENCE_CONFIG_DIR` |
| State dir | macOS: `~/.local/state/desk-presence`; Windows and Linux: the config dir | `DESK_PRESENCE_STATE_DIR` |

The daemons, their CLI flags (`--pause`, `--resume`, `--sleep-*`, `--status`, `--diagnose`) and the
Python server all resolve the directories the same way, so a CLI command always acts on the files the
running daemon uses.

The Windows service started by the elevated `\DeskPresence` task ignores `DESK_PRESENCE_CONFIG_DIR` (the
user environment is writable without elevation) and refuses a config dir that is, or sits below, a
junction, symlink or mount point inside the user profile. Any elevated CLI command behaves the same, so
run commands that must act on the daemon's files without the override.

| File | Dir | Written by | Read by |
|---|---|---|---|
| `config.json` | config | daemons, CLI `--pause`/`--resume`, Python tools, the user | all |
| `secret.hex` | config | the user, or the desktop CLIs on an explicit `--pair` / `--pair-import` / `--rotate-secret` (never the daemons or agent APIs) | all; Windows copies it to `C:\ProgramData\DeskPresence\secret.hex` |
| `agent_token` | config | the first daemon or Python server to start | all |
| `status.json` | state | the running daemon only | CLI `--status`/`--diagnose`, Python fallback |
| `sleep_mode.json` | state | daemons, CLI `--sleep-*`, Python fallback | daemons, Python fallback |
| `events.log` | state | daemons, Python fallback (append) | Python fallback, `presence_events` |
| `saved_volumes.json` | state (macOS only) | the macOS daemon, while Sleep Mode has zeroed an output that has no hardware mute (`{"<CoreAudio device UID>": <volume 0-1>}`); deleted once every saved volume is restored | the macOS daemon on wake, also after a restart during Sleep Mode |
| `credential_rejected` | state (macOS only) | the macOS daemon, when the login window rejected the stored Keychain password; deleted by `--set-unlock-password` / `--clear-unlock-password` | the macOS daemon (no password is typed while it exists) |

Windows keeps the matching marker next to the DPAPI credential, as `C:\ProgramData\DeskPresence\cred.rejected`
(written by the Credential Provider, see `PROTOCOL.md`). Both contain one line of status codes and a time, never
account data or the password.

The Android app keeps its own private configuration in credential-encrypted app storage. It is not
one of these shared files and uses its own (camelCase) keys.

## Encoding rules (all JSON files)

- UTF-8 **without** a byte-order mark. Readers must still accept a leading UTF-8 BOM, because Windows
  builds before this specification wrote one.
- LF line endings and a trailing newline. Readers must accept CRLF.
- Two-space indented JSON; key order is not significant.
- The top-level value is a JSON object.
- Keys are **snake_case**. Readers match keys after removing underscores and lower-casing, so the
  PascalCase keys written by older Windows builds (`LockRssiDbm`) and the camelCase keys written by
  older macOS builds (`lockRssiDbm`) still load.
- Writes are atomic: write `<name>.tmp` in the same directory, then rename over the target.

## `config.json`

Schema: [config.schema.json](config.schema.json). A fully commented example is
[config/config.example.json](../config/config.example.json).

Rules for writers:

1. **Never overwrite a file that does not parse.** If `config.json` exists but is not a JSON object
   (a missing quote or brace, a stray comma, a BOM-less UTF-16 file), every writer refuses to save. The
   daemons keep the last good configuration in memory, log `config_parse_error` to `events.log`, report
   `config_parse_error` under `issues` in `presence_diagnostics`, and return `config_parse_error` from
   every mutating API call until the file parses again. CLI `--pause`/`--resume` exit with status 1.
   A daemon that starts on a broken file has no last good configuration, so it fails closed: it runs on
   the defaults with `agent_mcp_enabled`, `agent_allow_lock`, `agent_allow_unlock`,
   `walk_back_auto_unlock_enabled` and `sleep_mode_auto_unlock_on_wake` set to `false`.
   The Python fallback keeps no configuration between calls, so it fails closed instead: until the file
   parses, it reads `agent_mcp_enabled`, `agent_allow_lock` and `agent_allow_unlock` as `false` rather
   than falling back to its defaults.
2. **Merge, do not replace.** A save starts from the parsed file on disk. For each known setting the
   writer updates every existing key that matches it (in whatever spelling the file already uses) and
   adds the setting in snake_case only if no spelling of it exists. Keys the writer does not know are
   kept unchanged. A new file is written entirely in snake_case.
3. Values have the JSON types in the schema. Readers ignore a value of the wrong type (for example the
   string `"false"`) and use the default instead; a guardrail can therefore never be switched on by a
   mistyped value.

## `secret.hex`

Exactly 64 hexadecimal characters (the 256-bit key), optionally followed by a newline. Readers trim
surrounding whitespace and a leading BOM, and accept upper or lower case. Windows `--sync-system-secret`
parses the user's file (whatever its encoding) and writes the system copy as 64 lower-case ASCII hex
characters plus LF, because the Credential Provider reads that copy as raw ASCII. `--pair`,
`--pair-import` and `--rotate-secret` write the file the same way (64 lower-case hex characters plus LF,
`0600` on macOS, an owner + SYSTEM + Administrators ACL on Windows, replaced atomically). To create it by
hand, use `openssl rand -hex 32`, or in PowerShell 7
`[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLower() | Set-Content -Encoding ascii <path>`.
Avoid `>` redirection in Windows PowerShell 5.1, which writes UTF-16.

## `agent_token`

32 to 128 characters from `[0-9A-Za-z_-]` (64 hex characters as generated), optionally followed by a
newline, ASCII. Owner-only permissions. See the README for rotation.

## `status.json`

Written by the running daemon about once per second. snake_case keys; `timestamp_ms` (Unix epoch
milliseconds) is always present and lets readers judge staleness. `version` (the release number) and
`build_version` (the release number plus `+<git commit>` when the build recorded one) say which build is
running; `/api/v1/status` reports the same two keys. `protocol_version` is the BLE beacon payload version the
node sends (currently `2`). The Android app's `status.json` also carries `version` (its versionName) and
`protocol_version`. Readers treat any other key as optional.

## `sleep_mode.json`

```json
{
  "local_override_until_remote_clear": false,
  "pending_local_command": "",
  "sleep_mode_active": true,
  "sleep_mode_from_remote": false,
  "updated_at_ms": 1795910400000
}
```

`pending_local_command` is `""`, `"on"`, `"off"` or `"toggle"`; the daemon executes it and writes the
file back with an empty command. Readers also accept the PascalCase (`SleepModeActive`) and camelCase
(`sleepModeActive`) keys older builds wrote.

## `events.log`

UTF-8 text, one event per line: `[YYYY-MM-DDTHH:MM:SS.fffZ] <event>` with a culture-invariant UTC
timestamp. Rotated to `events.log.1` at 1 MiB.

Failures the daemons catch and continue from are logged as `<LEVEL> <component>: <exception type>:
<message>`, where LEVEL is `WARN` (the daemon carried on) or `FATAL` (an unhandled exception that ends
the process). The message is one bounded line with the user profile path replaced; it never carries
secrets, tokens or passwords. Ordinary events keep the plain `<event>` form.

Retention: every writer drops lines whose timestamp is older than `event_retention_days` (config,
default 14, clamped to 1-365) from `events.log` and `events.log.1` at least once an hour, and deletes a
file with no line left. The comparison is on the timestamp text, so older local-time lines
(`[YYYY-MM-DD HH:MM:SS]`) expire by date too; lines without a leading date are kept. Retention is not
applied before `config.json` has been read successfully, so a longer configured window is never cut to
the default.

Purge: `--clear-history` (both daemons and the Python server) and the MCP tool `presence_clear_history`
(file-only opt-in `agent_allow_clear_history`, `confirm: true`) delete both files and then append one
`history_cleared source=cli|agent` line.

## Interoperability tests

`tests/fixtures/config/` holds config files in every key style and encoding that has been written in
the wild (snake_case, camelCase, PascalCase, PascalCase with a BOM) plus an invalid file.
`expected.json` lists the canonical values every reader must produce. The Python (`--self-test`),
Windows (`DeskPresenceService.exe --self-test`) and macOS (`DeskPresence --self-test`) self-tests all
decode these fixtures and compare the results, so CI fails if any implementation drifts. Run the
self-tests from the repository root (or from the build output inside it) so they can find the fixtures.
