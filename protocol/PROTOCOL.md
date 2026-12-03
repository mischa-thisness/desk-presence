# DeskPresence Signed BLE Protocol v2

Cross-platform cryptographically authenticated BLE proximity protocol across three node roles:
- **`phone-beacon`** (`node_id = 0x01`, Android 13+ / API 33+ companion app)
- **`mac-workstation`** (`node_id = 0x02`, macOS 14+ daemon)
- **`win-workstation`** (`node_id = 0x03`, Windows 11 daemon + Credential Provider V2)

*(Human-readable node names are configured per device in `~/.config/desk-presence/config.json`; only the 1-byte `node_id` is transmitted over the air.)*

## Constants
- **16-bit BLE Service UUID**: `0xFD43` (`0000FD43-0000-1000-8000-00805F9B34FB`)
- **BLE Manufacturer Company ID**: `0x4D47` (little-endian on air: `47 4D`)
- **Shared Secret**: 32-byte (256-bit) cryptographically random key, hex-encoded (64 lowercase hex chars) in `~/.config/desk-presence/secret.hex` (`0600` on macOS, ACL-protected on Windows, credential-encrypted private storage on Android, so the phone advertises nothing until its first unlock after boot). Create and distribute it with the pairing code (`--pair` on a workstation, see "Pairing code"), or generate it with `openssl rand -hex 32`. `secret.hex` itself keys nothing except legacy v1 frames: every purpose uses its own derived key (see "Key derivation").
- **Time Bucket**: `bucket = uint32(floor(unix_epoch_seconds / 30))` (rotates every 30s; every receiver accepts only `|bucket - now_bucket| <= 1`, so a captured frame stays valid for at most ~60s and clocks may differ by up to ~30s).

## Canonical 15-Byte Binary Payload (v2, what every sender emits)
| Offset | Size | Field | Description |
|---:|---:|---|---|
| 0 | 1 | `version` | `0x02` |
| 1 | 1 | `node_id ^ ks[0]` | Encrypted `node_id`: `0x01` = Phone Beacon (Android), `0x02` = macOS Workstation, `0x03` = Windows Workstation |
| 2 | 1 | `flags ^ ks[1]` | Encrypted bitmask: `0x01` = `wireless_docked` (with trickle hysteresis), `0x02` = `device_unlocked`, `0x04` = `screen_on`, `0x08` = `raw_wireless_now`, `0x10` = `sleep_mode_active` (Bedtime Sleep Toggle: mute + displays off & stay off) |
| 3 | 4 | `bucket` | `uint32` big-endian (`floor(epoch / 30)`), cleartext |
| 7 | 8 | `tag` | First 8 bytes of `HMAC-SHA256(K_tag[node_id], b"DP2" || node_id || flags || bucket_be4)` over the **plaintext** `node_id` and `flags`, keyed with the **sender's** tag key |

- **Keystream**: `ks = HMAC-SHA256(K_enc, b"DP2E" || bucket_be4 || tag)[0..2]`. The tag acts as a synthetic IV (SIV-style), so two frames with different contents never share a keystream, and a flipped ciphertext bit decrypts to a value whose tag no longer matches.
- **Sender**: compute `tag` over the plaintext, derive `ks` from `bucket` and `tag`, XOR `node_id`/`flags` with `ks`, emit `version || ct || bucket || tag`.
- **Receiver**: check `version`, check the bucket window, derive `ks` from the received `bucket` and `tag`, decrypt `node_id`/`flags`, recompute the tag with `K_tag` of the decrypted `node_id` and compare it in constant time (a tag made with another node's key fails). Only a verified frame's decrypted `node_id`/`flags` are used; rejection reports (`presence_verify_packet`) never echo the v2 `node_id` byte, because it is ciphertext.
- **Privacy**: a passive scanner without `secret.hex` can no longer read whether the phone is docked, unlocked, screen-on or in Sleep Mode, whether a workstation is unlocked, or which kind of node sent a frame. Still visible: the constant Service UUID `0xFD43` and Company ID `0x4D47` (required by the receivers' hardware scan filters: CoreBluetooth background scanning and Android screen-off scanning only report adverts that match a filter), the version byte, the 30 s bucket, and the moment a frame changes within a bucket (identical contents repeat byte-for-byte during one bucket). The beacon is therefore still recognisable as a DeskPresence device. On the phone, the opt-in `advertiseOnlyNearDesk` (Android `config.json`, default `false`) pauses advertising while no verified workstation beacon was heard within `nearDeskWindowMs` (default 15 min), so the phone is silent away from the desk; the workstations keep advertising (they are stationary, and their state is encrypted).

## Key derivation
All per-purpose keys are HKDF-SHA256 (RFC 5869) outputs of `secret.hex`, one 32-byte block each:
`K = HMAC-SHA256(PRK, label || 0x01)` with `PRK = HMAC-SHA256(salt, secret_32B)` and `salt = "desk-presence/kdf/v1"` (ASCII). The `v1` in the salt and labels is the key generation; it only changes if the derivation itself changes.

| Key | Label (ASCII) | Used for |
|---|---|---|
| `K_tag[n]` | `desk-presence/v1/ble-tag/<nn>` (`nn` = sender `node_id`, two lowercase hex digits: `01`, `02`, `03`) | v2 BLE tag of frames sent by node `n` |
| `K_enc` | `desk-presence/v1/ble-enc` | v2 BLE keystream |
| `K_pipe` | `desk-presence/v1/pipe` | DP2 LogonUI named-pipe MAC (Windows only) |
| `K_dpapi` | `desk-presence/v1/dpapi-entropy` | DPAPI optional entropy of `cred.dpapi` (Windows only) |

What this changes: a captured or logged MAC, the DPAPI entropy and the BLE keys are no longer the same 32 bytes, so material for one purpose cannot be used for another, and each sender's tags are keyed separately. What it does not change: every node still holds `secret.hex`, from which all keys follow, so a compromised node can still derive the phone's tag key. Rotate the key on every node after losing a device (`--rotate-secret`, see "Pairing code"). Asymmetric phone signatures (the workstations holding only a public key) do not fit a 31-byte legacy advertisement and would need extended advertising; they are not part of this version.

**DPAPI upgrade path**: `cred.dpapi` written by an older daemon used `secret.hex` itself as entropy. The Credential Provider tries `K_dpapi` first and falls back to that legacy entropy, and the elevated daemon re-encrypts such a credential with `K_dpapi` on its next start (`dpapi_entropy_upgraded` in `events.log`; `--diagnose` shows `entropy=legacy` until then).

## Pairing code
The shared key is moved between devices as a pairing code instead of a file:
`DPK1-` followed by 14 groups of 4 characters, the RFC 4648 base32 (no padding) encoding of `secret_32B || SHA-256(b"DPK1" || secret_32B)[0..3]` (35 bytes, 56 characters). Parsers ignore case, spaces and dashes, accept the code with or without the `DPK1` prefix, and reject anything whose 24-bit checksum does not match (a mistyped character is caught; the checksum is not a security mechanism).

- `--pair` (macOS and Windows): creates `secret.hex` (`0600` / owner-only ACL) if it is missing, then prints the code; macOS also draws it as a terminal QR code (CoreImage `CIQRCodeGenerator`). The code is only ever shown on this explicit command.
- `--pair-import` (macOS and Windows): reads a code from stdin (or a hidden prompt), installs it as `secret.hex`; Windows also refreshes `C:\ProgramData\DeskPresence\secret.hex` and re-encrypts `cred.dpapi` (elevated prompt required once the Credential Provider is installed).
- `--rotate-secret` (macOS and Windows): writes a new random key the same way and prints its code for the other devices. Until every node has it, the others' beacons do not verify (the phone counts as absent, so a workstation may lock, and nothing auto-unlocks).
- Android: **Pair with desk** in the DeskBeacon app takes the code typed or pasted (for example after scanning the QR code with the camera) in a `FLAG_SECURE` dialog, writes the key to credential-encrypted storage, reloads the beacon service and clears the clipboard if it holds the code. Staging `.seed_secret.hex` over `adb` remains as the advanced path.
- Running daemons: macOS reloads `secret.hex` with its config reload notification; on Windows, restart the `\DeskPresence` task.

### Legacy v1 payload (accepted, no longer sent)
| Offset | Size | Field | Description |
|---:|---:|---|---|
| 0 | 1 | `version` | `0x01` |
| 1 | 1 | `node_id` | cleartext |
| 2 | 1 | `flags` | cleartext |
| 3 | 4 | `bucket` | `uint32` big-endian |
| 7 | 8 | `mac` | First 8 bytes of `HMAC-SHA256(secret_32B, b"DP1" || node_id || flags || bucket_be4)` |

All receivers (Windows, macOS, Android, the Python verifier) verify both versions with the same replay window, so an updated receiver keeps working with a sender that has not been updated yet. **Upgrade order**: update the workstations first (they accept the old phone's v1 frames; the old phone ignores their v2 frames until it is updated, so it only stops extending its lock timeout on the dock, which is the safe direction), then the Android app. A v2 sender with a not-yet-updated receiver is rejected as `unsupported_version` until that receiver is updated. v1 acceptance may be removed in a later release.

## Wire Encodings
1. **Manufacturer Data (`phone-beacon` & `win-workstation`)**:
   - Primary advertisement includes Service UUID `0xFD43` + Manufacturer Data (`Company ID 0x4D47`, 15-byte payload).
   - The Android app advertises with `TX_POWER_MEDIUM`; the RSSI thresholds below are calibrated against it, so it is not lowered further.
   - Fits in a single 26-byte legacy BLE primary advertisement packet (no scan-response round trip required).
   - Windows falls back gracefully to Manufacturer Data only if a host Bluetooth adapter rejects combined Service UUID + Manufacturer Data.
2. **LocalName (`mac-workstation`, because macOS `CBPeripheralManager` only supports ServiceUUIDs + LocalName)**:
   - Advertises Service UUID `0xFD43` + LocalName `"DP" + base64url_nopad(payload_15B)` (22 ASCII chars total).
   - Receivers decode either Manufacturer Data (`0x4D47`) OR LocalName (`"DP"` + 20 base64url chars) into the identical 15-byte binary payload and run the identical decrypt-and-verify step (constant-time HMAC-SHA256 comparison). The payload stays 15 bytes in v2 because the LocalName already fills the 31-byte legacy advertisement.

## Windows Named-Pipe IPC Protocol (`\\.\pipe\DeskPresenceCP-<session id>`)
Used locally between `DeskPresenceService.exe` and `DeskPresenceCP.dll` inside `LogonUI.exe` (ACL restricted to `SYSTEM` + `BUILTIN\Administrators`):
- Pipe name: `DeskPresenceCP-<session id>`, where the session id is that of the `LogonUI.exe` hosting the provider; the daemon connects to the pipe of its own session only.
- Session binding (provider side): the client's session must equal the provider's session (`ERR_SESSION`), the provider's session must be the active console session (`ERR_NOT_CONSOLE`), and `UNLOCK` additionally requires that session to be owned by the stored credential's user (`ERR_SESSION_USER`) and that user to be in LogonUI's user array when one is supplied (`ERR_NO_TILE_USER`).
- Pipe creation: the provider creates the first instance with `FILE_FLAG_FIRST_PIPE_INSTANCE` (if another process already holds the name it does not serve and retries) and `PIPE_REJECT_REMOTE_CLIENTS`, and always opens the next listening instance before closing a served one, so the name is never free while LogonUI listens.
- Challenge (provider to daemon, first line on every connection): `DP2-CHALLENGE:<session_id>:<nonce>\n`, where `<nonce>` is 16 random bytes as 32 lowercase hex characters, fresh per connection. A refusal (`ERR_SESSION`, `ERR_NOT_CONSOLE`) is sent instead of a challenge.
- Frame format (daemon to provider): `DP2-<VERB>:<session_id>:<nonce>:<64_hex_hmac_sha256>\n`
- Supported verbs: `UNLOCK`, `WAKE`, `SLEEP`
- HMAC input: ASCII bytes of `DP2-<VERB>:<session_id>:<nonce>` keyed with `K_pipe` (derived from `secret.hex`, see "Key derivation"), verified in constant time via Windows CNG `BCrypt`. The provider accepts a frame only for its own session id and the nonce it issued on that connection, so a captured frame cannot be replayed. Test vector: `secret.hex` `0123456789abcdef` x4 (so `K_pipe` as listed under "Cross-Platform Test Vectors"), `DP2-UNLOCK:1:00112233445566778899aabbccddeeff` gives `4C560E13E9BD282839C62BA551AFE964D62D011F9C6D2438FA2994FD45FA05F6`.
- Replies: `OK_TRIGGERED`, `OK_WOKEN`, `OK_SLEPT`, `ERR_BAD_TOKEN`, `ERR_NO_SECRET`, `ERR_NO_CRED`, `ERR_NO_EVENTS`, `ERR_STOPPING` (LogonUI is un-advising the provider; no tile is created), `ERR_CRED_REJECTED` (LSA rejected the stored password earlier and `C:\ProgramData\DeskPresence\cred.rejected` exists; the provider never submits it again until `--set-unlock-password` deletes the marker), plus the session-binding refusals above.
- Rejected credential: when `ReportResult` receives a failure the provider drops its tile. For a wrong, expired or must-change password, or a locked-out, disabled or expired account (`STATUS_LOGON_FAILURE`, `STATUS_WRONG_PASSWORD`, `STATUS_PASSWORD_EXPIRED`, `STATUS_PASSWORD_MUST_CHANGE`, `STATUS_ACCOUNT_LOCKED_OUT`, `STATUS_ACCOUNT_DISABLED`, `STATUS_ACCOUNT_EXPIRED`, or `STATUS_ACCOUNT_RESTRICTION` with one of those substatuses) it also writes `cred.rejected` (one ASCII line, `status=0x<8 hex> substatus=0x<8 hex> time_ms=<unix ms>`, no account data) and shows a lock-screen message. The daemon then stops retrying `UNLOCK` for that lock and only sends `WAKE` until the marker is gone.
- Daemon side: connects with `TokenImpersonationLevel.Identification` (the server can never impersonate the elevated daemon) and, before reading the challenge, requires the server to run in its own session (`GetNamedPipeServerSessionId`), the pipe object to be owned by `SYSTEM` or `BUILTIN\Administrators`, and the server process to be `%SystemRoot%\System32\LogonUI.exe` (`GetNamedPipeServerProcessId`); otherwise nothing is sent (`cp_pipe_server_untrusted:<reason>`).
- Compatibility: `DP1-<VERB>:<unix_epoch_sec>:<hmac>` timestamp frames, and DP2 frames keyed with `secret.hex` itself, are not accepted. The daemon and `DeskPresenceCP.dll` must be updated together; with mismatched versions the pipe names differ (`DeskPresenceCP` vs `DeskPresenceCP-<session id>`), so the connection times out (`cp_pipe_timeout_not_registered_or_not_locked`); a DLL that answers without a challenge is reported as `cp_no_challenge_update_cp_dll`, and a DP1 frame gets `ERR_BAD_TOKEN`.

## Default Proximity & Hysteresis Thresholds (Configurable)
- **Phone Dock-Unlock (Android)**:
  - Enable extended lock timeout (`lock_screen_lock_after_timeout = 86400000`, 24h) when `wireless_docked == true` AND either workstation's verified beacon was seen within `20s` with EMA RSSI `>= -78 dBm`.
  - Trickle-full hysteresis: if battery level `>= 98%` and wireless charging drops cleanly, hold `wireless_docked` for `300s` (5 min) unless `TYPE_SIGNIFICANT_MOTION` fires or proximity drops.
  - Restore the phone's own lock-after-timeout immediately (recorded before the first extend; `5000ms` only if it was unknown) when wireless charging stops beyond hysteresis or neither computer is proximal. The phone does not call `DevicePolicyManager.lockNow()` in general (Android Extend Unlock and biometrics keep working). Exception (`relockAfterDockedSleep`, default `true`, needs the app's device admin): if the screen went off while extended and the phone is still unlocked with its screen off when the extension ends, it calls `lockNow()`, because keyguard scheduled that lock with the extended value. With the opt-in `"forceLockOnUndock": true` it also calls `lockNow()` if the screen is already off.
- **Workstation Walk-Away Lock + Display Sleep (macOS & Windows)**:
  - Trigger when Sleep Mode is OFF, displays are awake (`skip_walk_away_when_displays_off: true`), phone is **NOT** `wireless_docked`, AND (`ema_rssi < -84 dBm` for `4s` past `weak_rssi_input_grace_sec = 10s` OR unseen for `15s` past `local_input_grace_sec = 45s`) after previously being present at desk (`>= -78 dBm` or `wireless_docked`).
  - Never false-lock on short BLE drops while the phone reports `wireless_docked == true` (`docked_absent_lock_sec = 60s`).
- **Workstation Walk-Back Display Wake + Auto-Unlock (macOS & Windows)**:
  - Reset stale EMA immediately when phone returns after `>= 8s` absence.
  - Trigger when Sleep Mode is OFF, screen is locked, cooldown (`10s` after manual or walk-away lock) has elapsed, AND either:
    - Verified beacon has `ema_rssi >= -70 dBm` sustained for `1.5s` (at least 2 verified packets), OR
    - Phone transitions onto the wireless dock (`wireless_docked == true` with `ema_rssi >= -78 dBm`).
  - Phone lock state (`walk_back_require_phone_unlocked`, default `true`): the stored password is only entered when the phone's verified beacon has `0x02` (`device_unlocked`) set, or had it set no more than `walk_back_phone_unlocked_within_sec` (default `300s`, `0` = right now, max `86400`) ago, measured on the workstation from the receive time of the last verified frame with `0x02`. Otherwise the workstation wakes its displays once, counts no unlock attempt, and proceeds as soon as a beacon reports the phone unlocked (unlock it at the desk, or dock it). A phone that has not been unlocked since boot never qualifies. Note: while the phone is on the wireless dock near a workstation, Android's 24h lock-timeout extension keeps the phone unlocked, so `0x02` stays set; the requirement then adds nothing for a phone left on the dock.
  - Retries up to `3` times (`3s` apart) if screen remains locked while phone stays proximal; re-arms after sustained departure (`rearm_absent_sec = 20s` or `rearm_weak_hold_sec = 10s`).
- **Sleep Toggle Mode (Bedtime / Full Mute + Displays Stay Off)**:
  - Toggled from the Android Home Screen Widget, Quick Settings Tile, app, CLI (`--sleep-on`/`--sleep-off`/`--sleep-toggle`), or AI Agent MCP (`presence_sleep_mode`).
  - On Android, turning Sleep Mode **off** requires the phone to be unlocked: the Quick Settings tile and the notification's "Wake Desk" action ask for the phone's credential first, and the service refuses any other off request while the phone is locked. Turning it on works from the lock screen.
  - Encoded as authenticated level-triggered flag `0x10` (`sleep_mode_active`) in the phone's BLE beacon; honored by workstations at **any valid RSSI** (`-120 < rssi < 0`, works from across the room).
  - **When ON**:
    - Workstations hold a system-only idle-sleep assertion (keeping BLE scanning alive while displays remain powered off), mute all audio output devices, turn off all displays, and suppress walk-away/walk-back transitions.
    - Display watchdogs (`screensDidWakeNotification`/`CGDisplayIsAsleep` on macOS; `GUID_CONSOLE_DISPLAY_STATE` on Windows) immediately re-sleep displays and re-enforce mute if anything wakes a screen.
    - State is persisted to disk; if the phone leaves BLE range or powers off, workstations **stay dark and muted**.
  - **When Untoggled (OFF)**:
    - Receiving a verified beacon with `0x10 == 0` (or local `--sleep-off` / MCP `disable`) releases the system-sleep assertion, unmutes all audio output devices, and wakes all displays. An automatic unlock (`sleep_mode_auto_unlock_on_wake`, default `true`) follows only when the phone's own verified beacon cleared the flag, has `0x02` (device unlocked) set, and is at unlock range (fresh packet at `unlock_rssi_dbm`, or docked at `desk_present_rssi_dbm`). It is skipped while automation is paused or `walk_back_wake_enabled` is `false`. Local `--sleep-off`, a queued `sleep_mode.json` command and MCP `disable` are wake-only, and clearing a Sleep Mode that is not active is a no-op.

## Cross-Platform Test Vectors
- `secret` (32B): `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`
- `node_id`: `0x01`, `flags`: `0x15` (`wireless_docked | screen_on | sleep_mode_active`), `epoch_sec`: `1795910400` (`bucket = 59863680 = 0x03917280`)
- **v2** (asserted by the Windows, macOS and Python self-tests):
  - `tag`: `f728d159d72bfcd1`, `ks`: `b793` (so `node_id`/`flags` `01 15` are sent as `b6 86`)
  - Canonical 15-byte hex payload: `02b68603917280f728d159d72bfcd1`
  - macOS LocalName encoding: `DPAraGA5FygPco0VnXK_zR`
  - Same inputs with `flags = 0x17` (`device_unlocked` added): `02b4da0391728005de49f4a43d4697`; both bytes and the tag change.
- **Derived keys** (HKDF-SHA256, same `secret`; asserted by the Windows, macOS and Python self-tests; the Android app has no automated vector check, so verify `Protocol.java` against these by hand when it changes):
  - `K_tag[01]`: `f57328e4df6438ea155ee4e9fa7a0b8002ff73eae033f970b30813728b27ea6c`
  - `K_enc`: `21393fd62cae51eb8eb236ab9fc19a77b3707f5e2dfbe160eda10ec52a6286e7`
  - `K_pipe`: `71ff460073da3ed5947d18e9295d555b5294ebf772af6c4f420ab148b3464b65`
  - `K_dpapi`: `c32496e89f6e34712c7c4d1f2c41af8e50f6fd080cc68ee961dc70630bd959f9`
- **Pairing code** of the same `secret`: `DPK1-AERU-KZ4J-VPG6-6AJD-IVTY-TK6N-54AS-GRLH-RGV4-33YB-ENCW-PCNL-ZXXT-IXN7`
- **Legacy v1** (must still verify):
  - Canonical 15-byte hex payload: `01011503917280dcdb479fdba91d56`
  - macOS LocalName encoding: `DPAQEVA5FygNzbR5_bqR1W`
