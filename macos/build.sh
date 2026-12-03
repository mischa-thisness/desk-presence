#!/usr/bin/env zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
APP="$ROOT/dist/DeskPresence.app"
ARCH="$(uname -m)"
if [ "$ARCH" = "x86_64" ]; then
  TARGET="x86_64-apple-macosx14.0"
else
  TARGET="arm64-apple-macosx14.0"
fi

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "==> Compiling DeskPresence.app ($TARGET Swift + CoreBluetooth + CoreAudio + CryptoKit + MCP)"
swiftc -O -target "$TARGET" \
  -framework AppKit \
  -framework ApplicationServices \
  -framework Carbon \
  -framework CoreAudio \
  -framework CoreBluetooth \
  -framework CoreGraphics \
  -framework CoreImage \
  -framework CryptoKit \
  -framework IOKit \
  -framework LocalAuthentication \
  -framework OpenDirectory \
  -framework Security \
  -o "$APP/Contents/MacOS/DeskPresence" \
  "$ROOT/Sources/Protocol.swift" \
  "$ROOT/Sources/DeskPresenceAgentServer.swift" \
  "$ROOT/Sources/PresenceStateMachine.swift" \
  "$ROOT/Sources/main.swift"

cp "$ROOT/Info.plist" "$APP/Contents/Info.plist"
# Record the commit this build came from (build_version in status.json, /api/v1/status, service_started).
GIT_SHA="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || true)"
if [ -n "$GIT_SHA" ]; then
  /usr/libexec/PlistBuddy -c "Add :DPGitCommit string $GIT_SHA" "$APP/Contents/Info.plist"
fi

# Hardened Runtime (--options runtime) makes dyld ignore DYLD_INSERT_LIBRARIES and similar variables and
# turns on library validation, so another process running as you cannot load code into the binary that
# holds the Keychain unlock password and the Accessibility grant. No entitlements are added on purpose:
# never add com.apple.security.cs.allow-dyld-environment-variables or disable-library-validation.
# Set DESK_PRESENCE_SIGN_IDENTITY to a "Developer ID Application: ..." identity to sign with your Team ID
# (notarize the result yourself); the default "-" is an ad-hoc signature.
SIGN_IDENTITY="${DESK_PRESENCE_SIGN_IDENTITY:--}"
if [ "$SIGN_IDENTITY" = "-" ]; then
  echo "==> Ad-hoc code signing DeskPresence.app (Hardened Runtime)"
  codesign --force --options runtime --sign - --identifier us.thisness.deskpresence "$APP"
else
  echo "==> Code signing DeskPresence.app as '$SIGN_IDENTITY' (Hardened Runtime, secure timestamp)"
  codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" --identifier us.thisness.deskpresence "$APP"
fi
codesign --verify --strict "$APP"
SIGN_INFO="$(codesign -dv "$APP" 2>&1)"
if [[ "$SIGN_INFO" != *"flags="*"runtime"* ]]; then
  echo "ERROR: DeskPresence.app is not signed with Hardened Runtime; not installing it." >&2
  exit 1
fi

rm -rf /Applications/DeskPresence.app
cp -R "$APP" /Applications/DeskPresence.app
mkdir -p "$HOME/.local/bin" "$HOME/.local/state/desk-presence" "$HOME/.config/desk-presence" "$HOME/Library/LaunchAgents"
# Config and state hold the shared key, tokens and the presence history: owner-only.
chmod 700 "$HOME/.local/state/desk-presence" "$HOME/.config/desk-presence"
for f in "$HOME/.local/state/desk-presence/stdout.log" "$HOME/.local/state/desk-presence/stderr.log" "$HOME/.config/desk-presence/secret.hex"; do
  if [ -f "$f" ]; then chmod 600 "$f"; fi
done
ln -sf /Applications/DeskPresence.app/Contents/MacOS/DeskPresence "$HOME/.local/bin/desk-presence"

echo "==> Installing LaunchAgent"
PLIST="$HOME/Library/LaunchAgents/us.thisness.deskpresence.plist"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>us.thisness.deskpresence</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Applications/DeskPresence.app/Contents/MacOS/DeskPresence</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ProcessType</key>
    <string>Interactive</string>
    <!-- 63 = octal 077: files the daemon and launchd create (including the logs below) are owner-only. -->
    <key>Umask</key>
    <integer>63</integer>
    <key>StandardOutPath</key>
    <string>$HOME/.local/state/desk-presence/stdout.log</string>
    <key>StandardErrorPath</key>
    <string>$HOME/.local/state/desk-presence/stderr.log</string>
</dict>
</plist>
EOF

# Reload the agent: bootout returns before launchd has finished tearing the old job down, and bootstrapping
# while it is still there fails with "Input/output error 5". Wait until the job is gone (up to 15 s), then
# bootstrap with a few retries; the last attempt shows launchctl's error and stops the script.
LAUNCH_DOMAIN="gui/$(id -u)"
LAUNCH_LABEL="us.thisness.deskpresence"
if launchctl print "$LAUNCH_DOMAIN/$LAUNCH_LABEL" >/dev/null 2>&1; then
  launchctl bootout "$LAUNCH_DOMAIN/$LAUNCH_LABEL" 2>/dev/null || true
  for _wait in {1..75}; do
    launchctl print "$LAUNCH_DOMAIN/$LAUNCH_LABEL" >/dev/null 2>&1 || break
    sleep 0.2
  done
fi
BOOTSTRAPPED=0
for _try in {1..4}; do
  if launchctl bootstrap "$LAUNCH_DOMAIN" "$PLIST" 2>/dev/null; then
    BOOTSTRAPPED=1
    break
  fi
  sleep 1
done
if [[ "$BOOTSTRAPPED" -eq 0 ]]; then
  if launchctl print "$LAUNCH_DOMAIN/$LAUNCH_LABEL" >/dev/null 2>&1; then
    # The old job never finished tearing down: restart it in place so the new binary runs.
    launchctl kickstart -k "$LAUNCH_DOMAIN/$LAUNCH_LABEL"
  else
    launchctl bootstrap "$LAUNCH_DOMAIN" "$PLIST"
  fi
fi
echo "==> Done! LaunchAgent started (embedded MCP on http://127.0.0.1:18431/mcp)."
echo "    Note: After rebuilding an ad-hoc signed app, verify permissions & Keychain access with:"
echo "      desk-presence --diagnose"
echo "    If keychain_readable_silently is false, re-run: desk-presence --set-unlock-password"
