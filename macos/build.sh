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
  -framework CryptoKit \
  -framework IOKit \
  -framework LocalAuthentication \
  -framework Security \
  -o "$APP/Contents/MacOS/DeskPresence" \
  "$ROOT/Sources/Protocol.swift" \
  "$ROOT/Sources/DeskPresenceAgentServer.swift" \
  "$ROOT/Sources/main.swift"

cp "$ROOT/Info.plist" "$APP/Contents/Info.plist"

SIGN_ID="${CODESIGN_IDENTITY:-${SIGN_IDENTITY:-}}"
if [ -z "$SIGN_ID" ]; then
  SIGN_ID="$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/^[[:space:]]*[0-9]*)[[:space:]]*\([0-9A-Fa-f]\{40\}\)[[:space:]]*"Apple Development:.*".*/\1/p' | head -n1 || true)"
fi
if [ -n "$SIGN_ID" ]; then
  echo "==> Signing DeskPresence.app with stable Apple Development identity ($SIGN_ID)"
  codesign --force --deep --sign "$SIGN_ID" --identifier us.thisness.deskpresence "$APP"
else
  echo "==> Ad-hoc code signing DeskPresence.app (no Apple Development identity found)"
  codesign --force --deep --sign - --identifier us.thisness.deskpresence "$APP"
fi
codesign --verify --deep --strict "$APP"

launchctl bootout "gui/$(id -u)/us.thisness.deskpresence" 2>/dev/null || true
pkill -TERM -f "/Applications/DeskPresence.app/Contents/MacOS/DeskPresence" 2>/dev/null || true
sleep 0.5
rm -rf /Applications/DeskPresence.app
cp -R "$APP" /Applications/DeskPresence.app
mkdir -p "$HOME/.local/bin" "$HOME/.local/state/desk-presence" "$HOME/Library/LaunchAgents"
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
    <key>StandardOutPath</key>
    <string>$HOME/.local/state/desk-presence/stdout.log</string>
    <key>StandardErrorPath</key>
    <string>$HOME/.local/state/desk-presence/stderr.log</string>
</dict>
</plist>
EOF

launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "==> Done! LaunchAgent started (embedded MCP on http://127.0.0.1:18431/mcp)."
if [ -z "$SIGN_ID" ]; then
  echo "    Note: After rebuilding an ad-hoc signed app, verify permissions & Keychain access with:"
  echo "      desk-presence --diagnose"
  echo "    If keychain_readable_silently is false, re-run: desk-presence --set-unlock-password"
fi
