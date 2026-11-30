#!/usr/bin/env zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "============================================================"
echo " DeskPresence — macOS Build & Live Hardware Verify"
echo "============================================================"

echo "\n[1/5] Building & installing /Applications/DeskPresence.app..."
./macos/build.sh
sleep 2

echo "\n[2/5] Running non-destructive self-tests (protocol, config, background-thread TIS)..."
desk-presence --self-test

echo "\n[3/5] Running live system diagnostics..."
desk-presence --diagnose

echo "\n[4/5] Testing Sleep Toggle Mode (mute + display sleep -> unmute + display wake)..."
echo "      Entering Sleep Mode for 4 seconds..."
desk-presence --sleep-on
sleep 4
echo "      Status during Sleep Mode:"
desk-presence --status | grep -E '"sleep_mode"|"audio_muted"|"displays_asleep"|"last_event"' || true
echo "      Exiting Sleep Mode (unmuting & waking displays)..."
desk-presence --sleep-off
sleep 2
desk-presence --status | grep -E '"sleep_mode"|"audio_muted"|"displays_asleep"|"last_event"' || true

echo "\n[5/5] Testing Hands-Free Lock -> Display Sleep -> Wake -> Auto-Unlock..."
echo "      Hands off keyboard/mouse for ~10 seconds!"
desk-presence --test-unlock

echo "\n============================================================"
echo " ALL MACOS VERIFICATION CHECKS COMPLETED!"
echo "============================================================"
