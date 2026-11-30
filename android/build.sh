#!/usr/bin/env zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
PLATFORM="$(ls -1 "$SDK"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -n 1)"
BUILD_TOOLS="$(ls -1d "$SDK"/build-tools/* 2>/dev/null | sort -V | tail -n 1)"

if [ -z "$PLATFORM" ] || [ -z "$BUILD_TOOLS" ]; then
  echo "Error: Set ANDROID_HOME / ANDROID_SDK_ROOT with an Android platform and build-tools installed." >&2
  exit 1
fi

if [ -d "/opt/homebrew/opt/openjdk@21/bin" ]; then
  export PATH="/opt/homebrew/opt/openjdk@21/bin:$PATH"
fi
export PATH="$BUILD_TOOLS:$PATH"

BUILD="$ROOT/build"
rm -rf "$BUILD"
mkdir -p "$BUILD/gen" "$BUILD/obj" "$BUILD/dex" "$BUILD/res_compiled" "$ROOT/dist"

echo "==> Compiling resources (aapt2)"
aapt2 compile --dir "$ROOT/res" -o "$BUILD/res_compiled/res.zip"
aapt2 link \
  -o "$BUILD/unsigned-unaligned.apk" \
  -I "$PLATFORM" \
  --manifest "$ROOT/AndroidManifest.xml" \
  --java "$BUILD/gen" \
  "$BUILD/res_compiled/res.zip"

echo "==> Compiling Java sources (javac)"
find "$ROOT/src" "$BUILD/gen" -name "*.java" > "$BUILD/sources.txt"
javac --release 17 -cp "$PLATFORM" -d "$BUILD/obj" @"$BUILD/sources.txt"

echo "==> Converting bytecode to DEX (d8)"
d8 --min-api 33 --lib "$PLATFORM" --output "$BUILD/dex" $(find "$BUILD/obj" -name "*.class")

echo "==> Packaging APK"
cp "$BUILD/unsigned-unaligned.apk" "$BUILD/with-dex.apk"
(cd "$BUILD/dex" && zip -q -u "$BUILD/with-dex.apk" classes*.dex)

zipalign -f 4 "$BUILD/with-dex.apk" "$BUILD/aligned.apk"

KEYSTORE="${DESKBEACON_KEYSTORE:-$HOME/.config/desk-presence/deskbeacon-release.keystore}"
KEYSTORE_PASS="${DESKBEACON_KEYSTORE_PASS:-deskbeacon-local}"
mkdir -p "$(dirname "$KEYSTORE")"
if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -v \
    -keystore "$KEYSTORE" \
    -alias deskbeacon \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass "$KEYSTORE_PASS" \
    -keypass "$KEYSTORE_PASS" \
    -dname "CN=DeskBeacon, O=DeskPresence, C=US" >/dev/null 2>&1
  chmod 600 "$KEYSTORE"
fi

echo "==> Signing APK (apksigner)"
apksigner sign \
  --ks "$KEYSTORE" \
  --ks-key-alias deskbeacon \
  --ks-pass "pass:$KEYSTORE_PASS" \
  --key-pass "pass:$KEYSTORE_PASS" \
  --out "$ROOT/dist/DeskBeacon.apk" \
  "$BUILD/aligned.apk"

apksigner verify --verbose "$ROOT/dist/DeskBeacon.apk" | head -n 5
ls -lh "$ROOT/dist/DeskBeacon.apk"
