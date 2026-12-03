#!/usr/bin/env zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
# Pinned toolchain (matches targetSdkVersion in AndroidManifest.xml and CI); override via env.
ANDROID_PLATFORM="${ANDROID_PLATFORM:-android-35}"
ANDROID_BUILD_TOOLS="${ANDROID_BUILD_TOOLS:-35.0.0}"
PLATFORM="$SDK/platforms/$ANDROID_PLATFORM/android.jar"
BUILD_TOOLS="$SDK/build-tools/$ANDROID_BUILD_TOOLS"

if [ ! -f "$PLATFORM" ] || [ ! -d "$BUILD_TOOLS" ]; then
  echo "Error: $ANDROID_PLATFORM and build-tools $ANDROID_BUILD_TOOLS are required under ANDROID_HOME / ANDROID_SDK_ROOT ($SDK)." >&2
  echo "Install them with: sdkmanager \"platforms;$ANDROID_PLATFORM\" \"build-tools;$ANDROID_BUILD_TOOLS\"" >&2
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
# No built-in default: the password protects the APK signing key. It reaches keytool and
# apksigner through the environment, never on their command lines.
if [ -z "${DESKBEACON_KEYSTORE_PASS:-}" ]; then
  echo "Error: set DESKBEACON_KEYSTORE_PASS to the signing keystore password." >&2
  if [ -f "$KEYSTORE" ]; then
    echo "  $KEYSTORE already exists: use the password it was created with" >&2
    echo "  (keystores made by earlier builds use the old built-in default; see README, Android)." >&2
  else
    echo "  A new keystore is created at $KEYSTORE with that password." >&2
  fi
  exit 1
fi
export DESKBEACON_KEYSTORE_PASS
mkdir -p "$(dirname "$KEYSTORE")"
if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -v \
    -keystore "$KEYSTORE" \
    -alias deskbeacon \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass:env DESKBEACON_KEYSTORE_PASS \
    -keypass:env DESKBEACON_KEYSTORE_PASS \
    -dname "CN=DeskBeacon, O=DeskPresence, C=US" >/dev/null 2>&1
  chmod 600 "$KEYSTORE"
fi

echo "==> Signing APK (apksigner)"
apksigner sign \
  --ks "$KEYSTORE" \
  --ks-key-alias deskbeacon \
  --ks-pass env:DESKBEACON_KEYSTORE_PASS \
  --key-pass env:DESKBEACON_KEYSTORE_PASS \
  --out "$ROOT/dist/DeskBeacon.apk" \
  "$BUILD/aligned.apk"

apksigner verify --verbose "$ROOT/dist/DeskBeacon.apk" | head -n 5
ls -lh "$ROOT/dist/DeskBeacon.apk"
