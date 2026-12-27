#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

VERSION="${1:-$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' Cargo.toml)}"
VERSION="${VERSION#v}"
PROFILE="${VARD_PROFILE:-release}"
OUT_DIR="${VARD_OUT_DIR:-$REPO_ROOT/dist}"
ARCH="$(uname -m)"

if [[ "${VARD_SKIP_BUILD:-0}" != "1" ]]; then
  echo "Building vard-desktop and vard-desktop-thin (profile=$PROFILE)..."
  if [[ "$PROFILE" == "release" ]]; then
    cargo build --release -p vard-desktop -p vard-desktop-thin
  else
    cargo build --profile "$PROFILE" -p vard-desktop -p vard-desktop-thin
  fi
fi

if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  TARGET_DIR="$CARGO_TARGET_DIR"
else
  TARGET_DIR="$(cargo metadata --format-version 1 --no-deps 2>/dev/null | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
  TARGET_DIR="${TARGET_DIR:-$REPO_ROOT/target}"
fi

PROFILE_DIR="$TARGET_DIR/$PROFILE"
THIN_BIN="$PROFILE_DIR/vard-desktop-thin"
DESKTOP_DYLIB="$PROFILE_DIR/libvard_desktop.dylib"

for f in "$THIN_BIN" "$DESKTOP_DYLIB"; do
  if [[ ! -f "$f" ]]; then
    echo "Required macOS build artifact missing: $f" >&2
    exit 1
  fi
done

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
BUNDLE_NAME="vard-${VERSION}-macos-${ARCH}"
STAGE_DIR="$OUT_DIR/${BUNDLE_NAME}-stage"
APP_BUNDLE="$STAGE_DIR/Vard.app"

rm -rf "$STAGE_DIR"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cp "$THIN_BIN" "$APP_BUNDLE/Contents/MacOS/vard-desktop-thin"
cp "$DESKTOP_DYLIB" "$APP_BUNDLE/Contents/MacOS/libvard_desktop.dylib"

# Keep a shared libghostty-vt beside the desktop library when a toolchain produced one.
# The current macOS build links Ghostty statically, so this loop is normally empty.
macos_library_dirs=("$PROFILE_DIR")
if [[ -n "${GHOSTTY_VT_LIB_DIR:-}" ]]; then
  macos_library_dirs+=("$GHOSTTY_VT_LIB_DIR" "$GHOSTTY_VT_LIB_DIR/lib")
fi
for search_dir in "${macos_library_dirs[@]}"; do
  [[ -d "$search_dir" ]] || continue
  shopt -s nullglob
  for ghostty_lib in "$search_dir"/libghostty-vt*.dylib; do
    cp -a "$ghostty_lib" "$APP_BUNDLE/Contents/MacOS/"
  done
  shopt -u nullglob
done

chmod +x "$APP_BUNDLE/Contents/MacOS/vard-desktop-thin"
cp "$REPO_ROOT/assets/brand/vard.icns" "$APP_BUNDLE/Contents/Resources/vard.icns"
cp "$REPO_ROOT/LICENSE" "$APP_BUNDLE/Contents/Resources/LICENSE"

cat >"$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>Vard</string>
  <key>CFBundleExecutable</key>
  <string>vard-desktop-thin</string>
  <key>CFBundleIconFile</key>
  <string>vard.icns</string>
  <key>CFBundleIdentifier</key>
  <string>dev.vard.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Vard</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

# Smoke-test staged thin launcher before signing/packaging.
DYLD_LIBRARY_PATH="$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/MacOS/vard-desktop-thin" --list-scenes >/dev/null

SIGN_ID="${APPLE_SIGN_IDENTITY:--}"
codesign --force --deep --sign "$SIGN_ID" "$APP_BUNDLE"

# Build uniform thin-launcher runtime update payload (.zip) from signed runtime libraries.
RUNTIME_STAGE="$OUT_DIR/${BUNDLE_NAME}-runtime-stage"
RUNTIME_ZIP="$OUT_DIR/${BUNDLE_NAME}-runtime.zip"
rm -rf "$RUNTIME_STAGE" "$RUNTIME_ZIP"
mkdir -p "$RUNTIME_STAGE"
cp -L "$APP_BUNDLE/Contents/MacOS/libvard_desktop.dylib" "$RUNTIME_STAGE/"
shopt -s nullglob
for ghostty_lib in "$APP_BUNDLE/Contents/MacOS"/libghostty-vt*.dylib; do
  cp -L "$ghostty_lib" "$RUNTIME_STAGE/"
done
shopt -u nullglob
(
  cd "$RUNTIME_STAGE"
  zip -q -r "$RUNTIME_ZIP" .
)
rm -rf "$RUNTIME_STAGE"

ln -s /Applications "$STAGE_DIR/Applications"
DMG_PATH="$OUT_DIR/${BUNDLE_NAME}.dmg"
rm -f "$DMG_PATH"
hdiutil create -volname "Vard ${VERSION}" -srcfolder "$STAGE_DIR" -ov -format UDZO "$DMG_PATH"

TAR_PATH="$OUT_DIR/${BUNDLE_NAME}.tar.gz"
rm -f "$TAR_PATH"
tar -C "$STAGE_DIR" -czf "$TAR_PATH" "Vard.app"

rm -rf "$STAGE_DIR"

(
  cd "$OUT_DIR"
  shasum -a 256 "$(basename "$DMG_PATH")" "$(basename "$TAR_PATH")" "$(basename "$RUNTIME_ZIP")" > SHA256SUMS.txt
)

echo "[OK] Created macOS artifacts:"
ls -lh "$DMG_PATH" "$TAR_PATH" "$RUNTIME_ZIP" "$OUT_DIR/SHA256SUMS.txt"
