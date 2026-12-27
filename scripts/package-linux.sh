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
DESKTOP_SO="$PROFILE_DIR/libvard_desktop.so"

for f in "$THIN_BIN" "$DESKTOP_SO"; do
  if [[ ! -f "$f" ]]; then
    echo "Required Linux build artifact missing: $f" >&2
    exit 1
  fi
done

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
BUNDLE_NAME="vard-${VERSION}-linux-${ARCH}"
STAGE_DIR="$OUT_DIR/${BUNDLE_NAME}"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

cp "$THIN_BIN" "$STAGE_DIR/vard-desktop-thin"
cp "$DESKTOP_SO" "$STAGE_DIR/libvard_desktop.so"
chmod +x "$STAGE_DIR/vard-desktop-thin"

# Bundle libghostty-vt shared libraries from profile dir or GHOSTTY_VT_LIB_DIR.
copied_vt=0
for search_dir in "$PROFILE_DIR" "${GHOSTTY_VT_LIB_DIR:-}/lib" "${GHOSTTY_VT_LIB_DIR:-}"; do
  if [[ -n "$search_dir" && -d "$search_dir" ]]; then
    shopt -s nullglob
    for so in "$search_dir"/libghostty-vt.so*; do
      cp -a "$so" "$STAGE_DIR/"
      copied_vt=1
    done
    shopt -u nullglob
  fi
done
if [[ "$copied_vt" -eq 0 ]]; then
  echo "Warning: libghostty-vt.so* not found next to build outputs (assuming statically linked)." >&2
fi

cp "$REPO_ROOT/LICENSE" "$STAGE_DIR/LICENSE"
cp "$REPO_ROOT/README.md" "$STAGE_DIR/README.md"
cp "$REPO_ROOT/assets/brand/icon-256.png" "$STAGE_DIR/vard.png"

cat >"$STAGE_DIR/vard" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
SELF_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
export LD_LIBRARY_PATH="${SELF_DIR}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec "${SELF_DIR}/vard-desktop-thin" "$@"
EOF
chmod +x "$STAGE_DIR/vard"

cat >"$STAGE_DIR/vard.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Vard
Comment=Native GPU-accelerated SSH workstation
Exec=vard
Icon=vard
Terminal=false
Categories=System;TerminalEmulator;Development;
EOF

# Smoke-test staged wrapper.
"$STAGE_DIR/vard" --list-scenes >/dev/null

# 1. Portable tarball
TAR_PATH="$OUT_DIR/${BUNDLE_NAME}.tar.gz"
rm -f "$TAR_PATH"
tar -C "$OUT_DIR" -czf "$TAR_PATH" "$BUNDLE_NAME"
ARTIFACTS=("$(basename "$TAR_PATH")")

# 1b. Thin-launcher runtime update payload (.zip)
RUNTIME_STAGE="$OUT_DIR/${BUNDLE_NAME}-runtime-stage"
RUNTIME_ZIP="$OUT_DIR/${BUNDLE_NAME}-runtime.zip"
rm -rf "$RUNTIME_STAGE" "$RUNTIME_ZIP"
mkdir -p "$RUNTIME_STAGE"
cp -L "$STAGE_DIR/libvard_desktop.so" "$RUNTIME_STAGE/"
shopt -s nullglob
vt_candidates=("$STAGE_DIR"/libghostty-vt.so*)
shopt -u nullglob
if [[ "${#vt_candidates[@]}" -gt 0 ]]; then
  soname=""
  if command -v readelf >/dev/null 2>&1; then
    soname="$(readelf -d "$STAGE_DIR/libvard_desktop.so" 2>/dev/null | sed -n 's/.*Shared library: \[\(libghostty-vt\.so[^]]*\)\].*/\1/p' | head -n 1 || true)"
  fi
  if [[ -n "$soname" && -e "$STAGE_DIR/$soname" ]]; then
    cp -L "$STAGE_DIR/$soname" "$RUNTIME_STAGE/$soname"
  else
    picked=""
    for so in "${vt_candidates[@]}"; do
      if [[ ! -L "$so" ]]; then
        picked="$so"
        break
      fi
    done
    picked="${picked:-${vt_candidates[0]}}"
    soname="$(basename "$picked")"
    cp -L "$picked" "$RUNTIME_STAGE/$soname"
  fi
  if [[ "$soname" != "libghostty-vt.so" && -e "$STAGE_DIR/libghostty-vt.so" ]]; then
    if [[ "$(readlink -f "$STAGE_DIR/libghostty-vt.so")" != "$(readlink -f "$STAGE_DIR/$soname")" ]]; then
      cp -L "$STAGE_DIR/libghostty-vt.so" "$RUNTIME_STAGE/libghostty-vt.so"
    fi
  fi
fi
if command -v zip >/dev/null 2>&1; then
  (
    cd "$RUNTIME_STAGE"
    zip -q -r "$RUNTIME_ZIP" .
  )
else
  python3 - "$RUNTIME_STAGE" "$RUNTIME_ZIP" <<'PY'
import os, sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for name in sorted(os.listdir(src)):
        full = os.path.join(src, name)
        if os.path.isfile(full):
            zf.write(full, arcname=name)
PY
fi
rm -rf "$RUNTIME_STAGE"
ARTIFACTS+=("$(basename "$RUNTIME_ZIP")")

# 2. Debian package (.deb)
if command -v dpkg-deb >/dev/null 2>&1; then
  DEB_ARCH="amd64"
  if [[ "$ARCH" == "aarch64" ]]; then DEB_ARCH="arm64"; fi
  DEB_ROOT="$OUT_DIR/deb-stage"
  rm -rf "$DEB_ROOT"
  mkdir -p \
    "$DEB_ROOT/DEBIAN" \
    "$DEB_ROOT/opt/vard" \
    "$DEB_ROOT/usr/bin" \
    "$DEB_ROOT/usr/share/applications" \
    "$DEB_ROOT/usr/share/icons/hicolor/256x256/apps"
  cp -a "$STAGE_DIR"/* "$DEB_ROOT/opt/vard/"
  ln -s /opt/vard/vard "$DEB_ROOT/usr/bin/vard"
  cp "$STAGE_DIR/vard.desktop" "$DEB_ROOT/usr/share/applications/vard.desktop"
  cp "$REPO_ROOT/assets/brand/icon-256.png" "$DEB_ROOT/usr/share/icons/hicolor/256x256/apps/vard.png"
  cat >"$DEB_ROOT/DEBIAN/control" <<EOF
Package: vard
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Vard Contributors
Description: Native GPU-accelerated SSH workstation
 Low-latency Rust SSH workstation powered by Rune GPU rendering,
 libghostty-vt terminal emulation, and russh SSH2 multiplexing.
EOF
  DEB_PATH="$OUT_DIR/vard_${VERSION}_${DEB_ARCH}.deb"
  dpkg-deb --build --root-owner-group "$DEB_ROOT" "$DEB_PATH"
  rm -rf "$DEB_ROOT"
  ARTIFACTS+=("$(basename "$DEB_PATH")")
fi

# 3. Optional AppImage (when appimagetool is available)
if command -v appimagetool >/dev/null 2>&1; then
  APPDIR="$OUT_DIR/Vard.AppDir"
  rm -rf "$APPDIR"
  mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/icons/hicolor/256x256/apps"
  cp -a "$STAGE_DIR"/* "$APPDIR/usr/bin/"
  cp "$STAGE_DIR/vard.desktop" "$APPDIR/vard.desktop"
  cp "$REPO_ROOT/assets/brand/icon-256.png" "$APPDIR/vard.png"
  cp "$REPO_ROOT/assets/brand/icon-256.png" "$APPDIR/usr/share/icons/hicolor/256x256/apps/vard.png"
  cat >"$APPDIR/AppRun" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
HERE="$(dirname "$(readlink -f "$0")")"
export LD_LIBRARY_PATH="${HERE}/usr/bin${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec "${HERE}/usr/bin/vard-desktop-thin" "$@"
EOF
  chmod +x "$APPDIR/AppRun"
  APPIMAGE_PATH="$OUT_DIR/${BUNDLE_NAME}.AppImage"
  ARCH="$ARCH" appimagetool "$APPDIR" "$APPIMAGE_PATH"
  rm -rf "$APPDIR"
  ARTIFACTS+=("$(basename "$APPIMAGE_PATH")")
fi

rm -rf "$STAGE_DIR"

(
  cd "$OUT_DIR"
  sha256sum "${ARTIFACTS[@]}" > SHA256SUMS.txt
)

echo "[OK] Created Linux artifacts:"
ls -lh "$OUT_DIR"
