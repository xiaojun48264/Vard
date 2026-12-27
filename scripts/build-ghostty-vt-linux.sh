#!/usr/bin/env bash
# Build the separately released libghostty-vt ABI used by vt-core on Linux x86_64.
set -euo pipefail

out="${GHOSTTY_VT_LIB_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/vard/ghostty-vt/1.1.0/linux-x86_64}"
mkdir -p "$out/lib"
out=$(realpath "$out")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"

# Pin both VT archives to Ghostty's signed SHA256SUMS and Zig to its release index.
fetch() {
    local url=$1 digest=$2 archive=${1##*/}
    curl --fail --silent --show-error --location --proto '=https' --retry 3 -o "$archive" "$url"
    printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -
    tar -xf "$archive"
}

base=https://release.files.ghostty.org/libghostty-vt/1.1.0
fetch "$base/libghostty-vt-1.1.0.tar.gz" e6bc7f1299b57c74c61fbf8d8a05cc102974d0a848731dae568bb7a362eee570
fetch "$base/libghostty-vt-1.1.0-deps.tar.gz" a4165a3ad16193a0740eb77d1b1379d43cfd90f42d42a89bf74ce21794eb5ac8
fetch https://ziglang.org/download/0.17.0/zig-x86_64-linux-0.17.0.tar.xz 1cbe9df9f27e6b78d14ccbca43b6703a404ef79ef1c463de901d7f088d4e2026

# LIB_VERSION in the source release selects the VT library instead of the desktop app.
cd libghostty-vt-1.1.0
"$work/zig-x86_64-linux-0.17.0/zig" build -j2 --system "$work/libghostty-vt-1.1.0-deps" \
    -Doptimize=ReleaseFast -Dcpu=baseline
test -s zig-out/lib/libghostty-vt.so
cp -a zig-out/lib/libghostty-vt.so* "$out/lib/"
printf 'Installed libghostty-vt in %s/lib\n' "$out"
