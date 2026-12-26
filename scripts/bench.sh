#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PROFILE="${VARD_PROFILE:-release-quick}"
STARTUP_RUNS="${VARD_STARTUP_RUNS:-5}"

if [[ "${VARD_SKIP_BUILD:-0}" != "1" ]]; then
  echo "Building vard-desktop and vard-desktop-thin (profile=$PROFILE)..."
  if [[ "$PROFILE" == "debug" ]]; then
    cargo build -p vard-desktop -p vard-desktop-thin
  elif [[ "$PROFILE" == "release" ]]; then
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
if [[ ! -x "$THIN_BIN" ]]; then
  echo "Missing thin launcher binary at $THIN_BIN" >&2
  exit 1
fi

export LD_LIBRARY_PATH="${PROFILE_DIR}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="${PROFILE_DIR}${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"

BENCH_DIR="$TARGET_DIR/bench"
mkdir -p "$BENCH_DIR"

now_ms() {
  python3 -c 'import time; print(int(time.perf_counter() * 1000))'
}

measure_rss_mib() {
  local tmp_err="$1"
  shift
  if [[ "$(uname -s)" == "Darwin" ]]; then
    /usr/bin/time -l "$@" 2>"$tmp_err"
    awk '/maximum resident set size/ { printf "%.2f", $1 / (1024*1024) }' "$tmp_err"
  else
    /usr/bin/time -v "$@" 2>"$tmp_err"
    awk '/Maximum resident set size/ { printf "%.2f", $NF / 1024 }' "$tmp_err"
  fi
}

echo ""
echo "=== 1/3 Cold Startup to First Rendered Frame ($STARTUP_RUNS runs) ==="
for i in $(seq 1 "$STARTUP_RUNS"); do
  snap="$BENCH_DIR/startup-run-${i}.png"
  rm -f "$snap"
  t0="$(now_ms)"
  "$THIN_BIN" --headless-scene design-launch --size 1140x740 --scale 1 --snap "$snap" >/dev/null
  t1="$(now_ms)"
  dt=$((t1 - t0))
  echo "  run ${i}/${STARTUP_RUNS}: ${dt} ms"
done

echo ""
echo "=== 2/3 Idle RSS Memory (Launch Canvas & 4 Active Multiplexed Panes) ==="
tmp_err="$(mktemp)"
trap 'rm -f "$tmp_err"' EXIT

launch_out="$("$THIN_BIN" --bench launch)"
launch_rss="$(measure_rss_mib "$tmp_err" "$THIN_BIN" --bench launch >/dev/null)"
echo "  launch : ${launch_out} (peak RSS ${launch_rss} MiB)"

panes4_out="$("$THIN_BIN" --bench panes4)"
panes4_rss="$(measure_rss_mib "$tmp_err" "$THIN_BIN" --bench panes4 >/dev/null)"
echo "  panes4 : ${panes4_out} (peak RSS ${panes4_rss} MiB)"

echo ""
echo "=== 3/3 High-Throughput 500,000-Line Log Flood (64 x 16 KiB Backpressure) ==="
flood_out="$("$THIN_BIN" --bench flood)"
flood_rss="$(measure_rss_mib "$tmp_err" "$THIN_BIN" --bench flood >/dev/null)"
echo "  flood  : ${flood_out} (peak RSS ${flood_rss} MiB)"
