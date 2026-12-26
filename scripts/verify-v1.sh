#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

step() {
  echo ""
  echo "=== $1 ==="
}

step "1/7 Static Architecture Boundary Checks"
if [[ -d "$REPO_ROOT/apps/web" ]]; then
  echo "Red Line violation: apps/web/ must not exist in Vard Desktop v1" >&2
  exit 1
fi

member_count="$(awk '
  /^members[[:space:]]*=/ { in_m=1 }
  in_m {
    while (match($0, /"[^"]+"/)) {
      count++
      $0 = substr($0, RSTART + RLENGTH)
    }
    if ($0 ~ /\]/) { in_m=0 }
  }
  END { print count+0 }
' "$REPO_ROOT/Cargo.toml")"
if [[ "$member_count" -ne 15 ]]; then
  echo "Expected exactly 15 workspace crates in v1, found $member_count" >&2
  exit 1
fi
echo "  [OK] Workspace has exact 15 crates and no apps/web/"

FEATURES=(
  feature-host-explorer
  feature-metrics-bar
  feature-port-forward
  feature-sftp-browser
  feature-snippets
  feature-terminal-surface
)
for feat in "${FEATURES[@]}"; do
  manifest="$REPO_ROOT/features/$feat/Cargo.toml"
  for other in "${FEATURES[@]}"; do
    if grep -Eq "^[[:space:]]*${other}[[:space:]]*=" "$manifest"; then
      echo "Red Line #1 violation: $feat depends horizontally on $other" >&2
      exit 1
    fi
  done
done
echo "  [OK] Tier-2 features/* have zero horizontal Cargo dependencies"

if cargo tree -p vt-core --prefix none | grep -qi "russh"; then
  echo "Red Line #4 violation: vt-core depends directly or transitively on russh" >&2
  exit 1
fi
echo "  [OK] vt-core has zero direct or transitive russh dependencies"

UI_DIRS=(
  apps/desktop/src
  crates/app-kernel/src
  crates/app-kit/src
  features/feature-host-explorer/src
  features/feature-metrics-bar/src
  features/feature-port-forward/src
  features/feature-sftp-browser/src
  features/feature-snippets/src
  features/feature-terminal-surface/src
)
for dir in "${UI_DIRS[@]}"; do
  while IFS= read -r -d '' file; do
    if awk '
      /#\[cfg\(test\)\]/ { exit }
      {
        sub(/\/\/.*/, "")
        if ($0 ~ /blocking_send\(|blocking_recv\(|\.block_on\(/) {
          found=1
        }
      }
      END { exit(found ? 0 : 1) }
    ' "$file"; then
      echo "Red Line #4 violation: $file contains forbidden UI-thread blocking call" >&2
      exit 1
    fi
  done < <(find "$REPO_ROOT/$dir" -type f -name '*.rs' -print0)
done
echo "  [OK] UI thread sources contain zero blocking_send / blocking_recv / block_on calls"

step "2/7 cargo fmt --all -- --check"
cargo fmt --all -- --check

step "3/7 cargo check --workspace --all-targets"
cargo check --workspace --all-targets

step "4/7 cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

step "5/7 cargo test --workspace"
cargo test --workspace

step "6/7 cargo build --profile release-quick -p vard-desktop -p vard-desktop-thin"
cargo build --profile release-quick -p vard-desktop -p vard-desktop-thin

step "7/7 Thin-Shell (release-quick) Headless Acceptance Suite"
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  TARGET_DIR="$CARGO_TARGET_DIR"
else
  TARGET_DIR="$(cargo metadata --format-version 1 --no-deps 2>/dev/null | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
  TARGET_DIR="${TARGET_DIR:-$REPO_ROOT/target}"
fi
PROFILE_DIR="$TARGET_DIR/release-quick"
THIN_BIN="$PROFILE_DIR/vard-desktop-thin"
if [[ -f "$PROFILE_DIR/vard-desktop-thin.exe" ]]; then
  THIN_BIN="$PROFILE_DIR/vard-desktop-thin.exe"
fi
if [[ ! -x "$THIN_BIN" && ! -f "$THIN_BIN" ]]; then
  echo "Missing thin launcher binary at $THIN_BIN" >&2
  exit 1
fi

export LD_LIBRARY_PATH="${PROFILE_DIR}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="${PROFILE_DIR}${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"

"$THIN_BIN" --list-scenes
SNAP_DIR="$TARGET_DIR/headless-snaps/thin-release-quick"
mkdir -p "$SNAP_DIR"

CASES=(
  "split-env-isolation|01-split-env-isolation.script|mark:focused_prod|01-split-env-isolation.png"
  "cmdk-quick-connect|02-cmdk-quick-connect.script|mark:filtered_prod_jump|02-cmdk-quick-connect.png"
  "sftp-diff-preview|03a-sftp-diff-preview.script|mark:diff_split|03a-sftp-diff-preview.png"
  "sftp-diff-conflict|03b-sftp-diff-conflict.script|mark:conflict_split|03b-sftp-diff-conflict.png"
  "auth-host-key-tofu|04a-auth-host-key-tofu.script|mark:tofu_open|04a-auth-host-key-tofu.png"
  "auth-host-key-mismatch|04b-auth-host-key-mismatch.script|mark:mismatch_open|04b-auth-host-key-mismatch.png"
  "danger-guard-primary-enter|04c-danger-guard-primary-enter.script|mark:still_blocked_after_double_enter|04c-danger-guard-primary-enter.png"
  "danger-guard-tmux-paste|04d-danger-guard-tmux-paste.script|mark:blocked_tmux_paste|04d-danger-guard-tmux-paste.png"
  "danger-guard-broadcast|04e-danger-guard-broadcast.script|mark:still_blocked_after_enter|04e-danger-guard-broadcast.png"
  "reconnecting-banner|05-reconnecting-banner.script|mark:reconnecting_banner|05-reconnecting-banner.png"
)

for entry in "${CASES[@]}"; do
  IFS='|' read -r scene script at png <<<"$entry"
  "$THIN_BIN" \
    --headless-scene "$scene" \
    --size 1120x700 \
    --scale 1 \
    --settle \
    --script "$REPO_ROOT/tests/headless-scripts/$script" \
    --at "$at" \
    --snap "$SNAP_DIR/$png" \
    --tree "$SNAP_DIR/${scene}.tree.json"
  size="$(wc -c < "$SNAP_DIR/$png")"
  if [[ "$size" -lt 2048 ]]; then
    echo "Invalid PNG produced for scene '$scene' ($size bytes)" >&2
    exit 1
  fi
  echo "  [OK] $scene -> $png ($size bytes)"
done

echo ""
echo "ALL VARD DESKTOP V1 VERIFICATION GATES PASSED."
