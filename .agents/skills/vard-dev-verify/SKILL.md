---
name: vard-dev-verify
description: >-
  Fast build, test, crate source lookup, and headless visual verification
  workflow for Vard on Windows. Use when compiling, running tests, adding
  integration tests, inspecting rune or russh sources, capturing UI snapshots,
  or running the full verification gate.
---

# Vard build, test, and visual verification

## Fast inner loop (`scripts/dev.ps1`)

Avoid full `cargo build` or `cargo test --workspace` during daily iteration. Full workspace linking touches heavy GPU crates (`rune`, `russh`, `libghostty-vt`).

1. **Type-check without linking (1–2 s)**:
   ```powershell
   .\scripts\dev.ps1 check [crate]
   ```
2. **Run consolidated integration tests (2–6 s)**:
   ```powershell
   .\scripts\dev.ps1 test [filter...]
   .\scripts\dev.ps1 ssh-test [filter...]
   ```
3. **Preview desktop UI via single-DLL link + thin launcher (3–6 s)**:
   ```powershell
   .\scripts\dev.ps1 run -- [app args...]
   ```
4. **Render a headless scene via single-DLL link (3–6 s)**:
   ```powershell
   .\scripts\dev.ps1 headless <scene> --size 1140x740 --scale 1 --settle --snap <out.png> --tree <out.tree.json>
   ```

## Consolidated integration test layout

Do not create new top-level `*.rs` files in `apps/desktop/tests/` or `crates/ssh-core/tests/`. Every top-level integration test file links a separate heavy binary.

- Add desktop integration test modules under `apps/desktop/tests/suites/` and register them in `apps/desktop/tests/suites/mod.rs`.
- Add SSH integration test modules under `crates/ssh-core/tests/suites/` and register them in `crates/ssh-core/tests/suites/mod.rs`.
- `apps/desktop/tests/architecture_boundaries_seams.rs` enforces this layout mechanically.

## Windows environment gotchas

- **Cargo home path**: On this machine, Cargo caches live under `$env:CARGO_HOME` (for example `D:\Scoop\persist\rustup\.cargo`), not `$env:USERPROFILE\.cargo`. Resolve crate sources (`rune`, `russh`, `ssh2-config`) via `$env:CARGO_HOME` or `cargo metadata --format-version 1`.
- **Target directory**: `.cargo/config.toml` points `target-dir` at `H:/cargo-target/Vard` with `linker = "rust-lld"`. Query the effective target path with `cargo metadata --format-version 1 --no-deps` instead of assuming `target/`.
- **GUI subsystem stdout in PowerShell 5.1**: `vard-desktop.exe` and `vard-desktop-thin.exe` use `windows_subsystem = "windows"`. Pipe CLI or headless calls through `| Out-Host` or `| ForEach-Object { $_ }` in PowerShell 5.1 so the shell waits for process exit and captures `$LASTEXITCODE` and stdout.
- **Locked executable**: If the user has `vard-desktop.exe` open, prefer `.\scripts\dev.ps1 test` or `--lib --tests` (or close the running instance before relinking the binary).

## Visual verification for UI changes

Code and unit tests do not catch text clipping, missing cursors, rounded-corner bleed, or contrast regressions. Whenever you change layout, theming, icons, modals, or controls:

1. Capture GPU screenshots via `.\scripts\dev.ps1 headless <scene>` (or `--script` / `--at`) at `1140x740`, plus a short viewport (such as `1140x420`) for scrollable modals, in both dark and light modes when theme styling changed.
2. Open the generated PNGs with `read_file` and inspect alignment, wrapping, corner clipping, icon crispness, and contrast.
3. Add or update headless assertions under `apps/desktop/tests/suites/` to lock down geometry and interaction behavior.

## Full verification gate

Enable the version-controlled Git pre-commit hook once per clone (`.\scripts\dev.ps1 setup-hooks` sets `core.hooksPath = .githooks`) so staged Rust commits automatically check formatting, consolidated test paths, `architecture_boundaries_seams`, and `cargo check --workspace --all-targets`.

Before closing a ticket or merging an integration branch, run:

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

For milestone sign-off or thin-launcher / headless changes, run the complete 7-step release-quick gate:

```powershell
.\scripts\verify-v1.ps1
```
