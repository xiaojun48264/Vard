# VT Worker Exclusive Terminal Ownership and Render Snapshots

`libghostty-vt::Terminal` is `!Send` and `!Sync` in its Rust FFI bindings, so sharing it across the VT Worker thread and the Rune GPU main thread via `Arc<FairMutex<Terminal>>` would require `unsafe impl Send` and risk UI lock contention or C-ABI thread-safety bugs. Each VT Worker thread therefore exclusively owns its `libghostty-vt::Terminal` instance and publishes a thread-safe `RenderSnapshot` (visible viewport grid, cursor, dirty-row flags, alternate-screen state, and current prompt/command text) into a double-buffered or `FairMutex`-guarded slot that the Rune UI thread swaps in microseconds during `Ingest`.

## Considered Options

- **`unsafe impl Send` + `Arc<FairMutex<Terminal>>`**: Avoids copying the visible viewport grid, but introduces `unsafe` over an external C ABI and couples UI rendering directly to terminal mutation locks.

## Consequences

- UI-driven VT operations (scrollback offset changes, resize, cross-viewport selection copy) are dispatched as control commands to the VT Worker rather than mutating `Terminal` directly on the UI thread.
- `RenderSnapshot` must carry lightweight metadata needed synchronously in `React` (such as `is_alt_screen` and current command line text for `Danger Guard`) so `React` never blocks waiting on the VT Worker.
