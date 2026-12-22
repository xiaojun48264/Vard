//! Minimal C ABI DLL entry point for the Windows thin launcher (`apps/desktop-thin`).
//!
//! `vard-desktop-thin.exe` dynamically loads `vard_desktop.dll` (or `libvard_desktop.{so,dylib}`)
//! at runtime to avoid Windows Defender fat-EXE cold scan latency, then invokes
//! [`vard_desktop_run_native`]. Panics are strictly caught across the FFI boundary.

#![allow(unsafe_code)]

use std::panic::{AssertUnwindSafe, catch_unwind};

/// C ABI entry point invoked by `vard-desktop-thin` after dynamically loading `vard_desktop`.
///
/// Reads the current process's CLI arguments (including Rune headless flags `--snap`, `--tree`,
/// `--script`, `--scene` / `--headless-scene`, `--list-scenes`), runs the desktop application,
/// and returns a standard process exit code (`0` on success, non-zero on error, `101` on panic).
// SAFETY: Exported with a stable unmangled C ABI symbol name (`vard_desktop_run_native`) and a
// zero-argument `extern "C" fn() -> i32` signature matching `apps/desktop-thin/src/loader.rs`.
// All Rust panics are caught with `catch_unwind` so unwinding never crosses the FFI boundary.
#[unsafe(no_mangle)]
pub extern "C" fn vard_desktop_run_native() -> i32 {
    match catch_unwind(AssertUnwindSafe(crate::run_native_exit_code)) {
        Ok(code) => code,
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                *s
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.as_str()
            } else {
                "unknown panic payload"
            };
            eprintln!("vard_desktop_run_native panicked across FFI boundary: {msg}");
            101
        }
    }
}
