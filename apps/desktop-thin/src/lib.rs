//! Lightweight Windows thin launcher (`apps/desktop-thin`) for Vard Desktop.
//!
//! Dynamically locates and loads `vard_desktop.dll` (or `libvard_desktop.{so,dylib}` on Unix)
//! adjacent to the executable or via `VARD_DESKTOP_DLL_PATH`, invokes `vard_desktop_run_native`,
//! and propagates the process exit code cleanly.

#![deny(unsafe_code)]

pub mod loader;

pub use loader::{
    DLL_PATH_ENV, ENTRY_SYMBOL_NAME, LoaderError, expected_library_filename, load_and_run,
    resolve_library_path,
};

/// Resolves the main Vard desktop shared library and runs `vard_desktop_run_native`.
pub fn run_thin_launcher() -> Result<i32, LoaderError> {
    let exe_path = std::env::current_exe().ok();
    let env_override = std::env::var_os(DLL_PATH_ENV);
    let lib_path = resolve_library_path(exe_path.as_deref(), env_override.as_deref())?;
    load_and_run(&lib_path)
}
