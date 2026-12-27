//! Runtime shared-library resolution and FFI invocation for `vard_desktop`.
//!
//! Keeps `unsafe` strictly confined to OS dynamic-library loading (`LoadLibraryExW` /
//! `GetProcAddress` / `FreeLibrary` on Windows; `dlopen` / `dlsym` / `dlclose` on Unix).

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};

/// Optional environment variable overriding the path to `vard_desktop.dll` (or `.so`/`.dylib`).
pub const DLL_PATH_ENV: &str = "VARD_DESKTOP_DLL_PATH";

/// Environment variable exported by `vard-desktop-thin` indicating its crate version.
pub const LAUNCHER_VERSION_ENV: &str = "VARD_LAUNCHER_VERSION";

/// Environment variable exported by `vard-desktop-thin` indicating the thin launcher executable
/// path.
pub const LAUNCHER_EXE_ENV: &str = "VARD_LAUNCHER_EXE";

/// Optional environment variable exported by `vard-desktop-thin` when the current launch rolled
/// back from a failed staged version.
pub const ROLLED_BACK_FROM_ENV: &str = "VARD_ROLLED_BACK_FROM";

/// Compile-time crate version of `vard-desktop-thin`.
pub const CURRENT_LAUNCHER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// C ABI entry-point symbol exported by `apps/desktop/src/ffi.rs`.
pub const ENTRY_SYMBOL_NAME: &str = "vard_desktop_run_native";

/// Returns the platform-native shared library filename produced by building `vard-desktop`.
pub const fn expected_library_filename() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "vard_desktop.dll"
    }
    #[cfg(target_os = "macos")]
    {
        "libvard_desktop.dylib"
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "libvard_desktop.so"
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        "vard_desktop.dll"
    }
}

/// Errors returned while locating or dynamically loading the main Vard desktop library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoaderError {
    MissingLibrary {
        searched: Vec<PathBuf>,
        env_override: Option<PathBuf>,
    },
    InvalidPath {
        path: PathBuf,
        detail: String,
    },
    LoadFailed {
        path: PathBuf,
        detail: String,
    },
    MissingSymbol {
        path: PathBuf,
        symbol: &'static str,
        detail: String,
    },
    UnsupportedPlatform,
}

impl fmt::Display for LoaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingLibrary {
                searched,
                env_override: Some(override_path),
            } => write!(
                f,
                "{DLL_PATH_ENV} points to missing library `{}` (searched: {:?}). Build `vard-desktop` or fix {DLL_PATH_ENV}.",
                override_path.display(),
                searched
            ),
            Self::MissingLibrary {
                searched,
                env_override: None,
            } => write!(
                f,
                "could not locate `{}` next to launcher (searched: {:?}). Build `vard-desktop` alongside `vard-desktop-thin` or set {DLL_PATH_ENV}.",
                expected_library_filename(),
                searched
            ),
            Self::InvalidPath { path, detail } => {
                write!(f, "invalid library path `{}`: {detail}", path.display())
            }
            Self::LoadFailed { path, detail } => {
                write!(
                    f,
                    "failed to load desktop library `{}`: {detail}",
                    path.display()
                )
            }
            Self::MissingSymbol {
                path,
                symbol,
                detail,
            } => write!(
                f,
                "desktop library `{}` does not export `{symbol}`: {detail}",
                path.display()
            ),
            Self::UnsupportedPlatform => {
                write!(
                    f,
                    "dynamic desktop library loading is unsupported on this platform"
                )
            }
        }
    }
}

impl std::error::Error for LoaderError {}

impl LoaderError {
    /// Returns `true` when library loading failed before `vard_desktop_run_native` was invoked,
    /// meaning it is safe to roll back `active-release.json` and retry a fallback library in the
    /// same process launch.
    pub const fn is_pre_invocation_error(&self) -> bool {
        matches!(
            self,
            Self::MissingLibrary { .. }
                | Self::InvalidPath { .. }
                | Self::LoadFailed { .. }
                | Self::MissingSymbol { .. }
        )
    }
}

/// Exports thin-launcher metadata environment variables before dynamically loading and invoking
/// `vard_desktop_run_native`.
#[allow(unsafe_code)]
pub(crate) fn export_launcher_env(
    launcher_version: &str,
    exe_path: Option<&Path>,
    rolled_back_from: Option<&str>,
) {
    // SAFETY: Invoked exclusively on the single-threaded thin-launcher startup path before
    // loading `vard_desktop` or spawning any background threads, so no concurrent `std::env`
    // reads or writes can race with these mutations.
    unsafe {
        std::env::set_var(LAUNCHER_VERSION_ENV, launcher_version);
        if let Some(exe) = exe_path {
            std::env::set_var(LAUNCHER_EXE_ENV, exe);
        }
        if let Some(failed) = rolled_back_from {
            std::env::set_var(ROLLED_BACK_FROM_ENV, failed);
        } else {
            std::env::remove_var(ROLLED_BACK_FROM_ENV);
        }
    }
}

/// Resolves the path to `vard_desktop.dll` (or `.so`/`.dylib`):
/// 1. If `env_override` (`VARD_DESKTOP_DLL_PATH`) is present and non-empty, requires that file.
/// 2. Otherwise checks `<exe_dir>/<lib_filename>` adjacent to `vard-desktop-thin`.
/// 3. When the executable sits inside Cargo's `<profile>/deps/` directory (e.g. integration test
///    binaries), also checks `<profile>/<lib_filename>`.
pub fn resolve_library_path(
    exe_path: Option<&Path>,
    env_override: Option<&OsStr>,
) -> Result<PathBuf, LoaderError> {
    if let Some(raw) = env_override
        && !raw.is_empty()
    {
        let candidate = PathBuf::from(raw);
        if candidate.is_file() {
            return Ok(candidate);
        }
        return Err(LoaderError::MissingLibrary {
            searched: vec![candidate.clone()],
            env_override: Some(candidate),
        });
    }

    let filename = expected_library_filename();
    let mut searched = Vec::new();
    if let Some(exe_dir) = exe_path.and_then(Path::parent) {
        let adjacent = exe_dir.join(filename);
        if adjacent.is_file() {
            return Ok(adjacent);
        }
        searched.push(adjacent);

        if exe_dir.file_name().and_then(OsStr::to_str) == Some("deps")
            && let Some(profile_dir) = exe_dir.parent()
        {
            let parent_candidate = profile_dir.join(filename);
            if parent_candidate.is_file() {
                return Ok(parent_candidate);
            }
            searched.push(parent_candidate);
        }
    }

    Err(LoaderError::MissingLibrary {
        searched,
        env_override: None,
    })
}

/// Dynamically loads `lib_path`, resolves [`ENTRY_SYMBOL_NAME`], invokes it, and returns its
/// exit code.
pub fn load_and_run(lib_path: &Path) -> Result<i32, LoaderError> {
    if !lib_path.is_file() {
        return Err(LoaderError::MissingLibrary {
            searched: vec![lib_path.to_path_buf()],
            env_override: None,
        });
    }
    platform::load_and_run_impl(lib_path)
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::null_mut;

    use super::{ENTRY_SYMBOL_NAME, LoaderError};

    const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;
    const ENTRY_SYMBOL_CSTR: &[u8] = b"vard_desktop_run_native\0";

    type RunNativeFn = unsafe extern "C" fn() -> i32;

    // SAFETY: Standard Win32 kernel32 dynamic-linking APIs with exact documented C ABI signatures.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const i8) -> *const c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    struct LibraryHandle(*mut c_void);

    impl Drop for LibraryHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid HMODULE returned by `LoadLibraryExW`/`LoadLibraryW`
                // and is freed exactly once when `LibraryHandle` drops.
                unsafe {
                    let _ = FreeLibrary(self.0);
                }
            }
        }
    }

    fn to_wide_nul(path: &OsStr) -> Result<Vec<u16>, LoaderError> {
        let mut wide: Vec<u16> = path.encode_wide().collect();
        if wide.contains(&0) {
            return Err(LoaderError::InvalidPath {
                path: Path::new(path).to_path_buf(),
                detail: "path contains an interior NUL character".to_owned(),
            });
        }
        wide.push(0);
        Ok(wide)
    }

    pub(super) fn load_and_run_impl(lib_path: &Path) -> Result<i32, LoaderError> {
        let abs_path = std::path::absolute(lib_path).unwrap_or_else(|_| lib_path.to_path_buf());
        let wide = to_wide_nul(abs_path.as_os_str())?;

        // SAFETY: `wide` is a valid NUL-terminated UTF-16 string. Using
        // `LOAD_WITH_ALTERED_SEARCH_PATH` on an absolute path lets Windows resolve sibling runtime
        // DLLs (such as `ghostty-vt.dll`) from `vard_desktop.dll`'s directory cleanly.
        let raw_handle = unsafe {
            if abs_path.is_absolute() {
                LoadLibraryExW(wide.as_ptr(), null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH)
            } else {
                LoadLibraryW(wide.as_ptr())
            }
        };
        if raw_handle.is_null() {
            // SAFETY: `GetLastError` is thread-safe and reads the calling thread's last Win32 error.
            let code = unsafe { GetLastError() };
            return Err(LoaderError::LoadFailed {
                path: abs_path,
                detail: format!(
                    "Win32 LoadLibrary failed with error code {code} ({})",
                    std::io::Error::from_raw_os_error(code as i32)
                ),
            });
        }
        let handle = LibraryHandle(raw_handle);

        // SAFETY: `handle.0` is a live HMODULE and `ENTRY_SYMBOL_CSTR` is NUL-terminated ASCII.
        let sym = unsafe { GetProcAddress(handle.0, ENTRY_SYMBOL_CSTR.as_ptr().cast::<i8>()) };
        if sym.is_null() {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error.
            let code = unsafe { GetLastError() };
            return Err(LoaderError::MissingSymbol {
                path: abs_path,
                symbol: ENTRY_SYMBOL_NAME,
                detail: format!(
                    "Win32 GetProcAddress failed with error code {code} ({})",
                    std::io::Error::from_raw_os_error(code as i32)
                ),
            });
        }

        // SAFETY: `vard_desktop_run_native` is exported by `apps/desktop/src/ffi.rs` with the exact
        // `extern "C" fn() -> i32` ABI and catches all Rust panics internally. Once invoked,
        // `handle` is intentionally leaked (`std::mem::forget`) rather than unloaded via
        // `FreeLibrary` because `vard_desktop` may leave detached background OS threads (such as
        // `rt.shutdown_background()` or `vard-pane-reaper`) executing past return; unmapping the
        // DLL while those threads run its code pages would be FFI UB, whereas the OS reclaims the
        // mapping cleanly on process exit. Early errors before invocation (e.g. missing symbol)
        // still drop `handle` and call `FreeLibrary`.
        let entry: RunNativeFn = unsafe { std::mem::transmute::<*const c_void, RunNativeFn>(sym) };
        std::mem::forget(handle);
        let exit_code = unsafe { entry() };
        Ok(exit_code)
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod platform {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::{ENTRY_SYMBOL_NAME, LoaderError};

    const ENTRY_SYMBOL_CSTR: &[u8] = b"vard_desktop_run_native\0";
    #[cfg(target_os = "macos")]
    const RTLD_NOW_LOCAL: c_int = 0x2 | 0x4;
    #[cfg(not(target_os = "macos"))]
    const RTLD_NOW_LOCAL: c_int = 0x2;

    #[cfg(target_os = "macos")]
    const RTLD_NOW_GLOBAL: c_int = 0x2 | 0x8;
    #[cfg(not(target_os = "macos"))]
    const RTLD_NOW_GLOBAL: c_int = 0x2 | 0x100;

    fn find_sibling_ghostty_vt(lib_dir: &Path) -> Option<std::path::PathBuf> {
        #[cfg(target_os = "macos")]
        {
            let direct = lib_dir.join("libghostty-vt.dylib");
            if direct.is_file() {
                return Some(direct);
            }
            let mut entries: Vec<_> = std::fs::read_dir(lib_dir)
                .ok()?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                            n.starts_with("libghostty-vt") && n.ends_with(".dylib")
                        })
                })
                .collect();
            entries.sort();
            entries.into_iter().next()
        }
        #[cfg(not(target_os = "macos"))]
        {
            let direct = lib_dir.join("libghostty-vt.so");
            if direct.is_file() {
                return Some(direct);
            }
            let mut entries: Vec<_> = std::fs::read_dir(lib_dir)
                .ok()?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with("libghostty-vt.so"))
                })
                .collect();
            entries.sort();
            entries.into_iter().next()
        }
    }

    type RunNativeFn = unsafe extern "C" fn() -> i32;

    // SAFETY: Standard POSIX `dlopen`/`dlsym`/`dlclose`/`dlerror` C ABI declarations.
    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
        fn dlerror() -> *const c_char;
    }

    struct LibraryHandle(*mut c_void);

    impl Drop for LibraryHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `dlopen` and is closed once on drop.
                unsafe {
                    let _ = dlclose(self.0);
                }
            }
        }
    }

    fn last_dlerror() -> String {
        // SAFETY: `dlerror` returns either NULL or a NUL-terminated static/TLS C string.
        unsafe {
            let ptr = dlerror();
            if ptr.is_null() {
                "unknown dynamic loader error".to_owned()
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        }
    }

    pub(super) fn load_and_run_impl(lib_path: &Path) -> Result<i32, LoaderError> {
        let abs_path = std::path::absolute(lib_path).unwrap_or_else(|_| lib_path.to_path_buf());

        // Preload a sibling `libghostty-vt.{so,dylib}` with `RTLD_NOW | RTLD_GLOBAL` when present
        // in the activated version directory so `libvard_desktop` resolves its matching VT library.
        let vt_handle = if let Some(parent) = abs_path.parent()
            && let Some(vt_path) = find_sibling_ghostty_vt(parent)
        {
            let c_vt = CString::new(vt_path.as_os_str().as_bytes()).map_err(|_| {
                LoaderError::InvalidPath {
                    path: vt_path.clone(),
                    detail: "sibling VT library path contains an interior NUL byte".to_owned(),
                }
            })?;
            // SAFETY: `c_vt` is a valid NUL-terminated path string.
            let raw_vt = unsafe { dlopen(c_vt.as_ptr(), RTLD_NOW_GLOBAL) };
            if raw_vt.is_null() {
                return Err(LoaderError::LoadFailed {
                    path: vt_path,
                    detail: last_dlerror(),
                });
            }
            Some(LibraryHandle(raw_vt))
        } else {
            None
        };

        let c_path = CString::new(abs_path.as_os_str().as_bytes()).map_err(|_| {
            LoaderError::InvalidPath {
                path: abs_path.clone(),
                detail: "path contains an interior NUL byte".to_owned(),
            }
        })?;

        // SAFETY: `c_path` is NUL-terminated.
        let raw_handle = unsafe { dlopen(c_path.as_ptr(), RTLD_NOW_LOCAL) };
        if raw_handle.is_null() {
            return Err(LoaderError::LoadFailed {
                path: abs_path,
                detail: last_dlerror(),
            });
        }
        let handle = LibraryHandle(raw_handle);

        // SAFETY: `handle.0` is live and `ENTRY_SYMBOL_CSTR` is NUL-terminated ASCII.
        let sym = unsafe { dlsym(handle.0, ENTRY_SYMBOL_CSTR.as_ptr().cast::<c_char>()) };
        if sym.is_null() {
            return Err(LoaderError::MissingSymbol {
                path: abs_path,
                symbol: ENTRY_SYMBOL_NAME,
                detail: last_dlerror(),
            });
        }

        // SAFETY: `vard_desktop_run_native` matches `extern "C" fn() -> i32` and catches all Rust
        // panics internally. Once invoked, `handle` (and any preloaded `vt_handle`) is intentionally
        // leaked (`std::mem::forget`) rather than closed via `dlclose` because `vard_desktop` may
        // leave detached background OS threads (such as `rt.shutdown_background()` or
        // `vard-pane-reaper`) executing past return; unmapping the shared library while those
        // threads run its code pages would be FFI UB, whereas the OS reclaims the mapping cleanly
        // on process exit. Early errors before invocation (e.g. missing symbol) still drop handles
        // and call `dlclose`.
        let entry: RunNativeFn = unsafe { std::mem::transmute::<*mut c_void, RunNativeFn>(sym) };
        if let Some(vt) = vt_handle {
            std::mem::forget(vt);
        }
        std::mem::forget(handle);
        let exit_code = unsafe { entry() };
        Ok(exit_code)
    }
}

#[cfg(not(any(windows, unix)))]
mod platform {
    use std::path::Path;

    use super::LoaderError;

    pub(super) fn load_and_run_impl(_lib_path: &Path) -> Result<i32, LoaderError> {
        Err(LoaderError::UnsupportedPlatform)
    }
}
