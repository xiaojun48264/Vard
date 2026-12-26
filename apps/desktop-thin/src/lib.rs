//! Lightweight thin launcher (`apps/desktop-thin`) for Vard Desktop with A/B release activation
//! and automatic startup-failure rollback.
//!
//! Resolution order:
//! 1. Explicit `VARD_DESKTOP_DLL_PATH` environment override (dev/testing highest priority).
//! 2. Valid `<vard_updates_dir>/active-release.json` pointing to a staged
//!    `versions/<active_version>/<lib>` library (with automatic crash-before-first-frame and
//!    load-error rollback to `previous_version` or the bundled sibling library).
//! 3. Bundled sibling library adjacent to `vard-desktop-thin` (and `../<lib>` under `deps/`).

#![deny(unsafe_code)]

use std::ffi::OsStr;
use std::path::Path;

pub mod loader;
pub mod release;

pub use loader::{
    CURRENT_LAUNCHER_VERSION, DLL_PATH_ENV, ENTRY_SYMBOL_NAME, LAUNCHER_EXE_ENV,
    LAUNCHER_VERSION_ENV, LoaderError, ROLLED_BACK_FROM_ENV, expected_library_filename,
    load_and_run, resolve_library_path,
};
pub use release::{
    ACTIVE_RELEASE_FILENAME, ACTIVE_RELEASE_SCHEMA_VERSION, ActiveReleaseState, UPDATES_DIR_ENV,
    is_safe_version_name, read_active_release, resolve_updates_dir, resolve_updates_dir_from_env,
    staged_library_path, write_active_release_atomic,
};

/// Maximum number of staged candidate evaluations (`active` -> `previous` -> bundled fallback)
/// performed in a single launch.
const MAX_STAGED_LAUNCH_ATTEMPTS: usize = 3;

/// Returns `true` when CLI arguments represent a non-live utility, headless, help, or benchmark
/// invocation that will never render a live interactive window frame (and therefore must NOT
/// increment `boot_attempts` or mutate `active-release.json`).
pub fn is_non_live_cli_invocation<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().any(|raw| {
        let arg = raw.as_ref();
        matches!(
            arg,
            "--list-scenes"
                | "--headless-scene"
                | "--snap"
                | "--tree"
                | "--script"
                | "--help"
                | "-h"
        ) || arg.starts_with("--headless-scene=")
            || arg.starts_with("--snap=")
            || arg.starts_with("--tree=")
            || arg.starts_with("--script=")
            || arg.starts_with("--bench-")
    })
}

/// Resolves the main Vard desktop shared library (honoring `VARD_DESKTOP_DLL_PATH`, A/B
/// `active-release.json` activation/rollback, and bundled sibling fallback), exports launcher
/// metadata env vars, and runs `vard_desktop_run_native`.
pub fn run_thin_launcher() -> Result<i32, LoaderError> {
    let exe_path = std::env::current_exe().ok();
    let env_override = std::env::var_os(DLL_PATH_ENV);
    let updates_dir = release::resolve_updates_dir_from_env();
    let live_invocation = !is_non_live_cli_invocation(
        std::env::args_os()
            .skip(1)
            .map(|a| a.to_string_lossy().into_owned()),
    );
    run_with_loader_mode(
        exe_path.as_deref(),
        env_override.as_deref(),
        updates_dir.as_deref(),
        live_invocation,
        |lib_path, rolled_back_from| {
            loader::export_launcher_env(
                CURRENT_LAUNCHER_VERSION,
                exe_path.as_deref(),
                rolled_back_from,
            );
            load_and_run(lib_path)
        },
    )
}

/// Executes thin-launcher resolution, boot-attempt accounting, and automatic rollback (live
/// interactive mode) using a caller-supplied `load_fn(library_path, rolled_back_from)` seam.
pub fn run_with_loader<F>(
    exe_path: Option<&Path>,
    env_override: Option<&OsStr>,
    updates_dir: Option<&Path>,
    load_fn: F,
) -> Result<i32, LoaderError>
where
    F: FnMut(&Path, Option<&str>) -> Result<i32, LoaderError>,
{
    run_with_loader_mode(exe_path, env_override, updates_dir, true, load_fn)
}

/// Executes thin-launcher resolution using a caller-supplied `load_fn(library_path,
/// rolled_back_from)` seam.
///
/// When `live_invocation == false` (headless / `--list-scenes` / `--help` / `--bench-*`), resolves
/// the staged or bundled library in read-only mode WITHOUT incrementing `boot_attempts` or
/// mutating `active-release.json`.
pub fn run_with_loader_mode<F>(
    exe_path: Option<&Path>,
    env_override: Option<&OsStr>,
    updates_dir: Option<&Path>,
    live_invocation: bool,
    mut load_fn: F,
) -> Result<i32, LoaderError>
where
    F: FnMut(&Path, Option<&str>) -> Result<i32, LoaderError>,
{
    // 1. Explicit `VARD_DESKTOP_DLL_PATH` override always takes highest priority without mutating
    //    `active-release.json`.
    if let Some(raw) = env_override
        && !raw.is_empty()
    {
        let lib_path = resolve_library_path(exe_path, Some(raw))?;
        return load_fn(&lib_path, None);
    }

    // 2. Staged A/B release pointer (`<vard_updates_dir>/active-release.json`).
    let mut rolled_back_from: Option<String> = None;
    if let Some(dir) = updates_dir
        && let Some(mut state) = release::read_active_release(dir)
        && state.active_version.is_some()
    {
        if !live_invocation {
            // Non-live CLI/headless/bench invocation: resolve staged active/previous library
            // read-only without mutating `boot_attempts` or `active-release.json`.
            for candidate_ver in [
                state.active_version.as_deref(),
                state.previous_version.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                if state.failed_versions.iter().any(|v| v == candidate_ver) {
                    continue;
                }
                let Some(lib_path) = release::staged_library_path(dir, candidate_ver) else {
                    continue;
                };
                match load_fn(&lib_path, None) {
                    Ok(code) => return Ok(code),
                    Err(err) if err.is_pre_invocation_error() => continue,
                    Err(err) => return Err(err),
                }
            }
            let bundled_path = resolve_library_path(exe_path, None)?;
            return load_fn(&bundled_path, None);
        }

        for _ in 0..MAX_STAGED_LAUNCH_ATTEMPTS {
            let Some(active_ver) = state.active_version.clone() else {
                break;
            };

            // Previous boot of this unconfirmed release never reached first live frame -> roll back
            // automatically before attempting to load it again.
            if state.pending_health_check && state.boot_attempts >= 1 {
                let failed = state.roll_back_active(dir, release::now_unix_secs());
                if rolled_back_from.is_none() {
                    rolled_back_from = failed;
                }
                let _ = release::write_active_release_atomic(dir, &state);
                continue;
            }

            let already_failed = state.failed_versions.iter().any(|v| v == &active_ver);
            let staged_path = if !already_failed {
                release::staged_library_path(dir, &active_ver)
            } else {
                None
            };

            let Some(lib_path) = staged_path else {
                let failed = state.roll_back_active(dir, release::now_unix_secs());
                if rolled_back_from.is_none() {
                    rolled_back_from = failed;
                }
                let _ = release::write_active_release_atomic(dir, &state);
                continue;
            };

            // Persist `boot_attempts += 1` atomically before invoking an unconfirmed release so a
            // crash before the first live frame triggers automatic rollback on the next launch.
            if state.pending_health_check {
                state.boot_attempts = state.boot_attempts.saturating_add(1);
                state.updated_at_epoch_secs = release::now_unix_secs();
                let _ = release::write_active_release_atomic(dir, &state);
            }

            match load_fn(&lib_path, rolled_back_from.as_deref()) {
                Ok(code) => return Ok(code),
                Err(err) if err.is_pre_invocation_error() => {
                    let failed = state.roll_back_active(dir, release::now_unix_secs());
                    if rolled_back_from.is_none() {
                        rolled_back_from = failed;
                    }
                    let _ = release::write_active_release_atomic(dir, &state);
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }

    // 3. Bundled sibling library next to `vard-desktop-thin`.
    let bundled_path = resolve_library_path(exe_path, None)?;
    load_fn(&bundled_path, rolled_back_from.as_deref())
}
