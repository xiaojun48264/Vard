use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use vard_desktop_thin::{
    ACTIVE_RELEASE_SCHEMA_VERSION, ActiveReleaseState, CURRENT_LAUNCHER_VERSION, DLL_PATH_ENV,
    LAUNCHER_EXE_ENV, LAUNCHER_VERSION_ENV, LoaderError, ROLLED_BACK_FROM_ENV, UPDATES_DIR_ENV,
    expected_library_filename, is_non_live_cli_invocation, load_and_run, read_active_release,
    resolve_library_path, run_thin_launcher, run_with_loader, run_with_loader_mode,
    write_active_release_atomic,
};

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "vard-thin-test-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn locate_desktop_dll_from_thin_exe(thin_exe: &Path) -> PathBuf {
    let profile_dir = thin_exe.parent().expect("thin exe parent dir");
    profile_dir.join(expected_library_filename())
}

#[test]
fn resolve_library_path_prefers_env_override_and_falls_back_to_adjacent_or_deps_parent() {
    let dir = unique_temp_dir("resolve");
    let lib_name = expected_library_filename();

    let override_dll = dir.join("custom_vard_desktop.dll");
    fs::write(&override_dll, b"placeholder").expect("write override file");

    let resolved = resolve_library_path(None, Some(override_dll.as_os_str()))
        .expect("resolve via VARD_DESKTOP_DLL_PATH");
    assert_eq!(resolved, override_dll);

    // Missing env override fails with explicit MissingLibrary naming the override.
    let missing = dir.join("does-not-exist.dll");
    let err = resolve_library_path(None, Some(missing.as_os_str()))
        .expect_err("missing env override must return error");
    assert!(
        matches!(
            err,
            LoaderError::MissingLibrary {
                env_override: Some(_),
                ..
            }
        ),
        "unexpected error: {err:?}"
    );
    assert!(err.to_string().contains(DLL_PATH_ENV));

    // Adjacent to exe: `<dir>/vard-desktop-thin.exe` -> `<dir>/<lib_name>`.
    let adjacent_dll = dir.join(lib_name);
    fs::write(&adjacent_dll, b"placeholder").expect("write adjacent dll");
    let fake_exe = dir.join("vard-desktop-thin.exe");
    let resolved_adj =
        resolve_library_path(Some(&fake_exe), None).expect("resolve adjacent library");
    assert_eq!(resolved_adj, adjacent_dll);

    // From Cargo's `<profile>/deps/` directory -> finds `<profile>/<lib_name>`.
    let deps_exe = dir.join("deps").join("thin_test.exe");
    let resolved_deps =
        resolve_library_path(Some(&deps_exe), Some(OsStr::new(""))).expect("resolve from deps/");
    assert_eq!(resolved_deps, adjacent_dll);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn load_and_run_rejects_missing_or_corrupt_library_cleanly() {
    let dir = unique_temp_dir("invalid");
    let missing = dir.join("nope.dll");
    let err_missing = load_and_run(&missing).expect_err("missing file must error");
    assert!(matches!(err_missing, LoaderError::MissingLibrary { .. }));

    let corrupt = dir.join(expected_library_filename());
    fs::write(&corrupt, b"not a valid PE/ELF/Mach-O shared library").expect("write corrupt dll");
    let err_corrupt = load_and_run(&corrupt).expect_err("corrupt library must error");
    assert!(
        matches!(err_corrupt, LoaderError::LoadFailed { .. }),
        "expected LoadFailed for corrupt binary, got {err_corrupt:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

fn ensure_desktop_dll_built(thin_exe: &Path) -> PathBuf {
    let dll_path = locate_desktop_dll_from_thin_exe(thin_exe);
    if !dll_path.is_file() {
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf();
        let status = Command::new("cargo")
            .current_dir(&workspace_root)
            .args(["build", "-p", "vard-desktop", "--lib"])
            .status()
            .expect("build vard-desktop cdylib");
        assert!(status.success(), "building vard-desktop cdylib failed");
    }
    assert!(
        dll_path.is_file(),
        "expected desktop cdylib at `{}` alongside `{}`",
        dll_path.display(),
        thin_exe.display()
    );
    dll_path
}

fn copy_runtime_libs_into(profile_dir: &Path, dest_dir: &Path) {
    fs::create_dir_all(dest_dir).expect("create runtime dest dir");
    let lib_name = expected_library_filename();
    fs::copy(profile_dir.join(lib_name), dest_dir.join(lib_name)).expect("copy desktop cdylib");
    for entry in fs::read_dir(profile_dir)
        .expect("read profile dir")
        .filter_map(Result::ok)
    {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(OsStr::to_str) else {
            continue;
        };
        let is_vt_lib = name.eq_ignore_ascii_case("ghostty-vt.dll")
            || name.starts_with("libghostty-vt.so")
            || (name.starts_with("libghostty-vt") && name.ends_with(".dylib"));
        if is_vt_lib {
            fs::copy(&path, dest_dir.join(name)).expect("copy sibling ghostty-vt library");
        }
    }
}

#[test]
fn thin_launcher_exe_loads_desktop_dll_and_executes_headless_cli_flags() {
    let thin_exe = PathBuf::from(env!("CARGO_BIN_EXE_vard-desktop-thin"));
    let dll_path = ensure_desktop_dll_built(&thin_exe);
    let out_dir = unique_temp_dir("headless-run");
    let empty_updates = out_dir.join("empty-updates");

    // 1. Missing DLL via `VARD_DESKTOP_DLL_PATH` produces a clean non-zero exit + stderr message.
    let missing_out = Command::new(&thin_exe)
        .env(
            DLL_PATH_ENV,
            dll_path.with_file_name("missing_vard_desktop.dll"),
        )
        .arg("--list-scenes")
        .output()
        .expect("run thin exe with missing dll");
    assert!(
        !missing_out.status.success(),
        "thin exe must fail when VARD_DESKTOP_DLL_PATH is missing"
    );
    let missing_stderr = String::from_utf8_lossy(&missing_out.stderr);
    assert!(
        missing_stderr.contains("vard-desktop-thin:") && missing_stderr.contains(DLL_PATH_ENV),
        "expected actionable error message on stderr, got: {missing_stderr}"
    );

    // 2. Adjacent DLL loads cleanly and forwards `--list-scenes`.
    let list_out = Command::new(&thin_exe)
        .env_remove(DLL_PATH_ENV)
        .env(UPDATES_DIR_ENV, &empty_updates)
        .arg("--list-scenes")
        .output()
        .expect("run thin exe --list-scenes");
    assert!(
        list_out.status.success(),
        "thin exe --list-scenes failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&list_out.stdout),
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        list_stdout.contains("split-env-isolation"),
        "expected registered scene in --list-scenes output, got: {list_stdout}"
    );

    // 3. Thin launcher forwards `--headless-scene`, `--snap`, `--tree`, and `--settle` cleanly!
    let snap_path = out_dir.join("thin-split.png");
    let tree_path = out_dir.join("thin-split.json");

    let snap_out = Command::new(&thin_exe)
        .env_remove(DLL_PATH_ENV)
        .env(UPDATES_DIR_ENV, &empty_updates)
        .args([
            "--headless-scene",
            "split-env-isolation",
            "--size",
            "1120x700",
            "--scale",
            "1",
            "--settle",
            "--snap",
        ])
        .arg(&snap_path)
        .arg("--tree")
        .arg(&tree_path)
        .output()
        .expect("run thin exe headless snap+tree");
    assert!(
        snap_out.status.success(),
        "thin exe headless snap+tree failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&snap_out.stdout),
        String::from_utf8_lossy(&snap_out.stderr)
    );

    let png_bytes = fs::read(&snap_path).expect("read generated PNG");
    assert!(
        png_bytes.len() > 1_024
            && png_bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
        "expected valid non-empty PNG from thin launcher, got {} bytes",
        png_bytes.len()
    );
    let tree_json = fs::read_to_string(&tree_path).expect("read generated --tree JSON");
    assert!(
        tree_json.contains("\"vard-root\"")
            && tree_json.contains("\"vard-tab-strip\"")
            && tree_json.contains("\"split-node-1\"")
            && tree_json.contains("\"split-node-2\"")
            && tree_json.contains("\"pane-1-frame\"")
            && tree_json.contains("\"pane-6-frame\"")
            && tree_json.contains("\"pane-7-frame\""),
        "expected workspace split elements in --tree JSON from thin launcher"
    );

    // 4. Thin launcher forwards `--script` + `--at` cleanly, switching focus to prod Pane!
    let script_path = out_dir.join("focus-prod.script");
    fs::write(
        &script_path,
        r#"[
  {"t": 0.05, "type": "click", "key": "pane-6-terminal-viewport"}
]"#,
    )
    .expect("write headless script");
    let after_tree_path = out_dir.join("thin-split-after-prod.json");
    let script_out = Command::new(&thin_exe)
        .env_remove(DLL_PATH_ENV)
        .env(UPDATES_DIR_ENV, &empty_updates)
        .args([
            "--headless-scene",
            "split-env-isolation",
            "--size",
            "1120x700",
            "--scale",
            "1",
            "--settle",
            "--script",
        ])
        .arg(&script_path)
        .args(["--at", "0.20", "--tree"])
        .arg(&after_tree_path)
        .output()
        .expect("run thin exe --script");
    assert!(
        script_out.status.success(),
        "thin exe --script failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&script_out.stdout),
        String::from_utf8_lossy(&script_out.stderr)
    );
    let after_tree = fs::read_to_string(&after_tree_path).expect("read post-script --tree JSON");
    assert!(
        after_tree.contains("\"vard-env-warning-bar\"") && after_tree.contains("生产环境聚焦中"),
        "expected clicking prod Pane via --script through thin launcher to activate prod warning bar"
    );

    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn ab_resolution_seam_handles_activation_load_fallback_crash_rollback_and_override() {
    let dir = unique_temp_dir("ab-seam");
    let bin_dir = dir.join("bin");
    let updates_dir = dir.join("updates");
    fs::create_dir_all(&bin_dir).expect("create bin dir");
    let lib_name = expected_library_filename();

    let fake_exe = bin_dir.join("vard-desktop-thin.exe");
    let bundled_lib = bin_dir.join(lib_name);
    fs::write(&bundled_lib, b"bundled").expect("write bundled placeholder");

    let v015_dir = updates_dir.join("versions").join("0.1.5");
    let v020_dir = updates_dir.join("versions").join("0.2.0");
    let override_lib = dir.join("override_vard_desktop.dll");
    fs::create_dir_all(&v015_dir).expect("create v015 dir");
    fs::create_dir_all(&v020_dir).expect("create v020 dir");
    let v015_lib = v015_dir.join(lib_name);
    let v020_lib = v020_dir.join(lib_name);
    fs::write(&v015_lib, b"v0.1.5").expect("write v015 lib");
    fs::write(&v020_lib, b"v0.2.0").expect("write v020 lib");
    fs::write(&override_lib, b"override").expect("write override lib");

    // 1. Normal A/B activation: loads 0.2.0 and atomically increments `boot_attempts` to 1.
    let initial = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("0.2.0".to_owned()),
        previous_version: Some("0.1.5".to_owned()),
        pending_health_check: true,
        boot_attempts: 0,
        failed_versions: Vec::new(),
        updated_at_epoch_secs: 100,
    };
    write_active_release_atomic(&updates_dir, &initial).expect("write initial active-release");

    let mut attempts = Vec::new();
    let code = run_with_loader(
        Some(&fake_exe),
        None,
        Some(&updates_dir),
        |path, rolled_back_from| {
            attempts.push((path.to_path_buf(), rolled_back_from.map(str::to_owned)));
            Ok(0)
        },
    )
    .expect("normal A/B launch succeeds");
    assert_eq!(code, 0);
    assert_eq!(attempts, vec![(v020_lib.clone(), None)]);
    let after_first_boot = read_active_release(&updates_dir).expect("read active-release");
    assert_eq!(after_first_boot.active_version.as_deref(), Some("0.2.0"));
    assert!(after_first_boot.pending_health_check);
    assert_eq!(after_first_boot.boot_attempts, 1);

    // 2. Crash-before-first-frame (`pending_health_check == true && boot_attempts == 1`):
    //    Next launch rolls back automatically to `previous_version` ("0.1.5"), records "0.2.0" in
    //    `failed_versions`, resets pending flag & attempts, and passes `rolled_back_from = Some("0.2.0")`.
    attempts.clear();
    let code = run_with_loader(
        Some(&fake_exe),
        None,
        Some(&updates_dir),
        |path, rolled_back_from| {
            attempts.push((path.to_path_buf(), rolled_back_from.map(str::to_owned)));
            Ok(0)
        },
    )
    .expect("auto-rollback launch succeeds");
    assert_eq!(code, 0);
    assert_eq!(attempts, vec![(v015_lib.clone(), Some("0.2.0".to_owned()))]);
    let after_rollback = read_active_release(&updates_dir).expect("read rolled-back state");
    assert_eq!(after_rollback.active_version.as_deref(), Some("0.1.5"));
    assert_eq!(after_rollback.previous_version, None);
    assert!(!after_rollback.pending_health_check);
    assert_eq!(after_rollback.boot_attempts, 0);
    assert_eq!(after_rollback.failed_versions, vec!["0.2.0".to_owned()]);

    // 3. Immediate in-process load-error fallback: 0.2.0 LoadFailed -> 0.1.5 LoadFailed -> bundled!
    let corrupt_state = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("0.2.0".to_owned()),
        previous_version: Some("0.1.5".to_owned()),
        pending_health_check: true,
        boot_attempts: 0,
        failed_versions: Vec::new(),
        updated_at_epoch_secs: 200,
    };
    write_active_release_atomic(&updates_dir, &corrupt_state).expect("seed corrupt state");

    attempts.clear();
    let code = run_with_loader(
        Some(&fake_exe),
        None,
        Some(&updates_dir),
        |path, rolled_back_from| {
            attempts.push((path.to_path_buf(), rolled_back_from.map(str::to_owned)));
            if path == v020_lib || path == v015_lib {
                Err(LoaderError::LoadFailed {
                    path: path.to_path_buf(),
                    detail: "simulated corrupt staged library".to_owned(),
                })
            } else {
                Ok(0)
            }
        },
    )
    .expect("double load-error falls back to bundled sibling in same launch");
    assert_eq!(code, 0);
    assert_eq!(
        attempts,
        vec![
            (v020_lib.clone(), None),
            (v015_lib.clone(), Some("0.2.0".to_owned())),
            (bundled_lib.clone(), Some("0.2.0".to_owned())),
        ]
    );
    let after_double_fallback = read_active_release(&updates_dir).expect("read fallback state");
    assert_eq!(after_double_fallback.active_version, None);
    assert_eq!(after_double_fallback.previous_version, None);
    assert!(!after_double_fallback.pending_health_check);
    assert_eq!(after_double_fallback.boot_attempts, 0);
    assert_eq!(
        after_double_fallback.failed_versions,
        vec!["0.2.0".to_owned(), "0.1.5".to_owned()]
    );

    // 4. `VARD_DESKTOP_DLL_PATH` override takes highest priority and does NOT mutate
    //    `active-release.json`.
    let untouched = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("0.2.0".to_owned()),
        previous_version: Some("0.1.5".to_owned()),
        pending_health_check: true,
        boot_attempts: 0,
        failed_versions: Vec::new(),
        updated_at_epoch_secs: 300,
    };
    write_active_release_atomic(&updates_dir, &untouched).expect("seed untouched state");
    attempts.clear();
    let code = run_with_loader(
        Some(&fake_exe),
        Some(override_lib.as_os_str()),
        Some(&updates_dir),
        |path, rolled_back_from| {
            attempts.push((path.to_path_buf(), rolled_back_from.map(str::to_owned)));
            Ok(0)
        },
    )
    .expect("override launch succeeds");
    assert_eq!(code, 0);
    assert_eq!(attempts, vec![(override_lib.clone(), None)]);
    assert_eq!(read_active_release(&updates_dir), Some(untouched));

    // 5. Path traversal version name in `active-release.json` is rejected and falls back cleanly.
    let traversal = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("../bin".to_owned()),
        previous_version: Some("0.1.5".to_owned()),
        pending_health_check: true,
        boot_attempts: 0,
        failed_versions: Vec::new(),
        updated_at_epoch_secs: 400,
    };
    write_active_release_atomic(&updates_dir, &traversal).expect("seed traversal state");
    attempts.clear();
    let code = run_with_loader(
        Some(&fake_exe),
        None,
        Some(&updates_dir),
        |path, rolled_back_from| {
            attempts.push((path.to_path_buf(), rolled_back_from.map(str::to_owned)));
            Ok(0)
        },
    )
    .expect("path traversal falls back to safe previous_version");
    assert_eq!(code, 0);
    assert_eq!(
        attempts,
        vec![(v015_lib.clone(), Some("../bin".to_owned()))]
    );
    let after_traversal = read_active_release(&updates_dir).expect("read post-traversal state");
    assert_eq!(after_traversal.active_version.as_deref(), Some("0.1.5"));
    assert!(after_traversal.failed_versions.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn thin_launcher_exe_end_to_end_ab_activation_corrupt_fallback_and_crash_rollback() {
    let thin_exe = PathBuf::from(env!("CARGO_BIN_EXE_vard-desktop-thin"));
    let dll_path = ensure_desktop_dll_built(&thin_exe);
    let profile_dir = dll_path.parent().expect("profile dir");
    let lib_name = expected_library_filename();

    let dir = unique_temp_dir("ab-e2e");
    let isolated_bin_dir = dir.join("isolated-bin");
    let updates_dir = dir.join("updates");
    fs::create_dir_all(&isolated_bin_dir).expect("create isolated bin dir");

    // Copy ONLY `vard-desktop-thin` into `isolated_bin_dir` (no adjacent desktop DLL yet!),
    // proving A/B activation genuinely loads from `<updates_dir>/versions/<ver>/`.
    let isolated_thin_exe =
        isolated_bin_dir.join(thin_exe.file_name().expect("thin exe file name"));
    fs::copy(&thin_exe, &isolated_thin_exe).expect("copy thin exe");

    let v020_dir = updates_dir.join("versions").join("0.2.0");
    let v015_dir = updates_dir.join("versions").join("0.1.5");
    copy_runtime_libs_into(profile_dir, &v020_dir);
    copy_runtime_libs_into(profile_dir, &v015_dir);

    // 1. Normal A/B activation from staged `versions/0.2.0/` via non-live CLI (`--list-scenes`).
    //    Non-live utility invocations MUST resolve the staged library WITHOUT incrementing
    //    `boot_attempts` or mutating `active-release.json`.
    let initial_pending = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("0.2.0".to_owned()),
        previous_version: Some("0.1.5".to_owned()),
        pending_health_check: true,
        boot_attempts: 0,
        failed_versions: Vec::new(),
        updated_at_epoch_secs: 1000,
    };
    write_active_release_atomic(&updates_dir, &initial_pending).expect("write active-release.json");

    let out_activate = Command::new(&isolated_thin_exe)
        .env_remove(DLL_PATH_ENV)
        .env(UPDATES_DIR_ENV, &updates_dir)
        .arg("--list-scenes")
        .output()
        .expect("run isolated thin exe against staged 0.2.0");
    assert!(
        out_activate.status.success(),
        "staged 0.2.0 activation failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out_activate.stdout),
        String::from_utf8_lossy(&out_activate.stderr)
    );
    assert!(String::from_utf8_lossy(&out_activate.stdout).contains("split-env-isolation"));

    // Non-live `--list-scenes` must leave `boot_attempts == 0` and `active-release.json` untouched!
    assert_eq!(
        read_active_release(&updates_dir),
        Some(initial_pending),
        "non-live --list-scenes must never increment boot_attempts or mutate active-release.json"
    );

    // 2. Non-live CLI with corrupt `0.2.0` falls back cleanly to `0.1.5` in-process WITHOUT
    //    mutating `active-release.json` on disk.
    fs::write(v020_dir.join(lib_name), b"corrupt-staged-lib").expect("corrupt 0.2.0");
    let state_before_corrupt_cli = read_active_release(&updates_dir).expect("read state");
    let out_fallback_cli = Command::new(&isolated_thin_exe)
        .env_remove(DLL_PATH_ENV)
        .env(UPDATES_DIR_ENV, &updates_dir)
        .arg("--list-scenes")
        .output()
        .expect("run isolated thin exe with corrupt 0.2.0 falling back to 0.1.5");
    assert!(
        out_fallback_cli.status.success(),
        "non-live fallback to 0.1.5 failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out_fallback_cli.stdout),
        String::from_utf8_lossy(&out_fallback_cli.stderr)
    );
    assert!(String::from_utf8_lossy(&out_fallback_cli.stdout).contains("split-env-isolation"));
    assert_eq!(
        read_active_release(&updates_dir),
        Some(state_before_corrupt_cli),
        "non-live CLI fallback must not mutate active-release.json"
    );

    // 3. Load-error fallback from corrupt `0.3.0` -> bundled sibling library via non-live CLI.
    copy_runtime_libs_into(profile_dir, &isolated_bin_dir);
    let v030_dir = updates_dir.join("versions").join("0.3.0");
    fs::create_dir_all(&v030_dir).expect("create v030 dir");
    fs::write(v030_dir.join(lib_name), b"not-a-valid-shared-library").expect("write corrupt 0.3.0");
    let corrupt_030 = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("0.3.0".to_owned()),
        previous_version: None,
        pending_health_check: true,
        boot_attempts: 0,
        failed_versions: Vec::new(),
        updated_at_epoch_secs: 2000,
    };
    write_active_release_atomic(&updates_dir, &corrupt_030).expect("seed corrupt 0.3.0 state");

    let out_corrupt_fallback = Command::new(&isolated_thin_exe)
        .env_remove(DLL_PATH_ENV)
        .env(UPDATES_DIR_ENV, &updates_dir)
        .arg("--list-scenes")
        .output()
        .expect("run isolated thin exe with corrupt 0.3.0");
    assert!(
        out_corrupt_fallback.status.success(),
        "corrupt 0.3.0 bundled fallback failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out_corrupt_fallback.stdout),
        String::from_utf8_lossy(&out_corrupt_fallback.stderr)
    );
    assert!(String::from_utf8_lossy(&out_corrupt_fallback.stdout).contains("split-env-isolation"));
    assert_eq!(
        read_active_release(&updates_dir),
        Some(corrupt_030),
        "non-live CLI bundled fallback must keep active-release.json untouched"
    );

    // 4. `VARD_DESKTOP_DLL_PATH` override beats `active-release.json` and leaves it untouched.
    let preserved = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("0.3.0".to_owned()),
        previous_version: None,
        pending_health_check: true,
        boot_attempts: 0,
        failed_versions: Vec::new(),
        updated_at_epoch_secs: 3000,
    };
    write_active_release_atomic(&updates_dir, &preserved).expect("seed preserved state");
    let out_override = Command::new(&isolated_thin_exe)
        .env(DLL_PATH_ENV, &dll_path)
        .env(UPDATES_DIR_ENV, &updates_dir)
        .arg("--list-scenes")
        .output()
        .expect("run thin exe with VARD_DESKTOP_DLL_PATH override");
    assert!(
        out_override.status.success(),
        "VARD_DESKTOP_DLL_PATH override failed: {}",
        String::from_utf8_lossy(&out_override.stderr)
    );
    assert_eq!(read_active_release(&updates_dir), Some(preserved));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn thin_launcher_exports_version_and_exe_env_before_loading() {
    const PROBE_CHILD_ENV: &str = "VARD_THIN_LAUNCHER_ENV_PROBE_CHILD";

    if std::env::var_os(PROBE_CHILD_ENV).is_some() {
        // Single-threaded child process: invoke `run_thin_launcher()` against a corrupt DLL override
        // so `export_launcher_env` executes right before `load_and_run` fails cleanly.
        let err = run_thin_launcher().expect_err("corrupt override DLL must return LoadFailed");
        assert!(
            matches!(err, LoaderError::LoadFailed { .. }),
            "expected LoadFailed, got {err:?}"
        );
        assert_eq!(
            std::env::var(LAUNCHER_VERSION_ENV).as_deref(),
            Ok(CURRENT_LAUNCHER_VERSION)
        );
        let expected_exe = std::env::current_exe().expect("current_exe");
        assert_eq!(
            std::env::var_os(LAUNCHER_EXE_ENV),
            Some(expected_exe.into_os_string())
        );
        assert!(std::env::var_os(ROLLED_BACK_FROM_ENV).is_none());
        return;
    }

    let dir = unique_temp_dir("env-probe");
    let corrupt = dir.join(expected_library_filename());
    fs::write(&corrupt, b"corrupt-probe-binary").expect("write corrupt probe file");

    let current_test_exe = std::env::current_exe().expect("current test exe");
    let out = Command::new(current_test_exe)
        .env(PROBE_CHILD_ENV, "1")
        .env(DLL_PATH_ENV, &corrupt)
        .env_remove(LAUNCHER_VERSION_ENV)
        .env_remove(LAUNCHER_EXE_ENV)
        .env(ROLLED_BACK_FROM_ENV, "stale-version")
        .args([
            "--exact",
            "thin_launcher_exports_version_and_exe_env_before_loading",
            "--test-threads=1",
        ])
        .output()
        .expect("spawn single-threaded env probe child");
    let _ = fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "env probe child failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn non_live_cli_detection_and_readonly_ab_resolution_preserve_boot_attempts() {
    assert!(is_non_live_cli_invocation(["--list-scenes"]));
    assert!(is_non_live_cli_invocation(["--headless-scene", "foo"]));
    assert!(is_non_live_cli_invocation(["--headless-scene=foo"]));
    assert!(is_non_live_cli_invocation(["--snap", "out.png"]));
    assert!(is_non_live_cli_invocation(["--snap=out.png"]));
    assert!(is_non_live_cli_invocation(["--tree=out.json"]));
    assert!(is_non_live_cli_invocation(["--script=test.script"]));
    assert!(is_non_live_cli_invocation(["--help"]));
    assert!(is_non_live_cli_invocation(["-h"]));
    assert!(is_non_live_cli_invocation(["--bench-startup"]));
    assert!(!is_non_live_cli_invocation::<[&str; 0], &str>([]));
    assert!(!is_non_live_cli_invocation(["--ssh", "ops@10.0.0.1"]));

    let dir = unique_temp_dir("non-live-preserve");
    let bin_dir = dir.join("bin");
    let updates_dir = dir.join("updates");
    let lib_name = expected_library_filename();
    fs::create_dir_all(&bin_dir).expect("create bin dir");
    let fake_exe = bin_dir.join("vard-desktop-thin.exe");
    fs::write(bin_dir.join(lib_name), b"bundled").expect("write bundled");
    let v020_dir = updates_dir.join("versions").join("0.2.0");
    fs::create_dir_all(&v020_dir).expect("create v020 dir");
    let v020_lib = v020_dir.join(lib_name);
    fs::write(&v020_lib, b"v0.2.0").expect("write v020");

    let initial = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("0.2.0".to_owned()),
        previous_version: None,
        pending_health_check: true,
        boot_attempts: 0,
        failed_versions: Vec::new(),
        updated_at_epoch_secs: 500,
    };
    write_active_release_atomic(&updates_dir, &initial).expect("write initial");

    let mut loaded = Vec::new();
    let code = run_with_loader_mode(
        Some(&fake_exe),
        None,
        Some(&updates_dir),
        false,
        |path, rolled_back| {
            loaded.push((path.to_path_buf(), rolled_back.map(str::to_owned)));
            Ok(0)
        },
    )
    .expect("non-live launch succeeds");
    assert_eq!(code, 0);
    assert_eq!(loaded, vec![(v020_lib, None)]);
    assert_eq!(
        read_active_release(&updates_dir),
        Some(initial),
        "non-live mode must not increment boot_attempts"
    );

    let _ = fs::remove_dir_all(&dir);
}
