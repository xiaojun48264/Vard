use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use vard_desktop_thin::{
    DLL_PATH_ENV, LoaderError, expected_library_filename, load_and_run, resolve_library_path,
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

#[test]
fn thin_launcher_exe_loads_desktop_dll_and_executes_headless_cli_flags() {
    let thin_exe = PathBuf::from(env!("CARGO_BIN_EXE_vard-desktop-thin"));
    let dll_path = locate_desktop_dll_from_thin_exe(&thin_exe);

    // Ensure `vard_desktop.dll` is built in the same profile directory as `vard-desktop-thin`.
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
    let out_dir = unique_temp_dir("headless-run");
    let snap_path = out_dir.join("thin-split.png");
    let tree_path = out_dir.join("thin-split.json");

    let snap_out = Command::new(&thin_exe)
        .env_remove(DLL_PATH_ENV)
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
        after_tree.contains("\"vard-env-warning-bar\"")
            && after_tree.contains("PRODUCTION ENVIRONMENT"),
        "expected clicking prod Pane via --script through thin launcher to activate prod warning bar"
    );

    let _ = fs::remove_dir_all(&out_dir);
}
