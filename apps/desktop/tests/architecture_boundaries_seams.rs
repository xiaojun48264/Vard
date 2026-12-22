use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("apps/desktop sits two levels below workspace root")
        .to_path_buf()
}

fn parse_workspace_members(root_cargo_toml: &str) -> Vec<String> {
    let mut members = Vec::new();
    let mut in_members = false;
    for raw_line in root_cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if !in_members {
            if line.starts_with("members") && line.contains('[') {
                in_members = true;
                if let Some(after) = line.split_once('[').map(|(_, r)| r) {
                    collect_quoted_strings(after, &mut members);
                    if after.contains(']') {
                        break;
                    }
                }
            }
            continue;
        }
        collect_quoted_strings(line, &mut members);
        if line.contains(']') {
            break;
        }
    }
    members
}

fn collect_quoted_strings(segment: &str, out: &mut Vec<String>) {
    let mut rest = segment;
    while let Some((_, after_open)) = rest.split_once('"') {
        if let Some((quoted, after_close)) = after_open.split_once('"') {
            if !quoted.is_empty() {
                out.push(quoted.to_owned());
            }
            rest = after_close;
        } else {
            break;
        }
    }
}

fn parse_manifest_dependencies(cargo_toml: &str) -> Vec<String> {
    let mut deps = Vec::new();
    let mut section = String::new();
    for raw_line in cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_owned();
            continue;
        }
        let is_dep_section = section == "dependencies"
            || section == "dev-dependencies"
            || section == "build-dependencies"
            || section.ends_with(".dependencies")
            || section.ends_with(".dev-dependencies")
            || section.ends_with(".build-dependencies");
        if !is_dep_section {
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once('=') {
            let key = lhs.trim().trim_matches('"');
            let dep_name = if let Some((_, after_pkg)) = rhs.split_once("package") {
                let mut quoted = Vec::new();
                collect_quoted_strings(after_pkg, &mut quoted);
                quoted.into_iter().next().unwrap_or_else(|| key.to_owned())
            } else {
                key.to_owned()
            };
            if !dep_name.is_empty() {
                deps.push(dep_name);
            }
        }
    }
    deps
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if !dir.is_dir() {
        return;
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read `{}`: {e}", dir.display()))
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn strip_cfg_test_tail(src: &str) -> &str {
    // Production UI source modules put inline unit tests at the bottom under `#[cfg(test)]`.
    src.split("#[cfg(test)]").next().unwrap_or(src)
}

fn code_without_line_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let code = line.split("//").next().unwrap_or("");
        out.push_str(code);
        out.push('\n');
    }
    out
}

#[test]
fn workspace_has_exact_15_v1_crates_and_no_web_crate() {
    let root = workspace_root();
    let root_toml = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    let members = parse_workspace_members(&root_toml);

    let expected: BTreeSet<String> = [
        "crates/app-kernel",
        "crates/app-kit",
        "crates/plugin-runtime",
        "crates/sftp-core",
        "crates/ssh-core",
        "crates/vault-core",
        "crates/vt-core",
        "features/feature-host-explorer",
        "features/feature-metrics-bar",
        "features/feature-port-forward",
        "features/feature-sftp-browser",
        "features/feature-snippets",
        "features/feature-terminal-surface",
        "apps/desktop",
        "apps/desktop-thin",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    let actual: BTreeSet<String> = members.iter().cloned().collect();
    assert_eq!(
        members.len(),
        15,
        "Vard Desktop v1 workspace must contain exactly 15 crates; got {members:?}"
    );
    assert_eq!(actual, expected, "workspace members drifted from v1 spec");
    assert!(
        !root.join("apps/web").exists(),
        "apps/web/ is explicitly Out of Scope for Vard Desktop v1"
    );
}

#[test]
fn tier2_feature_crates_have_zero_horizontal_cargo_dependencies() {
    let root = workspace_root();
    let feature_crates = [
        "feature-host-explorer",
        "feature-metrics-bar",
        "feature-port-forward",
        "feature-sftp-browser",
        "feature-snippets",
        "feature-terminal-surface",
    ];
    let feature_set: BTreeSet<&str> = feature_crates.into_iter().collect();

    for crate_name in feature_crates {
        let manifest_path = root.join("features").join(crate_name).join("Cargo.toml");
        let content = fs::read_to_string(&manifest_path)
            .unwrap_or_else(|e| panic!("failed to read `{}`: {e}", manifest_path.display()));
        let deps = parse_manifest_dependencies(&content);
        let horizontal: Vec<String> = deps
            .into_iter()
            .filter(|dep| feature_set.contains(dep.as_str()))
            .collect();
        assert!(
            horizontal.is_empty(),
            "Red Line #1 violated: Tier-2 crate `{crate_name}` depends horizontally on {horizontal:?}"
        );
    }
}

#[test]
fn vt_core_has_zero_direct_or_transitive_russh_dependencies() {
    let root = workspace_root();
    let vt_manifest =
        fs::read_to_string(root.join("crates/vt-core/Cargo.toml")).expect("read vt-core manifest");
    let direct_deps = parse_manifest_dependencies(&vt_manifest);
    assert!(
        !direct_deps.iter().any(|d| d.starts_with("russh")),
        "Red Line #4 violated: vt-core Cargo.toml directly depends on russh: {direct_deps:?}"
    );

    let output = Command::new("cargo")
        .current_dir(&root)
        .args(["tree", "-p", "vt-core", "--prefix", "none"])
        .output()
        .expect("run cargo tree -p vt-core");
    assert!(
        output.status.success(),
        "cargo tree -p vt-core failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8_lossy(&output.stdout);
    let russh_lines: Vec<&str> = tree
        .lines()
        .filter(|line| line.to_ascii_lowercase().contains("russh"))
        .collect();
    assert!(
        russh_lines.is_empty(),
        "Red Line #4 violated: vt-core transitively depends on russh: {russh_lines:?}"
    );
}

#[test]
fn ui_thread_sources_contain_zero_blocking_send_recv_or_block_on() {
    let root = workspace_root();
    let ui_src_dirs = [
        root.join("apps/desktop/src"),
        root.join("crates/app-kernel/src"),
        root.join("crates/app-kit/src"),
        root.join("features/feature-host-explorer/src"),
        root.join("features/feature-metrics-bar/src"),
        root.join("features/feature-port-forward/src"),
        root.join("features/feature-sftp-browser/src"),
        root.join("features/feature-snippets/src"),
        root.join("features/feature-terminal-surface/src"),
    ];
    let forbidden = ["blocking_send(", "blocking_recv(", ".block_on("];

    let mut files = Vec::new();
    for dir in &ui_src_dirs {
        collect_rs_files(dir, &mut files);
    }
    assert!(!files.is_empty(), "expected UI source files to scan");

    let mut violations = Vec::new();
    for path in files {
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read `{}`: {e}", path.display()));
        let prod_code = code_without_line_comments(strip_cfg_test_tail(&raw));
        for pattern in forbidden {
            if prod_code.contains(pattern) {
                violations.push(format!("{}: contains `{pattern}`", path.display()));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Red Line #4 violated: blocking calls found on UI thread paths:\n{}",
        violations.join("\n")
    );
}

#[test]
fn unsafe_code_is_forbidden_in_ui_and_feature_crates_and_confined_to_ffi_boundaries() {
    let root = workspace_root();
    let forbid_crates = [
        "crates/app-kit/src/lib.rs",
        "crates/plugin-runtime/src/lib.rs",
        "crates/sftp-core/src/lib.rs",
        "crates/vault-core/src/lib.rs",
        "features/feature-host-explorer/src/lib.rs",
        "features/feature-metrics-bar/src/lib.rs",
        "features/feature-port-forward/src/lib.rs",
        "features/feature-sftp-browser/src/lib.rs",
        "features/feature-snippets/src/lib.rs",
        "features/feature-terminal-surface/src/lib.rs",
        "apps/desktop/src/main.rs",
        "apps/desktop-thin/src/main.rs",
    ];
    for rel in forbid_crates {
        let path = root.join(rel);
        let src = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read `{}`: {e}", path.display()));
        assert!(
            src.contains("#![forbid(unsafe_code)]"),
            "expected `#![forbid(unsafe_code)]` in `{rel}`"
        );
    }

    let ffi_boundaries = ["apps/desktop/src/ffi.rs", "apps/desktop-thin/src/loader.rs"];
    for rel in ffi_boundaries {
        let path = root.join(rel);
        let src = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read `{}`: {e}", path.display()));
        assert!(
            src.contains("// SAFETY:"),
            "FFI boundary `{rel}` must document every unsafe block with explicit `// SAFETY:` comments"
        );
    }

    let desktop_lib =
        fs::read_to_string(root.join("apps/desktop/src/lib.rs")).expect("read desktop lib.rs");
    assert!(
        desktop_lib.contains("#![deny(unsafe_code)]")
            || desktop_lib.contains("#![forbid(unsafe_code)]"),
        "apps/desktop/src/lib.rs must deny unsafe_code outside the dedicated ffi module"
    );
    let thin_lib = fs::read_to_string(root.join("apps/desktop-thin/src/lib.rs"))
        .expect("read desktop-thin lib.rs");
    assert!(
        thin_lib.contains("#![deny(unsafe_code)]") || thin_lib.contains("#![forbid(unsafe_code)]"),
        "apps/desktop-thin/src/lib.rs must deny unsafe_code outside the dedicated loader module"
    );
}
