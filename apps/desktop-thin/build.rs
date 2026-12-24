//! Embeds the Vard Style A Win32 application icon (`assets/brand/vard.ico`) into the Windows
//! thin-shell launcher executable (`vard-desktop-thin.exe`) when building on Windows MSVC.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let brand_dir = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("assets")
        .join("brand");
    let rc_path = brand_dir.join("vard.rc");
    let ico_path = brand_dir.join("vard.ico");

    println!("cargo:rerun-if-changed={}", rc_path.display());
    println!("cargo:rerun-if-changed={}", ico_path.display());

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    if !rc_path.is_file() || !ico_path.is_file() {
        return;
    }

    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=rc.exe not found; skipping Windows EXE icon resource embedding");
        return;
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let res_path = out_dir.join("vard_icon.res");

    let status = Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/I")
        .arg(&brand_dir)
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .status();

    match status {
        Ok(st) if st.success() => {
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
        }
        Ok(st) => {
            println!(
                "cargo:warning=rc.exe exited with {st}; skipping Windows EXE icon resource embedding"
            );
        }
        Err(err) => {
            println!(
                "cargo:warning=failed to run rc.exe ({err}); skipping Windows EXE icon resource embedding"
            );
        }
    }
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let arch_dir = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86") => "x86",
        _ => "x64",
    };

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<PathBuf> = std::fs::read_dir(kits_bin)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    for version_dir in versions.into_iter().rev() {
        let candidate = version_dir.join(arch_dir).join("rc.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
