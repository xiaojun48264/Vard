//! Locates or downloads the official prebuilt `libghostty-vt` C ABI library.
//!
//! Lookup order (never requires a local Zig toolchain):
//! 1. `GHOSTTY_VT_LIB_DIR` or `GHOSTTY_VT_DIR` environment override.
//! 2. Warm local cache (`%LOCALAPPDATA%\vard\ghostty-vt\1.1.0` on Windows,
//!    `$XDG_CACHE_HOME/vard/ghostty-vt/1.1.0` or `~/.cache/vard/ghostty-vt/1.1.0` on Unix).
//! 3. Download and SHA-256 verify the official prebuilt archive from
//!    `https://release.files.ghostty.org/libghostty-vt/1.1.0/`.

use std::env;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const GHOSTTY_VT_VERSION: &str = "1.1.0";
const RELEASE_BASE_URL: &str = "https://release.files.ghostty.org/libghostty-vt/1.1.0";

const WIN_X86_64_ARCHIVE: &str = "ghostty-vt-1.1.0-x86_64-windows-gnu.zip";
const WIN_X86_64_SHA256: &str = "60682358c929102311e06f73581359bbf2f14deeb6aa146ceb56d013755a2d7c";

const WIN_AARCH64_ARCHIVE: &str = "ghostty-vt-1.1.0-aarch64-windows-gnu.zip";
const WIN_AARCH64_SHA256: &str = "23186ef7ae9984d3a490f576694b24f8519144fefc88b4dc56192356e7e04d3e";

const MACOS_XCFRAMEWORK_ARCHIVE: &str = "ghostty-vt-1.1.0.xcframework.zip";
const MACOS_XCFRAMEWORK_SHA256: &str =
    "b5f38b438b152a9814ecb17b97b8303e61a56533613034f4486af4395def236a";

fn main() {
    println!("cargo:rerun-if-env-changed=GHOSTTY_VT_LIB_DIR");
    println!("cargo:rerun-if-env-changed=GHOSTTY_VT_DIR");
    println!("cargo:rerun-if-env-changed=GHOSTTY_VT_PREFER_SHARED");
    println!("cargo:rerun-if-env-changed=VARD_GHOSTTY_VT_CACHE_DIR");

    let target_os = env::var("CARGO_CFG_TARGET_OS").expect("CARGO_CFG_TARGET_OS not set");
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").expect("CARGO_CFG_TARGET_ARCH not set");
    if let Some(override_dir) = env::var_os("GHOSTTY_VT_LIB_DIR")
        .or_else(|| env::var_os("GHOSTTY_VT_DIR"))
        .map(PathBuf::from)
    {
        link_from_dir(&override_dir, &target_os);
        return;
    }

    match target_os.as_str() {
        "windows" => {
            let (archive, sha256, root_folder) = match target_arch.as_str() {
                "x86_64" => (
                    WIN_X86_64_ARCHIVE,
                    WIN_X86_64_SHA256,
                    "ghostty-vt-1.1.0-x86_64-windows-gnu",
                ),
                "aarch64" => (
                    WIN_AARCH64_ARCHIVE,
                    WIN_AARCH64_SHA256,
                    "ghostty-vt-1.1.0-aarch64-windows-gnu",
                ),
                other => panic!(
                    "unsupported Windows architecture `{other}` for prebuilt libghostty-vt; \
                     set GHOSTTY_VT_LIB_DIR"
                ),
            };
            let extracted = ensure_prebuilt_zip(archive, sha256, root_folder);
            link_from_dir(&extracted, &target_os);
        }
        "macos" => {
            let extracted = ensure_prebuilt_zip(
                MACOS_XCFRAMEWORK_ARCHIVE,
                MACOS_XCFRAMEWORK_SHA256,
                "ghostty-vt.xcframework",
            );
            let lib_dir = extracted.join("macos-arm64_x86_64");
            println!("cargo:rustc-link-search=native={}", lib_dir.display());
            println!("cargo:rustc-link-lib=static=ghostty-vt");
            println!("cargo:rustc-link-lib=c++");
        }
        other => {
            // Note: Ghostty 1.1.0 publishes official prebuilt binaries for Windows and macOS
            // (xcframework) only; on Linux/BSD use `GHOSTTY_VT_LIB_DIR`, local cache, or system libs.
            let cache_dir = default_cache_root().join(format!("{other}-{target_arch}"));
            if cache_dir.is_dir() {
                link_from_dir(&cache_dir, &target_os);
            } else {
                println!("cargo:rustc-link-lib=dylib=ghostty-vt");
            }
        }
    }
}

fn link_from_dir(dir: &Path, target_os: &str) {
    if target_os == "windows" {
        let lib_dir = if dir.join("lib").is_dir() {
            dir.join("lib")
        } else {
            dir.to_path_buf()
        };
        let bin_dir = if dir.join("bin").is_dir() {
            dir.join("bin")
        } else {
            dir.to_path_buf()
        };

        println!("cargo:rustc-link-search=native={}", lib_dir.display());
        println!("cargo:rustc-link-search=native={}", bin_dir.display());
        println!("cargo:rustc-link-lib=dylib=ghostty-vt");

        stage_windows_runtime_dll(&bin_dir);
    } else {
        let lib_dir = if dir.join("lib").is_dir() {
            dir.join("lib")
        } else {
            dir.to_path_buf()
        };
        println!("cargo:rustc-link-search=native={}", lib_dir.display());
        let prefer_shared = env::var("GHOSTTY_VT_PREFER_SHARED")
            .ok()
            .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE"));
        if !prefer_shared && lib_dir.join("libghostty-vt.a").is_file() {
            println!("cargo:rustc-link-lib=static=ghostty-vt");
        } else {
            println!("cargo:rustc-link-lib=dylib=ghostty-vt");
            stage_unix_runtime_libs(&lib_dir, target_os);
        }
    }
}

fn stage_unix_runtime_libs(lib_dir: &Path, target_os: &str) {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let Some(profile_dir) = out_dir
        .ancestors()
        .find(|p| p.file_name().is_some_and(|n| n == "build"))
        .and_then(Path::parent)
    else {
        return;
    };

    let targets = [profile_dir.to_path_buf(), profile_dir.join("deps")];
    if let Ok(entries) = fs::read_dir(lib_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let is_shared = (target_os == "macos"
                && name.starts_with("libghostty-vt")
                && name.ends_with(".dylib"))
                || (target_os != "macos" && name.starts_with("libghostty-vt.so"));
            if is_shared {
                for target_dir in &targets {
                    if target_dir.is_dir() || fs::create_dir_all(target_dir).is_ok() {
                        copy_if_changed(&path, &target_dir.join(name));
                    }
                }
            }
        }
    }
}

fn stage_windows_runtime_dll(bin_dir: &Path) {
    let dll_src = bin_dir.join("ghostty-vt.dll");
    if !dll_src.is_file() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    // Locate `<target>/<profile>` by walking up to the `build` directory and taking its parent.
    let Some(profile_dir) = out_dir
        .ancestors()
        .find(|p| p.file_name().is_some_and(|n| n == "build"))
        .and_then(Path::parent)
    else {
        return;
    };

    let targets = [profile_dir.to_path_buf(), profile_dir.join("deps")];
    for target_dir in targets {
        if target_dir.is_dir() || fs::create_dir_all(&target_dir).is_ok() {
            let dst = target_dir.join("ghostty-vt.dll");
            copy_if_changed(&dll_src, &dst);
            let pdb_src = bin_dir.join("ghostty-vt.pdb");
            if pdb_src.is_file() {
                copy_if_changed(&pdb_src, &target_dir.join("ghostty-vt.pdb"));
            }
        }
    }
}

fn copy_if_changed(src: &Path, dst: &Path) {
    let needs_copy = match (fs::metadata(src), fs::metadata(dst)) {
        (Ok(s), Ok(d)) => s.len() != d.len(),
        (Ok(_), Err(_)) => true,
        _ => false,
    };
    if needs_copy {
        let _ = fs::copy(src, dst);
    }
}

fn default_cache_root() -> PathBuf {
    if let Some(custom) = env::var_os("VARD_GHOSTTY_VT_CACHE_DIR") {
        return PathBuf::from(custom).join(GHOSTTY_VT_VERSION);
    }
    if cfg!(windows) {
        if let Some(local) = env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local)
                .join("vard")
                .join("ghostty-vt")
                .join(GHOSTTY_VT_VERSION);
        }
    } else if let Some(xdg) = env::var_os("XDG_CACHE_HOME") {
        return PathBuf::from(xdg)
            .join("vard")
            .join("ghostty-vt")
            .join(GHOSTTY_VT_VERSION);
    } else if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home)
            .join(".cache")
            .join("vard")
            .join("ghostty-vt")
            .join(GHOSTTY_VT_VERSION);
    }
    PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"))
        .join("ghostty-vt")
        .join(GHOSTTY_VT_VERSION)
}

fn ensure_prebuilt_zip(archive_name: &str, expected_sha256: &str, root_folder: &str) -> PathBuf {
    let cache_root = default_cache_root();
    let extracted_root = cache_root.join(root_folder);
    let marker = extracted_root.join(".sha256-verified");

    if marker.is_file()
        && fs::read_to_string(&marker)
            .map(|s| s.trim() == expected_sha256)
            .unwrap_or(false)
    {
        return extracted_root;
    }

    fs::create_dir_all(&cache_root).unwrap_or_else(|e| {
        panic!(
            "failed to create libghostty-vt cache dir `{}`: {e}",
            cache_root.display()
        )
    });

    let zip_path = cache_root.join(archive_name);
    if !zip_path.is_file() || verify_sha256(&zip_path, expected_sha256).is_err() {
        let url = format!("{RELEASE_BASE_URL}/{archive_name}");
        download_file(&url, &zip_path);
        verify_sha256(&zip_path, expected_sha256).unwrap_or_else(|e| {
            let _ = fs::remove_file(&zip_path);
            panic!("SHA-256 verification failed for `{url}`: {e}");
        });
    }

    extract_zip(&zip_path, &cache_root);
    fs::write(&marker, expected_sha256).unwrap_or_else(|e| {
        panic!("failed to write cache marker `{}`: {e}", marker.display());
    });

    extracted_root
}

fn download_file(url: &str, dst: &Path) {
    let tmp = dst.with_extension("zip.part");
    let curl = if cfg!(windows) {
        let sys_curl = env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join("System32").join("curl.exe"))
            .filter(|p| p.is_file());
        sys_curl.unwrap_or_else(|| PathBuf::from("curl.exe"))
    } else {
        PathBuf::from("curl")
    };

    let status = std::process::Command::new(&curl)
        .args([
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--output",
        ])
        .arg(&tmp)
        .arg(url)
        .status()
        .unwrap_or_else(|e| {
            panic!(
                "failed to run `{}` to download `{url}`: {e}",
                curl.display()
            )
        });

    if !status.success() {
        let _ = fs::remove_file(&tmp);
        panic!(
            "`{}` exited with {status} while downloading `{url}`",
            curl.display()
        );
    }

    fs::rename(&tmp, dst).unwrap_or_else(|e| {
        panic!(
            "failed to move `{}` to `{}`: {e}",
            tmp.display(),
            dst.display()
        )
    });
}

fn verify_sha256(path: &Path, expected_hex: &str) -> Result<(), String> {
    let mut file = File::open(path).map_err(|e| format!("open error: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut actual = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut actual, "{byte:02x}");
    }
    if actual == expected_hex {
        Ok(())
    } else {
        Err(format!("expected {expected_hex}, got {actual}"))
    }
}

fn extract_zip(zip_path: &Path, dest_dir: &Path) {
    let file = File::open(zip_path)
        .unwrap_or_else(|e| panic!("failed to open `{}`: {e}", zip_path.display()));
    let mut archive = zip::ZipArchive::new(file)
        .unwrap_or_else(|e| panic!("failed to read zip `{}`: {e}", zip_path.display()));

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .unwrap_or_else(|e| panic!("failed to read zip entry {i}: {e}"));
        let Some(rel_path) = entry.enclosed_name() else {
            continue;
        };
        let out_path = dest_dir.join(rel_path);
        if entry.is_dir() {
            fs::create_dir_all(&out_path).unwrap_or_else(|e| {
                panic!("failed to create dir `{}`: {e}", out_path.display());
            });
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent).unwrap_or_else(|e| {
                    panic!("failed to create dir `{}`: {e}", parent.display());
                });
            }
            let mut out = File::create(&out_path).unwrap_or_else(|e| {
                panic!("failed to create `{}`: {e}", out_path.display());
            });
            io::copy(&mut entry, &mut out).unwrap_or_else(|e| {
                panic!("failed to extract `{}`: {e}", out_path.display());
            });
        }
    }
}
