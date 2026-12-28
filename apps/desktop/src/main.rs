#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#![forbid(unsafe_code)]

fn main() {
    // Rune's headless layout traversal is deeply recursive for full workspace scenes. Run the app
    // on a bounded larger stack so the direct desktop binary matches the thin launcher path.
    let code = std::thread::Builder::new()
        .name("vard-desktop-main".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(vard_desktop::run_native_exit_code)
        .expect("failed to start vard-desktop main thread")
        .join()
        .unwrap_or(101);
    if code != 0 {
        std::process::exit(code);
    }
}
