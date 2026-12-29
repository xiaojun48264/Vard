#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#![forbid(unsafe_code)]

fn main() {
    // Rune's headless layout traversal can be deeply recursive for the full workspace scene.
    // Keep the process entry point small and run the DLL launcher on a bounded larger stack so
    // the production thin path does not overflow before Rune can report its CLI result.
    let launcher = std::thread::Builder::new()
        .name("vard-thin-launcher".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(vard_desktop_thin::run_thin_launcher)
        .expect("failed to start thin launcher thread")
        .join()
        .expect("thin launcher thread panicked");
    match launcher {
        Ok(code) => {
            if code != 0 {
                std::process::exit(code);
            }
        }
        Err(err) => {
            eprintln!("vard-desktop-thin: {err}");
            std::process::exit(1);
        }
    }
}
