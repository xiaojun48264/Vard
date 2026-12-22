#![forbid(unsafe_code)]

fn main() {
    match vard_desktop_thin::run_thin_launcher() {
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
