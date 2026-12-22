use std::path::{Component, Path, PathBuf};

use app_kernel::sanitize_local_filename;

#[test]
fn sanitize_local_filename_blocks_path_traversal_drive_prefixes_and_shell_metacharacters() {
    let download_dir = PathBuf::from("/tmp/vard-downloads");

    let cases = [
        ("..\\..\\evil.cmd", "evil.cmd"),
        ("../../etc/passwd", "passwd"),
        ("/etc/cron.d/pwn", "pwn"),
        ("C:\\Windows\\System32\\evil.dll", "evil.dll"),
        ("C:evil.exe", "evil.exe"),
        ("nginx&calc.exe.conf", "nginx_calc.exe.conf"),
        ("a%PATH%b^c!d", "a_PATH_b_c_d"),
        ("hello;rm -rf /", "hello_rm -rf"),
        ("$(whoami)`id`.sh", "_(whoami)_id_.sh"),
        ("CON", "_CON"),
        ("con.txt", "_con.txt"),
        ("NUL.conf", "_NUL.conf"),
        ("COM1", "_COM1"),
        ("lpt9.log", "_lpt9.log"),
        ("..", "download"),
        (".", "download"),
        ("../../../", "download"),
        ("   ...   ", "download"),
        ("", "download"),
        ("a\0b\nc.txt", "a_b_c.txt"),
        ("report-2026.tar.gz", "report-2026.tar.gz"),
    ];

    for (raw, expected) in cases {
        let safe = sanitize_local_filename(raw);
        assert_eq!(safe, expected, "unexpected sanitization for `{raw}`");
        assert!(!safe.is_empty(), "sanitized name must never be empty");
        assert!(!safe.contains('/'), "`{safe}` must not contain `/`");
        assert!(!safe.contains('\\'), "`{safe}` must not contain `\\`");
        assert!(!safe.contains(".."), "`{safe}` must not contain `..`");
        assert!(!safe.contains('\0'), "`{safe}` must not contain NUL");

        let comps: Vec<_> = Path::new(&safe).components().collect();
        assert_eq!(
            comps.len(),
            1,
            "`{safe}` must be a single path component, got {comps:?}"
        );
        assert!(
            matches!(comps[0], Component::Normal(_)),
            "`{safe}` must be a Normal path component, got {comps:?}"
        );

        let joined = download_dir.join(&safe);
        assert_eq!(
            joined.parent(),
            Some(download_dir.as_path()),
            "`{raw}` -> `{joined:?}` must stay directly inside download_dir"
        );
    }
}
