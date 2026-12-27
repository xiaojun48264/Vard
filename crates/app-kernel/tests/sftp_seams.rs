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

#[test]
fn recursive_transfer_item_computes_progress_from_bytes_or_file_counts() {
    use app_kernel::{
        HostId, SftpTransferDirection, SftpTransferId, SftpTransferItem, SftpTransferStatus,
    };

    let mut item = SftpTransferItem {
        id: SftpTransferId(1),
        host_id: HostId(1),
        direction: SftpTransferDirection::Upload,
        local_path: PathBuf::from("/local/dir"),
        remote_path: "/remote/dir".to_owned(),
        peer_host_id: None,
        peer_remote_path: None,
        bytes_transferred: 500,
        total_bytes: Some(1000),
        resumed_from_offset: 0,
        status: SftpTransferStatus::Running,
        is_recursive: true,
        files_completed: 2,
        total_files: Some(4),
        current_file: Some("sub/a.txt".to_owned()),
    };
    assert!((item.progress_fraction() - 0.5).abs() < 0.001);

    // Zero-byte multi-file recursive transfer falls back to file-count ratio while running.
    item.bytes_transferred = 0;
    item.total_bytes = Some(0);
    item.files_completed = 1;
    item.total_files = Some(4);
    assert!((item.progress_fraction() - 0.25).abs() < 0.001);

    item.status = SftpTransferStatus::Completed;
    assert!((item.progress_fraction() - 1.0).abs() < 0.001);
}

#[test]
fn resolve_symlink_target_path_resolves_relative_and_absolute_targets() {
    use app_kernel::resolve_symlink_target_path;

    assert_eq!(
        resolve_symlink_target_path("/srv/app/current", "../releases/v2"),
        "/srv/releases/v2"
    );
    assert_eq!(
        resolve_symlink_target_path("/srv/app/current", "releases/v2"),
        "/srv/app/releases/v2"
    );
    assert_eq!(
        resolve_symlink_target_path("/srv/app/current", "/opt/shared/v2/"),
        "/opt/shared/v2"
    );
    assert_eq!(resolve_symlink_target_path("/bin", "usr/bin"), "/usr/bin");
    assert_eq!(
        resolve_symlink_target_path(
            "/etc/nginx/sites-enabled/default",
            "../sites-available/app.conf"
        ),
        "/etc/nginx/sites-available/app.conf"
    );
}
