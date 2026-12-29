//! Handle-verified, no-follow local file guard helpers shared by background SFTP and client-import
//! workers.
//!
//! - On Windows, containment is verified against the **actual opened OS file handle** via
//!   `GetFinalPathNameByHandleW` after opening with `FILE_FLAG_OPEN_REPARSE_POINT` (never
//!   truncating before handle verification succeeds).
//! - On Unix, when a `root` directory is supplied, every directory component is traversed
//!   kernel-atomically via `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and the
//!   target file is opened relative to the verified parent descriptor with `O_NOFOLLOW | O_CLOEXEC`
//!   (truncating only after regular-file verification succeeds).
//!
//! **Never call these functions on the Rune UI thread** (`AGENTS.md` Red Line #4); call them only
//! inside background worker threads or `tokio::task::spawn_blocking`.

use std::fs::{File, Metadata};
use std::io;
use std::path::{Path, PathBuf};

/// Structured failure returned by handle-verified no-follow file operations.
#[derive(Debug)]
pub enum FsGuardError {
    /// The target (or an intermediate directory on Unix `openat`) is a symlink, NTFS junction, or
    /// non-regular file (FIFO/socket/directory/device).
    SymlinkOrSpecial,
    /// The opened handle (or target path) resolves outside the permitted root directory.
    EscapesRoot,
    /// Underlying OS I/O error.
    Io(io::Error),
}

impl From<io::Error> for FsGuardError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Returns `true` if `meta` describes a symbolic link or (on Windows) an NTFS directory junction /
/// mount-point reparse point.
pub fn is_symlink_or_junction(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let attrs = meta.file_attributes();
        meta.file_type().is_symlink()
            || (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
                == (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Verifies via `std::fs::canonicalize` that `target` resolves inside (or equal to) `root`.
///
/// Use this only as a fast pre-check on parent directories before opening/creating files; always
/// verify the **opened handle** afterwards (`open_regular_file_no_follow_within` /
/// `open_file_write_no_follow_within`).
pub fn verify_canonical_contained(root: &Path, target: &Path) -> Result<PathBuf, FsGuardError> {
    let canon_root = std::fs::canonicalize(root)?;
    let canon_target = std::fs::canonicalize(target)?;
    if !canon_target.starts_with(&canon_root) {
        return Err(FsGuardError::EscapesRoot);
    }
    Ok(canon_target)
}

/// Like [`verify_canonical_contained`], but strictly requires `target` to resolve to a proper
/// descendant inside `root` (rejecting `canon_target == canon_root`).
pub fn verify_canonical_contained_strict(
    root: &Path,
    target: &Path,
) -> Result<PathBuf, FsGuardError> {
    let canon_root = std::fs::canonicalize(root)?;
    let canon_target = std::fs::canonicalize(target)?;
    if canon_target == canon_root || !canon_target.starts_with(&canon_root) {
        return Err(FsGuardError::EscapesRoot);
    }
    Ok(canon_target)
}

#[cfg(windows)]
fn final_path_for_file(file: &File) -> io::Result<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };

    let handle = file.as_raw_handle();
    let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `handle` is borrowed from a live `std::fs::File`, `buf` is a writable UTF-16
        // buffer of length `buf.len()`, and `GetFinalPathNameByHandleW` writes at most `buf.len()`
        // code units (or returns the required length including the trailing NUL when insufficient).
        let len =
            unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, flags) };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        let len_usize = len as usize;
        if len_usize < buf.len() {
            return Ok(PathBuf::from(OsString::from_wide(&buf[..len_usize])));
        }
        buf.resize(len_usize + 1, 0);
    }
}

#[cfg(windows)]
fn mark_file_delete_on_close(file: &File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };

    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `file` is a live handle opened with `DELETE` access right; `info` is a valid
    // `FILE_DISPOSITION_INFO` whose size matches `FileDispositionInfo`. Setting delete
    // disposition on the already-verified OS handle eliminates any post-drop path TOCTOU.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const info).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Verifies that an already-opened regular file handle resides strictly inside `root` without
/// re-resolving the original path string (eliminating handle-vs-path TOCTOU on Windows).
#[cfg(windows)]
fn verify_opened_handle_contained(root: &Path, file: &File) -> Result<PathBuf, FsGuardError> {
    let canon_root = std::fs::canonicalize(root)?;
    let final_path = final_path_for_file(file)?;
    if final_path == canon_root || !final_path.starts_with(&canon_root) {
        return Err(FsGuardError::EscapesRoot);
    }
    Ok(final_path)
}

#[cfg(unix)]
fn split_relative_components<'a>(
    root: &Path,
    path: &'a Path,
) -> Result<(PathBuf, Vec<&'a std::ffi::OsStr>), FsGuardError> {
    use std::path::Component;

    let canon_root = std::fs::canonicalize(root)?;
    let rel = path
        .strip_prefix(root)
        .or_else(|_| path.strip_prefix(&canon_root))
        .map_err(|_| FsGuardError::EscapesRoot)?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FsGuardError::EscapesRoot);
            }
        }
    }
    if parts.is_empty() {
        return Err(FsGuardError::EscapesRoot);
    }
    Ok((canon_root, parts))
}

#[cfg(unix)]
fn walk_parent_dir_no_follow(
    canon_root: &Path,
    parent_parts: &[&std::ffi::OsStr],
) -> Result<rustix::fd::OwnedFd, FsGuardError> {
    use rustix::fs::{Mode, OFlags, open, openat};
    use rustix::io::Errno;

    let mut dir_fd = open(
        canon_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| FsGuardError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;

    for seg in parent_parts {
        dir_fd = match openat(
            &dir_fd,
            *seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::LOOP | Errno::NOTDIR) => return Err(FsGuardError::SymlinkOrSpecial),
            Err(e) => {
                return Err(FsGuardError::Io(io::Error::from_raw_os_error(
                    e.raw_os_error(),
                )));
            }
        };
    }
    Ok(dir_fd)
}

#[cfg(unix)]
fn open_within_unix(
    root: &Path,
    path: &Path,
    flags: rustix::fs::OFlags,
    mode: rustix::fs::Mode,
) -> Result<File, FsGuardError> {
    use rustix::fs::{OFlags, openat};
    use rustix::io::Errno;

    let (canon_root, parts) = split_relative_components(root, path)?;
    let (file_name, parent_parts) = parts.split_last().ok_or(FsGuardError::EscapesRoot)?;
    let dir_fd = walk_parent_dir_no_follow(&canon_root, parent_parts)?;
    let fd = match openat(
        &dir_fd,
        *file_name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    ) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => return Err(FsGuardError::SymlinkOrSpecial),
        Err(e) => {
            return Err(FsGuardError::Io(io::Error::from_raw_os_error(
                e.raw_os_error(),
            )));
        }
    };
    Ok(File::from(fd))
}

/// Opens `path` for reading without following symlinks or junctions, verifying the opened handle
/// is a regular file and (when `root` is `Some`) strictly contained inside `root`.
pub fn open_regular_file_no_follow_within(
    root: Option<&Path>,
    path: &Path,
) -> Result<(File, Metadata), FsGuardError> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        use rustix::io::Errno;

        if let Some(root_dir) = root {
            open_within_unix(
                root_dir,
                path,
                OFlags::RDONLY | OFlags::NONBLOCK,
                Mode::empty(),
            )?
        } else {
            let fd = match open(
                path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::LOOP) => return Err(FsGuardError::SymlinkOrSpecial),
                Err(e) => {
                    return Err(FsGuardError::Io(io::Error::from_raw_os_error(
                        e.raw_os_error(),
                    )));
                }
            };
            File::from(fd)
        }
    };

    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        opts.open(path)?
    };

    #[cfg(not(any(unix, windows)))]
    let file = std::fs::OpenOptions::new().read(true).open(path)?;

    let meta = file.metadata()?;
    if is_symlink_or_junction(&meta) || !meta.is_file() {
        return Err(FsGuardError::SymlinkOrSpecial);
    }

    #[cfg(windows)]
    if let Some(root_dir) = root {
        verify_opened_handle_contained(root_dir, &file)?;
    }

    #[cfg(not(any(unix, windows)))]
    if let Some(root_dir) = root {
        verify_canonical_contained(root_dir, path)?;
    }

    Ok((file, meta))
}

/// Creates `dir` (and any missing intermediate directories) strictly inside `root` without
/// following intermediate or final symlinks/junctions.
pub fn create_dir_all_within(root: &Path, dir: &Path) -> Result<(), FsGuardError> {
    let canon_root = std::fs::canonicalize(root)?;
    let rel = dir
        .strip_prefix(root)
        .or_else(|_| dir.strip_prefix(&canon_root))
        .map_err(|_| FsGuardError::EscapesRoot)?;

    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, mkdirat, open, openat};
        use rustix::io::Errno;
        use std::path::Component;

        let mut dir_fd = open(
            &canon_root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| FsGuardError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        let dir_mode = Mode::from_raw_mode(0o755);

        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    match mkdirat(&dir_fd, seg, dir_mode) {
                        Ok(()) | Err(Errno::EXIST) => {}
                        Err(e) => {
                            return Err(FsGuardError::Io(io::Error::from_raw_os_error(
                                e.raw_os_error(),
                            )));
                        }
                    }
                    dir_fd = match openat(
                        &dir_fd,
                        seg,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) {
                        Ok(fd) => fd,
                        Err(Errno::LOOP | Errno::NOTDIR) => {
                            return Err(FsGuardError::SymlinkOrSpecial);
                        }
                        Err(e) => {
                            return Err(FsGuardError::Io(io::Error::from_raw_os_error(
                                e.raw_os_error(),
                            )));
                        }
                    };
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(FsGuardError::EscapesRoot);
                }
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use std::path::Component;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;

        let mut cur = canon_root.clone();
        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    cur.push(seg);
                    match std::fs::create_dir(&cur) {
                        Ok(()) => {}
                        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(err) => return Err(FsGuardError::Io(err)),
                    }
                    // Open a handle to the directory itself (without following reparse points)
                    // and verify both metadata and normalized final path on that OS handle.
                    let mut dir_opts = std::fs::OpenOptions::new();
                    dir_opts
                        .access_mode(FILE_READ_ATTRIBUTES)
                        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
                    let dir_handle = dir_opts.open(&cur)?;
                    let meta = dir_handle.metadata()?;
                    if is_symlink_or_junction(&meta) || !meta.is_dir() {
                        return Err(FsGuardError::SymlinkOrSpecial);
                    }
                    let final_path = final_path_for_file(&dir_handle)?;
                    if final_path == canon_root || !final_path.starts_with(&canon_root) {
                        return Err(FsGuardError::EscapesRoot);
                    }
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(FsGuardError::EscapesRoot);
                }
            }
        }
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        use std::path::Component;

        let mut cur = canon_root.clone();
        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    cur.push(seg);
                    match std::fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if is_symlink_or_junction(&meta) || !meta.is_dir() {
                                return Err(FsGuardError::SymlinkOrSpecial);
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            std::fs::create_dir(&cur)?;
                            let meta = std::fs::symlink_metadata(&cur)?;
                            if is_symlink_or_junction(&meta) || !meta.is_dir() {
                                return Err(FsGuardError::SymlinkOrSpecial);
                            }
                        }
                        Err(err) => return Err(FsGuardError::Io(err)),
                    }
                    verify_canonical_contained(&canon_root, &cur)?;
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(FsGuardError::EscapesRoot);
                }
            }
        }
        Ok(())
    }
}

/// Opens `path` for writing without following symlinks or junctions, verifying regular-file status
/// and (when `root` is `Some`) handle-level containment inside `root` **before** truncating any
/// existing file contents.
pub fn open_file_write_no_follow_within(
    root: Option<&Path>,
    path: &Path,
    create_truncate: bool,
) -> Result<File, FsGuardError> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, open};
        use rustix::io::Errno;

        let mode = Mode::from_raw_mode(0o666);
        let (file, created_new) = if let Some(root_dir) = root {
            if create_truncate {
                match open_within_unix(
                    root_dir,
                    path,
                    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NONBLOCK,
                    mode,
                ) {
                    Ok(f) => (f, true),
                    Err(FsGuardError::Io(ref e)) if e.kind() == io::ErrorKind::AlreadyExists => {
                        let f = open_within_unix(
                            root_dir,
                            path,
                            OFlags::WRONLY | OFlags::NONBLOCK,
                            Mode::empty(),
                        )?;
                        (f, false)
                    }
                    Err(err) => return Err(err),
                }
            } else {
                let f = open_within_unix(
                    root_dir,
                    path,
                    OFlags::WRONLY | OFlags::NONBLOCK,
                    Mode::empty(),
                )?;
                (f, false)
            }
        } else if create_truncate {
            match open(
                path,
                OFlags::WRONLY
                    | OFlags::CREATE
                    | OFlags::EXCL
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC,
                mode,
            ) {
                Ok(fd) => (File::from(fd), true),
                Err(Errno::EXIST) => {
                    let fd = match open(
                        path,
                        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) {
                        Ok(fd) => fd,
                        Err(Errno::LOOP) => return Err(FsGuardError::SymlinkOrSpecial),
                        Err(e) => {
                            return Err(FsGuardError::Io(io::Error::from_raw_os_error(
                                e.raw_os_error(),
                            )));
                        }
                    };
                    (File::from(fd), false)
                }
                Err(Errno::LOOP) => return Err(FsGuardError::SymlinkOrSpecial),
                Err(e) => {
                    return Err(FsGuardError::Io(io::Error::from_raw_os_error(
                        e.raw_os_error(),
                    )));
                }
            }
        } else {
            let fd = match open(
                path,
                OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::LOOP) => return Err(FsGuardError::SymlinkOrSpecial),
                Err(e) => {
                    return Err(FsGuardError::Io(io::Error::from_raw_os_error(
                        e.raw_os_error(),
                    )));
                }
            };
            (File::from(fd), false)
        };

        let meta = file.metadata()?;
        if is_symlink_or_junction(&meta) || !meta.is_file() {
            return Err(FsGuardError::SymlinkOrSpecial);
        }
        if create_truncate && !created_new {
            file.set_len(0)?;
        }
        Ok(file)
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const DELETE: u32 = 0x0001_0000;
        const FILE_WRITE_DATA: u32 = 0x0002;
        const FILE_APPEND_DATA: u32 = 0x0004;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const WRITE_WITH_DELETE_ACCESS: u32 = DELETE
            | FILE_WRITE_DATA
            | FILE_APPEND_DATA
            | FILE_READ_ATTRIBUTES
            | FILE_WRITE_ATTRIBUTES;

        let canon_root = if let Some(root_dir) = root {
            let canon_root = std::fs::canonicalize(root_dir)?;
            // Reject relative paths that do not explicitly descend from `root_dir` (e.g.
            // `./foo.txt`, `sub/foo.txt`, `../root/foo.txt`) so callers never depend on ambient
            // process CWD.
            let rel = path
                .strip_prefix(root_dir)
                .or_else(|_| path.strip_prefix(&canon_root))
                .map_err(|_| FsGuardError::EscapesRoot)?;
            if rel.as_os_str().is_empty()
                || rel.components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::ParentDir
                            | std::path::Component::CurDir
                            | std::path::Component::RootDir
                            | std::path::Component::Prefix(_)
                    )
                })
            {
                return Err(FsGuardError::EscapesRoot);
            }
            let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
                return Err(FsGuardError::EscapesRoot);
            };
            let canon_parent = std::fs::canonicalize(parent)?;
            if !canon_parent.starts_with(&canon_root) {
                return Err(FsGuardError::EscapesRoot);
            }
            Some(canon_root)
        } else {
            None
        };

        let (file, created_new) = if create_truncate {
            let mut create_opts = std::fs::OpenOptions::new();
            create_opts
                .write(true)
                .access_mode(WRITE_WITH_DELETE_ACCESS)
                .create_new(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            match create_opts.open(path) {
                Ok(file) => (file, true),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    let mut open_opts = std::fs::OpenOptions::new();
                    open_opts
                        .write(true)
                        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
                    (open_opts.open(path)?, false)
                }
                Err(err) => return Err(FsGuardError::Io(err)),
            }
        } else {
            let mut open_opts = std::fs::OpenOptions::new();
            open_opts
                .write(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            (open_opts.open(path)?, false)
        };

        let meta = file.metadata()?;
        if is_symlink_or_junction(&meta) || !meta.is_file() {
            return Err(FsGuardError::SymlinkOrSpecial);
        }
        if let Some(canon_root) = canon_root {
            let final_path = final_path_for_file(&file)?;
            if final_path == canon_root || !final_path.starts_with(&canon_root) {
                if created_new {
                    let _ = mark_file_delete_on_close(&file);
                }
                return Err(FsGuardError::EscapesRoot);
            }
        }
        if create_truncate && !created_new {
            file.set_len(0)?;
        }
        Ok(file)
    }

    #[cfg(not(any(unix, windows)))]
    {
        if let Some(root_dir) = root
            && let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            verify_canonical_contained(root_dir, parent)?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true);
        if create_truncate {
            opts.create(true);
        }
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if is_symlink_or_junction(&meta) || !meta.is_file() {
            return Err(FsGuardError::SymlinkOrSpecial);
        }
        if let Some(root_dir) = root {
            verify_canonical_contained(root_dir, path)?;
        }
        if create_truncate {
            file.set_len(0)?;
        }
        Ok(file)
    }
}

/// Removes a regular file strictly inside `root` without following intermediate or final symlinks.
pub fn remove_regular_file_within(root: &Path, path: &Path) -> Result<(), FsGuardError> {
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, FileType, statat, unlinkat};
        use rustix::io::Errno;

        let (canon_root, parts) = split_relative_components(root, path)?;
        let (file_name, parent_parts) = parts.split_last().ok_or(FsGuardError::EscapesRoot)?;
        let dir_fd = walk_parent_dir_no_follow(&canon_root, parent_parts)?;
        let st = match statat(&dir_fd, *file_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::LOOP) => return Err(FsGuardError::SymlinkOrSpecial),
            Err(e) => {
                return Err(FsGuardError::Io(io::Error::from_raw_os_error(
                    e.raw_os_error(),
                )));
            }
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(FsGuardError::SymlinkOrSpecial);
        }
        unlinkat(&dir_fd, *file_name, AtFlags::empty())
            .map_err(|e| FsGuardError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const DELETE: u32 = 0x0001_0000;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;

        let mut opts = std::fs::OpenOptions::new();
        opts.access_mode(DELETE | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if is_symlink_or_junction(&meta) || !meta.is_file() {
            return Err(FsGuardError::SymlinkOrSpecial);
        }
        verify_opened_handle_contained(root, &file)?;
        mark_file_delete_on_close(&file)?;
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        let (file, _) = open_regular_file_no_follow_within(Some(root), path)?;
        drop(file);
        std::fs::remove_file(path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn write_no_follow_rejects_outside_root_without_truncating_existing_file() {
        let base = std::env::temp_dir().join(format!(
            "vard-fs-guard-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let root = base.join("root");
        let outside = base.join("outside.txt");
        std::fs::create_dir_all(&root).expect("create root");
        std::fs::write(&outside, b"must-survive").expect("write outside");

        let res = open_file_write_no_follow_within(Some(&root), &outside, true);
        assert!(
            matches!(res, Err(FsGuardError::EscapesRoot)),
            "expected EscapesRoot when writing outside root"
        );
        assert_eq!(
            std::fs::read(&outside).expect("read outside"),
            b"must-survive",
            "existing outside file must never be truncated on rejected write"
        );

        let inside = root.join("ok.txt");
        let mut f = open_file_write_no_follow_within(Some(&root), &inside, true)
            .expect("create inside file");
        f.write_all(b"hello-world").expect("write inside");
        drop(f);

        let mut f2 = open_file_write_no_follow_within(Some(&root), &inside, true)
            .expect("truncate inside file");
        f2.write_all(b"ok").expect("rewrite inside");
        drop(f2);
        assert_eq!(std::fs::read(&inside).expect("read inside"), b"ok");

        let (rf, meta) =
            open_regular_file_no_follow_within(Some(&root), &inside).expect("read inside");
        assert_eq!(meta.len(), 2);
        drop(rf);

        remove_regular_file_within(&root, &inside).expect("remove inside");
        assert!(!inside.exists());

        // Bare and relative paths (including `./`, `sub/`, `../`) must be rejected when `root`
        // is supplied without ever depending on ambient process CWD.
        for bad_rel in [
            Path::new("vard-bare-must-not-exist"),
            Path::new("./vard-rel-must-not-exist"),
            Path::new("sub/vard-rel-must-not-exist"),
            Path::new("../root/vard-rel-must-not-exist"),
        ] {
            let res = open_file_write_no_follow_within(Some(&root), bad_rel, true);
            assert!(
                matches!(res, Err(FsGuardError::EscapesRoot)),
                "relative path {bad_rel:?} must fail closed with EscapesRoot"
            );
        }
        assert!(!Path::new("vard-bare-must-not-exist").exists());

        // Strict containment rejects `target == root` while allowing proper descendants.
        assert!(matches!(
            verify_canonical_contained_strict(&root, &root),
            Err(FsGuardError::EscapesRoot)
        ));

        // Nested directory creation within `root` succeeds and escaping paths are rejected.
        let nested_dir = root.join("sub").join("deep");
        create_dir_all_within(&root, &nested_dir).expect("create nested dir inside root");
        assert!(nested_dir.is_dir());
        assert!(verify_canonical_contained_strict(&root, &nested_dir).is_ok());
        assert!(matches!(
            create_dir_all_within(&root, &base.join("escape_dir")),
            Err(FsGuardError::EscapesRoot)
        ));

        let _ = std::fs::remove_dir_all(&base);
    }
}
