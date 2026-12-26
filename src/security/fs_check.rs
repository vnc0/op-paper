#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::ffi::CString;
use std::io::IsTerminal;
use std::path::Path;

/// Classification of an output path's backing storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageKind {
    RamDisk,
    SpecialDeviceOrPipe,
    PersistentDisk(String),
}

/// Returns true if stdout is an interactive terminal (where dumping raw PDF bytes is unsafe).
pub fn stdout_is_tty() -> bool {
    std::io::stdout().is_terminal()
}

/// Returns true if stderr is an interactive terminal.
pub fn stderr_is_tty() -> bool {
    std::io::stderr().is_terminal()
}

/// Inspect the target output path (or its parent directory if the file does not exist yet)
/// to determine whether it resides on a RAM-backed filesystem or special device/pipe.
pub fn classify_output_path(path: &Path) -> StorageKind {
    if let Ok(_meta) = std::fs::metadata(path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            let ft = _meta.file_type();
            if ft.is_fifo() || ft.is_char_device() || ft.is_socket() {
                return StorageKind::SpecialDeviceOrPipe;
            }
        }
    }

    let check_path = if path.exists() {
        path
    } else {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    };

    classify_fs(check_path)
}

#[cfg(target_os = "linux")]
fn classify_fs(path: &Path) -> StorageKind {
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return StorageKind::PersistentDisk("unknown".into());
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(cpath.as_ptr(), &mut stat) };
    if rc != 0 {
        return StorageKind::PersistentDisk("unknown".into());
    }
    const TMPFS_MAGIC: i64 = 0x0102_1994;
    const RAMFS_MAGIC: i64 = 0x8584_58f6;
    let f_type = stat.f_type as i64;
    if f_type == TMPFS_MAGIC || f_type == RAMFS_MAGIC {
        StorageKind::RamDisk
    } else {
        StorageKind::PersistentDisk(format!("fs_type=0x{:x}", f_type))
    }
}

#[cfg(target_os = "macos")]
fn classify_fs(path: &Path) -> StorageKind {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return StorageKind::PersistentDisk("unknown".into());
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(cpath.as_ptr(), &mut stat) };
    if rc != 0 {
        return StorageKind::PersistentDisk("unknown".into());
    }
    let fstype = unsafe { CStr::from_ptr(stat.f_fstypename.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let mntfrom = unsafe { CStr::from_ptr(stat.f_mntfromname.as_ptr()) }
        .to_string_lossy()
        .into_owned();

    // On macOS, `devfs` or explicit `tmpfs` (if mounted) are in-memory.
    // Standard APFS/HFS volumes are persistent unless backed by a `hdiutil attach -nomount ram://`
    // disk, which mounts as /dev/diskN (APFS/HFS). We treat APFS/HFS conservatively as persistent
    // so users must pass --allow-disk-output or pipe to stdout/lp.
    if fstype == "tmpfs" || fstype == "ramfs" || fstype == "devfs" {
        StorageKind::RamDisk
    } else {
        StorageKind::PersistentDisk(format!("{} ({})", fstype, mntfrom))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn classify_fs(_path: &Path) -> StorageKind {
    StorageKind::PersistentDisk("unsupported-os-check".into())
}
