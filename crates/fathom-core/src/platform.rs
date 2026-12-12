//! The few things that differ between Linux, macOS and Windows: file metadata,
//! filesystem identity, free-space numbers, the host name and paths that are
//! never real disk usage.
//!
//! Paths are kept as strings with `/` separators on every OS (`C:/Users/a` on
//! Windows), so the store, the diff and the UI need no per-OS path logic.

use std::fs::{FileType, Metadata};
use std::path::Path;

/// What the walker needs from one directory entry.
#[derive(Debug, Default, Clone, Copy)]
pub struct Stat {
    /// Bytes allocated on disk.
    pub disk: u64,
    /// Apparent size (st_size).
    pub len: u64,
    /// Filesystem id; 0 where the OS has none cheaply available (Windows).
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub mtime: i64,
    pub atime: i64,
}

#[cfg(unix)]
pub fn stat(m: &Metadata) -> Stat {
    use std::os::unix::fs::MetadataExt;
    Stat {
        disk: m.blocks().saturating_mul(512),
        len: m.len(),
        dev: m.dev(),
        ino: m.ino(),
        nlink: m.nlink(),
        mtime: m.mtime(),
        atime: m.atime(),
    }
}

#[cfg(windows)]
pub fn stat(m: &Metadata) -> Stat {
    // Allocation size needs a handle per file, which is slow; round the apparent
    // size up to the common 4 KiB cluster instead. Hardlinks are rare on Windows
    // and std cannot see the link count without a handle, so each is counted.
    let len = m.len();
    Stat {
        disk: len.div_ceil(4096) * 4096,
        len,
        dev: 0,
        ino: 0,
        nlink: 1,
        mtime: secs(m.modified()),
        atime: secs(m.accessed()),
    }
}

#[cfg(windows)]
fn secs(t: std::io::Result<std::time::SystemTime>) -> i64 {
    t.ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs() as i64)
}

pub fn disk_size(m: &Metadata) -> u64 {
    stat(m).disk
}

pub fn mtime(m: &Metadata) -> i64 {
    stat(m).mtime
}

/// Device nodes, FIFOs and sockets: present in a tree but never using space.
#[cfg(unix)]
pub fn is_special(ft: &FileType) -> bool {
    use std::os::unix::fs::FileTypeExt;
    ft.is_block_device() || ft.is_char_device() || ft.is_fifo() || ft.is_socket()
}

#[cfg(windows)]
pub fn is_special(_ft: &FileType) -> bool {
    false
}

/// An id for the filesystem holding `path`, comparable with `MountInfo::dev`.
#[cfg(unix)]
pub fn dev_of(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.dev())
}

/// On Windows a filesystem is a drive letter: `C:` is 3 (A=1).
#[cfg(windows)]
pub fn dev_of(path: &Path) -> Option<u64> {
    let p = crate::util::path_str(&std::fs::canonicalize(path).ok().unwrap_or_else(|| path.to_path_buf()));
    let p = p.trim_start_matches("//?/");
    drive_dev(p)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn drive_dev(p: &str) -> Option<u64> {
    let b = p.as_bytes();
    (b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic()).then(|| u64::from(b[0].to_ascii_uppercase() - b'A' + 1))
}

/// Paths that never hold real disk usage, or that would be counted twice.
pub fn pseudo_paths() -> &'static [&'static str] {
    if cfg!(target_os = "linux") {
        &["/proc", "/sys", "/dev", "/run"]
    } else if cfg!(target_os = "macos") {
        // /System/Volumes/Data is reached through the firmlinks (/Users, /Applications,
        // /private...) when walking "/", so walking it again would count it twice.
        &["/dev", "/System/Volumes", "/Volumes"]
    } else {
        &[]
    }
}

pub fn hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0 {
            let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
            return String::from_utf8_lossy(&buf[..end]).into_owned();
        }
        String::new()
    }
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").unwrap_or_default()
    }
}

#[cfg(unix)]
pub fn uid() -> Option<u32> {
    Some(unsafe { libc::getuid() })
}

#[cfg(windows)]
pub fn uid() -> Option<u32> {
    None
}

/// "linux", "macos" or "windows".
pub const OS: &str = std::env::consts::OS;

/// Kept only online by iCloud or OneDrive: reading it would download it.
#[cfg(unix)]
pub fn online_only(m: &std::fs::Metadata) -> bool {
    // Tiny files can live inside the directory entry on some filesystems.
    cfg!(target_os = "macos") && m.len() > 4096 && std::os::unix::fs::MetadataExt::blocks(m) == 0
}

#[cfg(windows)]
pub fn online_only(m: &std::fs::Metadata) -> bool {
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x4_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    std::os::windows::fs::MetadataExt::file_attributes(m) & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn drives() {
        assert_eq!(drive_dev("C:/Users"), Some(3));
        assert_eq!(drive_dev("d:/"), Some(4));
        assert_eq!(drive_dev("/home"), None);
    }
}
