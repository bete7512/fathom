//! Discover real (disk-backed) filesystems and their df numbers.

use crate::model::MountInfo;
use std::ffi::CString;
use std::os::unix::fs::MetadataExt;

/// Filesystems that hold user data on a block device.
const REAL_FS: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk",
    "jfs", "reiserfs", "bcachefs",
];

/// Undo the octal escapes used in /proc/self/mountinfo (`\040` = space).
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 4]).ok().and_then(|t| u8::from_str_radix(t, 8).ok()) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub struct RawMount {
    pub mount_point: String,
    pub fstype: String,
    pub source: String,
    pub root: String,
}

pub fn parse_mountinfo(text: &str) -> Vec<RawMount> {
    let mut v = Vec::new();
    for line in text.lines() {
        // id parent maj:min root mountpoint opts [optional...] - fstype source superopts
        let Some((left, right)) = line.split_once(" - ") else { continue };
        let l: Vec<&str> = left.split(' ').collect();
        let r: Vec<&str> = right.split(' ').collect();
        if l.len() < 5 || r.len() < 2 {
            continue;
        }
        v.push(RawMount {
            root: unescape(l[3]),
            mount_point: unescape(l[4]),
            fstype: r[0].to_string(),
            source: unescape(r[1]),
        });
    }
    v
}

pub fn statvfs(path: &str) -> Option<(u64, u64, u64, u64)> {
    let c = CString::new(path).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    let f = s.f_frsize as u64;
    let total = s.f_blocks as u64 * f;
    let free = s.f_bfree as u64 * f;
    let avail = s.f_bavail as u64 * f;
    Some((total, total.saturating_sub(free), avail, free.saturating_sub(avail)))
}

/// Real filesystems, one entry per device (bind mounts and btrfs subvolume
/// mounts of the same device are reported once, at the shortest mount point).
pub fn real_mounts() -> Vec<MountInfo> {
    let text = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mut out: Vec<MountInfo> = Vec::new();
    for m in parse_mountinfo(&text) {
        if !REAL_FS.contains(&m.fstype.as_str()) {
            continue;
        }
        if m.mount_point.starts_with("/snap/") || m.mount_point.starts_with("/proc") {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&m.mount_point) else { continue };
        let dev = meta.dev();
        let Some((total, used, avail, reserved)) = statvfs(&m.mount_point) else { continue };
        if total == 0 {
            continue;
        }
        if let Some(existing) = out.iter_mut().find(|e| e.dev == dev || (e.source == m.source && m.fstype != "zfs")) {
            if m.mount_point.len() < existing.mount_point.len() {
                existing.mount_point = m.mount_point.clone();
            }
            continue;
        }
        out.push(MountInfo {
            mount_point: m.mount_point,
            source: m.source,
            fstype: m.fstype,
            dev,
            total,
            used,
            avail,
            reserved,
        });
    }
    out.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    out
}

/// The mount that contains `path`.
pub fn mount_of<'a>(mounts: &'a [MountInfo], path: &str) -> Option<&'a MountInfo> {
    let dev = std::fs::metadata(path).ok()?.dev();
    mounts.iter().find(|m| m.dev == dev).or_else(|| {
        mounts
            .iter()
            .filter(|m| path.starts_with(&m.mount_point))
            .max_by_key(|m| m.mount_point.len())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses() {
        let t = "36 35 98:0 /mnt1 /mnt\\040x rw,noatime master:1 - ext3 /dev/root rw,errors=continue\n";
        let v = parse_mountinfo(t);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mount_point, "/mnt x");
        assert_eq!(v[0].fstype, "ext3");
        assert_eq!(v[0].source, "/dev/root");
    }
}
