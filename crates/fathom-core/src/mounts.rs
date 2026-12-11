//! Discover real (disk-backed) filesystems and their df numbers.

use crate::model::MountInfo;
use crate::platform::dev_of;
#[cfg(unix)]
use std::ffi::CString;

/// Filesystems that hold user data on a block device.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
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

#[cfg(unix)]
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
#[cfg(target_os = "linux")]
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
        let Some(dev) = dev_of(std::path::Path::new(&m.mount_point)) else { continue };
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
            extra_devs: Vec::new(),
        });
    }
    out.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    out
}

/// The APFS container of a volume: `/dev/disk3s1s1` -> `disk3`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn apfs_container(source: &str) -> Option<String> {
    let rest = source.strip_prefix("/dev/disk")?;
    let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    (!n.is_empty()).then(|| format!("disk{n}"))
}

/// macOS: every browsable local volume. The system volume ("/") and the Data
/// volume share an APFS container and appear as one filesystem: firmlinks put
/// /Users, /Applications and /private on the Data volume.
#[cfg(target_os = "macos")]
pub fn real_mounts() -> Vec<MountInfo> {
    use std::ffi::CStr;
    const FS: &[&str] = &["apfs", "hfs", "msdos", "exfat", "ntfs"];
    let mut buf: *mut libc::statfs = std::ptr::null_mut();
    let n = unsafe { libc::getmntinfo(&mut buf, libc::MNT_NOWAIT) };
    if n <= 0 || buf.is_null() {
        return Vec::new();
    }
    let all = unsafe { std::slice::from_raw_parts(buf, n as usize) };
    let cstr = |a: &[libc::c_char]| unsafe { CStr::from_ptr(a.as_ptr()) }.to_string_lossy().into_owned();
    let mut out: Vec<MountInfo> = Vec::new();
    let mut system: Vec<(String, u64)> = Vec::new();
    for f in all {
        let fstype = cstr(&f.f_fstypename);
        if !FS.contains(&fstype.as_str()) {
            continue;
        }
        let mount_point = cstr(&f.f_mntonname);
        let source = cstr(&f.f_mntfromname);
        let Some(dev) = dev_of(std::path::Path::new(&mount_point)) else { continue };
        if mount_point.starts_with("/System/Volumes/") {
            system.push((source, dev));
            continue;
        }
        let Some((total, used, avail, reserved)) = statvfs(&mount_point) else { continue };
        if total == 0 || out.iter().any(|e| e.dev == dev) {
            continue;
        }
        out.push(MountInfo { mount_point, source, fstype, dev, total, used, avail, reserved, extra_devs: Vec::new() });
    }
    if let Some(root) = out.iter_mut().find(|m| m.mount_point == "/") {
        let c = apfs_container(&root.source);
        root.extra_devs = system
            .iter()
            .filter(|(s, d)| *d != root.dev && c.is_some() && apfs_container(s) == c)
            .map(|(_, d)| *d)
            .collect();
    }
    out.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    out
}

/// Windows: fixed drives, mounted at `C:/`.
#[cfg(windows)]
pub fn real_mounts() -> Vec<MountInfo> {
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW};
    const DRIVE_FIXED: u32 = 3;
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let text = |b: &[u16]| String::from_utf16_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())]);
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root = wide(&format!("{letter}:\\"));
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
            continue;
        }
        let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
        if unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut avail, &mut total, &mut free) } == 0 || total == 0 {
            continue;
        }
        let mut label = [0u16; 261];
        let mut fsname = [0u16; 261];
        let ok = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                label.as_mut_ptr(),
                label.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fsname.as_mut_ptr(),
                fsname.len() as u32,
            )
        } != 0;
        let label = if ok { text(&label) } else { String::new() };
        out.push(MountInfo {
            mount_point: format!("{letter}:/"),
            source: if label.is_empty() { format!("{letter}:") } else { label },
            fstype: if ok { text(&fsname).to_lowercase() } else { String::new() },
            dev: u64::from(i + 1),
            total,
            used: total.saturating_sub(free),
            avail,
            reserved: free.saturating_sub(avail),
            extra_devs: Vec::new(),
        });
    }
    out
}

/// The mount that contains `path`.
pub fn mount_of<'a>(mounts: &'a [MountInfo], path: &str) -> Option<&'a MountInfo> {
    let dev = dev_of(std::path::Path::new(path))?;
    mounts.iter().find(|m| m.dev == dev || m.extra_devs.contains(&dev)).or_else(|| {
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
        assert_eq!(apfs_container("/dev/disk3s1s1").as_deref(), Some("disk3"));
        assert_eq!(apfs_container("/dev/disk12s5").as_deref(), Some("disk12"));
        assert_eq!(apfs_container("map auto_home"), None);
    }
}
