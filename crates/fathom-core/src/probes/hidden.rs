//! Hidden space: why `df` and `du` disagree.

use super::{item, report, Ctx, RootFacts};
use crate::model::*;
use crate::util::{path_str, run, CmdOut};
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

/// Deleted files still held open, found through /proc/*/fd (what `lsof +L1` shows).
/// Without root this only sees the user's own processes.
pub fn scan_deleted_open() -> Vec<ProbeItem> {
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    let mut v = Vec::new();
    let Ok(procs) = std::fs::read_dir("/proc") else { return v };
    for p in procs.flatten() {
        let name = p.file_name();
        let Some(pid) = name.to_str().filter(|s| s.bytes().all(|b| b.is_ascii_digit())) else { continue };
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else { continue };
        let comm = std::fs::read_to_string(p.path().join("comm")).unwrap_or_default().trim().to_string();
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else { continue };
            let t = target.to_string_lossy();
            if !t.ends_with(" (deleted)") || !t.starts_with('/') || t.starts_with("/memfd:") || t.starts_with("/dev/") {
                continue;
            }
            // stat through the fd link reaches the (unlinked) inode itself.
            let Ok(m) = std::fs::metadata(fd.path()) else { continue };
            if !m.is_file() || m.nlink() > 0 || !seen.insert((m.dev(), m.ino())) {
                continue;
            }
            let size = m.blocks() * 512;
            if size < 1 << 20 {
                continue;
            }
            let path = t.trim_end_matches(" (deleted)").to_string();
            let mut i = item("hidden.deleted_open", format!("{comm} (pid {pid}) holds a deleted file"), Some(path), size);
            i.mtime = Some(m.mtime());
            i.meta.insert("pid".into(), pid.parse::<u64>().unwrap_or(0).into());
            i.meta.insert("process".into(), comm.clone().into());
            i.meta.insert("dev".into(), m.dev().into());
            v.push(i);
        }
    }
    v.sort_by(|a, b| b.size.cmp(&a.size));
    v
}

pub fn deleted_open(ctx: &Ctx) -> ProbeReport {
    report("deleted_open", "Deleted files still open", "Hidden", || {
        Ok(match ctx.root {
            Some(r) => r.deleted_open.clone(),
            None => scan_deleted_open(),
        })
    })
}

pub fn reserved(ctx: &Ctx) -> ProbeReport {
    report("reserved", "Reserved blocks", "Hidden", || {
        Ok(ctx
            .mounts
            .iter()
            .filter(|m| m.reserved > 0)
            .map(|m| {
                let mut i = item(
                    "hidden.reserved",
                    format!("Blocks reserved for root on {} ({})", m.mount_point, m.fstype),
                    Some(m.mount_point.clone()),
                    m.reserved,
                );
                i.reclaimable = 0;
                i.meta.insert("fstype".into(), m.fstype.clone().into());
                i.meta.insert("source".into(), m.source.clone().into());
                i.meta.insert("percent".into(), ((m.reserved as f64 / m.total as f64) * 100.0).round().into());
                i
            })
            .collect())
    })
}

pub fn swap(_ctx: &Ctx) -> ProbeReport {
    report("swap", "Swap files", "Hidden", || {
        let text = std::fs::read_to_string("/proc/swaps").unwrap_or_default();
        let mut v = Vec::new();
        for line in text.lines().skip(1) {
            let c: Vec<&str> = line.split_whitespace().collect();
            if c.len() < 4 || c[1] != "file" {
                continue;
            }
            let path = c[0].replace("\\040", " ");
            let size = std::fs::metadata(&path).map(|m| m.blocks() * 512).unwrap_or_else(|_| c[2].parse::<u64>().unwrap_or(0) * 1024);
            let mut i = item("hidden.swapfile", "Active swap file", Some(path), size);
            i.reclaimable = 0;
            i.meta.insert("used".into(), (c[3].parse::<u64>().unwrap_or(0) * 1024).into());
            v.push(i);
        }
        Ok(v)
    })
}

/// `btrfs subvolume list -s` needs root, so this runs in the helper.
pub fn btrfs_snapshots(mounts: &[MountInfo]) -> Vec<ProbeItem> {
    let mut v = Vec::new();
    for m in mounts.iter().filter(|m| m.fstype == "btrfs") {
        if let CmdOut::Ok(out) = run("btrfs", &["subvolume", "list", "-s", &m.mount_point], Duration::from_secs(30)) {
            for line in out.lines() {
                if let Some(idx) = line.find(" path ") {
                    let p = &line[idx + 6..];
                    let mut i = item("hidden.btrfs_snapshot", format!("btrfs snapshot {p}"), Some(format!("{}/{p}", m.mount_point.trim_end_matches('/'))), 0);
                    i.meta.insert("mount".into(), m.mount_point.clone().into());
                    v.push(i);
                }
            }
        }
    }
    v
}

pub fn snapshots(ctx: &Ctx) -> ProbeReport {
    report("snapshots", "Filesystem snapshots", "Hidden", || {
        let mut v = Vec::new();
        if let CmdOut::Ok(out) = run("zfs", &["list", "-H", "-p", "-t", "snapshot", "-o", "name,used,creation"], Duration::from_secs(30)) {
            for line in out.lines() {
                let c: Vec<&str> = line.split('\t').collect();
                if c.len() < 3 {
                    continue;
                }
                let mut i = item("hidden.zfs_snapshot", format!("ZFS snapshot {}", c[0]), Some(c[0].to_string()), c[1].parse().unwrap_or(0));
                i.mtime = c[2].parse().ok();
                v.push(i);
            }
        }
        if let Some(r) = ctx.root {
            v.extend(r.btrfs_snapshots.iter().cloned());
        } else if ctx.mounts.iter().any(|m| m.fstype == "btrfs") {
            let mut i = item("hidden.btrfs_unknown", "btrfs snapshots need a root scan to list", None, 0);
            i.reclaimable = 0;
            v.push(i);
        }
        // Timeshift in rsync mode keeps snapshots as plain directories.
        for dir in ["/timeshift/snapshots", "/run/timeshift/backup/timeshift/snapshots"] {
            let p = Path::new(dir);
            if p.exists() {
                if let Some(s) = ctx.size(p) {
                    let mut i = item("hidden.timeshift", "Timeshift snapshots", Some(path_str(p)), s.size);
                    i.mtime = Some(s.mtime_max);
                    v.push(i);
                }
            }
        }
        Ok(v)
    })
}

/// Everything the root helper reports (`fathom-helper facts`).
pub fn root_facts(mounts: &[MountInfo]) -> RootFacts {
    let journal_bytes = match run("journalctl", &["--disk-usage"], Duration::from_secs(20)) {
        CmdOut::Ok(s) => super::system::parse_journal_usage(&s),
        _ => None,
    };
    let mut dir_sizes = std::collections::BTreeMap::new();
    for d in super::system::SYSTEM_DIRS.iter().chain(super::user::SYSTEM_WATCH.iter()) {
        if let Some(s) = crate::walk::du(Path::new(d)) {
            dir_sizes.insert(d.to_string(), s);
        }
    }
    let mut coredumps = Vec::new();
    if let Some(s) = dir_sizes.get("/var/lib/systemd/coredump").filter(|s| s.files > 0) {
        let mut i = item("system.crash", format!("{} systemd coredumps", s.files), Some("/var/lib/systemd/coredump".into()), s.size);
        i.mtime = Some(s.mtime_max);
        i.meta.insert("count".into(), s.files.into());
        coredumps.push(i);
    }
    RootFacts {
        journal_bytes,
        deleted_open: scan_deleted_open(),
        btrfs_snapshots: btrfs_snapshots(mounts),
        coredumps,
        dir_sizes,
    }
}
