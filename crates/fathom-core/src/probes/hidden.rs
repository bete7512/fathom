//! Hidden space: why `df` and `du` disagree.

use super::{item, report, Ctx, RootFacts};
use crate::model::*;
use crate::util::{path_str, run, CmdOut};
use std::collections::HashSet;
use crate::platform::stat;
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
            let st = stat(&m);
            if !m.is_file() || st.nlink > 0 || !seen.insert((st.dev, st.ino)) {
                continue;
            }
            let size = st.disk;
            if size < 1 << 20 {
                continue;
            }
            let path = t.trim_end_matches(" (deleted)").to_string();
            let mut i = item("hidden.deleted_open", format!("{comm} (pid {pid}) holds a deleted file"), Some(path), size);
            i.mtime = Some(st.mtime);
            i.meta.insert("pid".into(), pid.parse::<u64>().unwrap_or(0).into());
            i.meta.insert("process".into(), comm.clone().into());
            i.meta.insert("dev".into(), st.dev.into());
            v.push(i);
        }
    }
    v.sort_by_key(|x| std::cmp::Reverse(x.size));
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

pub fn swap(ctx: &Ctx) -> ProbeReport {
    report("swap", "Swap files", "Hidden", || Ok(swap_files(ctx)))
}

/// Active swap files from /proc/swaps.
#[cfg(target_os = "linux")]
fn swap_files(_ctx: &Ctx) -> Vec<ProbeItem> {
    let text = std::fs::read_to_string("/proc/swaps").unwrap_or_default();
    let mut v = Vec::new();
    for line in text.lines().skip(1) {
        let c: Vec<&str> = line.split_whitespace().collect();
        if c.len() < 4 || c[1] != "file" {
            continue;
        }
        let path = c[0].replace("\\040", " ");
        let size = std::fs::metadata(&path).map(|m| stat(&m).disk).unwrap_or_else(|_| c[2].parse::<u64>().unwrap_or(0) * 1024);
        let mut i = item("hidden.swapfile", "Active swap file", Some(path), size);
        i.reclaimable = 0;
        i.meta.insert("used".into(), (c[3].parse::<u64>().unwrap_or(0) * 1024).into());
        v.push(i);
    }
    v
}

/// macOS keeps swap and the sleep image on the VM volume.
#[cfg(target_os = "macos")]
fn swap_files(_ctx: &Ctx) -> Vec<ProbeItem> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir("/System/Volumes/VM") else { return v };
    let (mut size, mut n) = (0u64, 0u64);
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("swapfile") || name == "sleepimage" {
            if let Ok(m) = e.metadata() {
                size += stat(&m).disk;
                n += 1;
            }
        }
    }
    if n > 0 {
        let mut i = item("hidden.swapfile", format!("{n} swap/sleep files"), Some("/System/Volumes/VM".into()), size);
        i.reclaimable = 0;
        v.push(i);
    }
    v
}

/// Windows: pagefile.sys, swapfile.sys and hiberfil.sys in each drive's root.
#[cfg(windows)]
fn swap_files(ctx: &Ctx) -> Vec<ProbeItem> {
    let mut v = Vec::new();
    for m in ctx.mounts {
        for (name, kind, label) in [
            ("pagefile.sys", "hidden.swapfile", "Page file"),
            ("swapfile.sys", "hidden.swapfile", "Swap file (Store apps)"),
            ("hiberfil.sys", "hidden.hiberfil", "Hibernation file"),
        ] {
            let p = format!("{}{name}", m.mount_point);
            let Ok(md) = std::fs::metadata(&p) else { continue };
            let mut i = item(kind, label, Some(p), md.len());
            if kind == "hidden.swapfile" {
                i.reclaimable = 0;
            }
            v.push(i);
        }
    }
    v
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
        // macOS: APFS local Time Machine snapshots. tmutil does not report their size.
        if cfg!(target_os = "macos") {
            if let CmdOut::Ok(out) = run("tmutil", &["listlocalsnapshots", "/"], Duration::from_secs(20)) {
                let n = out.lines().filter(|l| l.contains("com.apple.TimeMachine")).count();
                if n > 0 {
                    let mut i = item("hidden.tm_snapshot", format!("{n} local Time Machine snapshots"), Some("/".into()), 0);
                    i.reclaimable = 0;
                    i.meta.insert("count".into(), n.into());
                    v.push(i);
                }
            }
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
    for d in super::system::SYSTEM_DIRS.iter().chain(super::user::system_watch().iter()) {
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
