//! Probes: each knows one category of disk usage.

pub mod dev;
pub mod docker;
pub mod hidden;
pub mod system;
pub mod unused;
pub mod user;
pub mod windows;

use crate::model::*;
use crate::util::home_dir;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Instant;

/// Facts that need root, gathered by `fathom-helper facts` through pkexec.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RootFacts {
    pub journal_bytes: Option<u64>,
    pub deleted_open: Vec<ProbeItem>,
    pub btrfs_snapshots: Vec<ProbeItem>,
    pub coredumps: Vec<ProbeItem>,
    pub dir_sizes: std::collections::BTreeMap<String, DirStat>,
}

pub struct Ctx<'a> {
    pub home: PathBuf,
    pub mounts: &'a [MountInfo],
    pub walks: &'a [WalkResult],
    pub large_file_bytes: u64,
    pub root: Option<&'a RootFacts>,
    /// Not used for this long counts as unused.
    pub unused_days: i64,
    pub find_duplicates: bool,
    pub cancel: Option<&'a std::sync::atomic::AtomicBool>,
}

impl<'a> Ctx<'a> {
    pub fn new(mounts: &'a [MountInfo], walks: &'a [WalkResult]) -> Self {
        Ctx { home: home_dir(), mounts, walks, large_file_bytes: 2 << 30, root: None, unused_days: 365, find_duplicates: false, cancel: None }
    }
    pub fn h(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
    }
    /// Size of a directory: from the root helper, from the walk, or a fresh `du`.
    pub fn size(&self, p: &std::path::Path) -> Option<DirStat> {
        if let Some(r) = self.root {
            if let Some(s) = r.dir_sizes.get(&crate::util::path_str(p)) {
                return Some(s.clone());
            }
        }
        crate::walk::size_of(self.walks, p)
    }
}

/// Paths the walker should report totals for, so probes need not re-walk them.
pub fn watch_paths() -> Vec<PathBuf> {
    let home = home_dir();
    let mut v: Vec<PathBuf> = dev::cache_dirs().map(|c| home.join(c.rel)).collect();
    v.extend(user::home_watch().into_iter().map(|r| home.join(r)));
    v.extend(user::system_watch().into_iter().map(PathBuf::from));
    if cfg!(target_os = "linux") {
        v.extend(system::SYSTEM_DIRS.iter().map(PathBuf::from));
    }
    if cfg!(windows) {
        v.extend(windows::watch());
        v.push(home.join("AppData/Local/Temp"));
        v.push(home.join("AppData/Local/CrashDumps"));
    }
    if cfg!(target_os = "macos") {
        v.push(home.join("Library/Logs/DiagnosticReports"));
    }
    v
}

pub(crate) fn report(
    id: &str,
    name: &str,
    group: &str,
    f: impl FnOnce() -> Result<Vec<ProbeItem>, ProbeStatus>,
) -> ProbeReport {
    let t = Instant::now();
    let (status, items) = match f() {
        Ok(items) => (ProbeStatus::Ok, items),
        Err(s) => (s, Vec::new()),
    };
    ProbeReport {
        id: id.into(),
        name: name.into(),
        group: group.into(),
        status,
        items,
        duration_ms: t.elapsed().as_millis() as u64,
    }
}

pub(crate) fn item(kind: &str, label: impl Into<String>, path: Option<String>, size: u64) -> ProbeItem {
    ProbeItem { kind: kind.into(), label: label.into(), path, size, reclaimable: size, ..Default::default() }
}

/// Every synchronous probe, in display order. Docker runs separately (async).
pub fn run_sync(ctx: &Ctx, cancel: &std::sync::atomic::AtomicBool, mut on_start: impl FnMut(&str, &str)) -> Vec<ProbeReport> {
    type P = fn(&Ctx) -> ProbeReport;
    type List<'l> = &'l [(&'l str, &'l str, P)];
    let linux: &[(&str, &str, P)] = &[
        ("apt", "APT cache", system::apt),
        ("kernels", "Old kernels", system::kernels),
        ("snaps", "Disabled snap revisions", system::snaps),
        ("flatpak", "Unused Flatpak runtimes", system::flatpak),
        ("journald", "systemd journal", system::journald),
        ("logs", "Rotated logs", system::logs),
    ];
    let windows: &[(&str, &str, P)] = &[("windows", "Windows system files", windows::system)];
    let common: &[(&str, &str, P)] = &[
        ("crash", "Crash dumps", system::crash),
        ("dev_caches", "Developer caches", dev::caches),
        ("dev_artifacts", "Build and dependency folders", dev::artifacts),
        ("trash", "Trash", user::trash),
        ("user_caches", "Thumbnails and browser caches", user::caches),
        ("vms", "VM images", user::vms),
        ("k8s", "Local Kubernetes", user::k8s),
        ("mobile_backups", "Device backups", user::mobile_backups),
        ("large_files", "Large files", user::large_files),
        ("old_downloads", "Old downloads", user::old_downloads),
        ("unused_files", "Files not used for a long time", unused::stale_files),
        ("unused_projects", "Projects not touched for a long time", unused::stale_projects),
        ("installers", "Leftover installers", unused::installers),
        ("unused_apps", "Apps not opened for a long time", unused::unused_apps),
        ("duplicates", "Duplicate files", unused::duplicates),
    ];
    let hidden_linux: &[(&str, &str, P)] = &[("deleted_open", "Deleted files still open", hidden::deleted_open)];
    let hidden: &[(&str, &str, P)] = &[
        ("reserved", "Reserved blocks", hidden::reserved),
        ("swap", "Swap files", hidden::swap),
        ("snapshots", "Filesystem snapshots", hidden::snapshots),
    ];
    let os: (List, List) = if cfg!(target_os = "linux") {
        (linux, hidden_linux)
    } else if cfg!(windows) {
        (windows, &[])
    } else {
        (&[], &[])
    };
    os.0.iter()
        .chain(common)
        .chain(os.1)
        .chain(hidden)
        .take_while(|_| !cancel.load(std::sync::atomic::Ordering::Relaxed))
        .map(|(id, name, f)| {
            on_start(id, name);
            f(ctx)
        })
        .collect()
}
