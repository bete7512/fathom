//! Data types shared by collectors, the snapshot store, the rule engine and the UI.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How safe it is to act on a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Safety {
    /// Regenerated automatically or pure cache: removing it loses nothing.
    Safe,
    /// Probably fine, but a human should look first (rebuild cost, maybe needed).
    Review,
    /// May hold data that cannot be recovered.
    Risky,
    /// Not actionable; explains where space went.
    Info,
}

/// One recommendation. The app never acts on it; `command` is shown as text only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub category: String,
    pub path: String,
    pub size: u64,
    pub reclaimable: u64,
    /// Unix seconds.
    pub last_modified: Option<i64>,
    pub last_accessed: Option<i64>,
    pub safety: Safety,
    pub explanation: String,
    pub command: Option<String>,
}

/// Raw measurement produced by a probe, before rules turn it into findings.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProbeItem {
    /// Machine-readable kind, e.g. `docker.build_cache`, `dev.node_modules`.
    pub kind: String,
    pub label: String,
    pub path: Option<String>,
    pub size: u64,
    pub reclaimable: u64,
    pub mtime: Option<i64>,
    pub atime: Option<i64>,
    #[serde(default)]
    pub meta: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", content = "detail", rename_all = "lowercase")]
pub enum ProbeStatus {
    Ok,
    Skipped(String),
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeReport {
    pub id: String,
    pub name: String,
    pub group: String,
    pub status: ProbeStatus,
    pub items: Vec<ProbeItem>,
    pub duration_ms: u64,
}

impl ProbeReport {
    pub fn total(&self) -> u64 {
        self.items.iter().map(|i| i.size).sum()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    NodeModules,
    RustTarget,
    PythonVenv,
    /// Any directory carrying a CACHEDIR.TAG (https://bford.info/cachedir/).
    CacheDirTag,
}

/// A build/dependency directory discovered during the walk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactDir {
    pub kind: ArtifactKind,
    pub path: String,
    pub size: u64,
    pub files: u64,
    pub mtime_max: i64,
}

/// Directory totals kept by the walker (only directories above the retention threshold).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirRecord {
    pub path: String,
    pub depth: u32,
    /// Disk usage of the whole subtree (st_blocks * 512).
    pub size: u64,
    /// Disk usage of regular files directly inside this directory.
    pub own_bytes: u64,
    pub files: u64,
    pub dirs: u64,
    pub mtime_max: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRecord {
    pub path: String,
    pub size: u64,
    pub apparent: u64,
    pub mtime: i64,
    pub atime: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DirStat {
    pub size: u64,
    pub files: u64,
    pub mtime_max: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OldFiles {
    pub dir: String,
    pub older_than_days: u32,
    pub count: u64,
    pub bytes: u64,
    pub largest: Vec<FileRecord>,
}

/// Result of walking one mount.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WalkResult {
    pub root: String,
    pub bytes: u64,
    pub apparent_bytes: u64,
    pub files: u64,
    pub dirs: u64,
    pub permission_denied: u64,
    pub other_errors: u64,
    pub denied_samples: Vec<String>,
    pub skipped_mounts: Vec<String>,
    pub excluded: Vec<String>,
    /// Bytes not counted again because the inode was already seen via another hardlink.
    pub hardlink_bytes_deduped: u64,
    pub dirs_kept: Vec<DirRecord>,
    pub top_files: Vec<FileRecord>,
    pub artifacts: Vec<ArtifactDir>,
    /// Folders holding a `.git` folder.
    #[serde(default)]
    pub projects: Vec<String>,
    pub watched: BTreeMap<String, DirStat>,
    pub old_files: Option<OldFiles>,
    pub duration_ms: u64,
    pub cancelled: bool,
    /// True when this walk ran in the root helper.
    pub elevated: bool,
}

/// A real filesystem and its `statvfs` numbers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MountInfo {
    pub mount_point: String,
    pub source: String,
    pub fstype: String,
    pub dev: u64,
    pub total: u64,
    pub used: u64,
    pub avail: u64,
    /// Blocks reserved for root (ext4 reserved blocks): free but not available.
    pub reserved: u64,
    /// Other filesystems walked as part of this one: the APFS volumes that share
    /// a container with "/" on macOS (firmlinks put /Users on the Data volume).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_devs: Vec<u64>,
}

/// df vs. what the collectors explain, per mount.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reconciliation {
    pub mount_point: String,
    pub used: u64,
    pub walked: u64,
    pub docker: u64,
    pub deleted_open: u64,
    pub snapshots: u64,
    pub unexplained: i64,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: Option<i64>,
    pub started_at: i64,
    pub finished_at: i64,
    pub hostname: String,
    pub home: String,
    pub mounts: Vec<MountInfo>,
    pub walks: Vec<WalkResult>,
    pub probes: Vec<ProbeReport>,
    pub findings: Vec<Finding>,
    pub reconciliation: Vec<Reconciliation>,
    pub cancelled: bool,
}

impl Snapshot {
    pub fn probe(&self, id: &str) -> Option<&ProbeReport> {
        self.probes.iter().find(|p| p.id == id)
    }

    pub fn items(&self) -> impl Iterator<Item = (&ProbeReport, &ProbeItem)> {
        self.probes.iter().flat_map(|p| p.items.iter().map(move |i| (p, i)))
    }
}

/// Progress events streamed to the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Progress {
    Walk {
        root: String,
        files: u64,
        dirs: u64,
        bytes: u64,
        denied: u64,
        current: String,
    },
    Probe {
        id: String,
        name: String,
    },
    Message {
        text: String,
    },
}
