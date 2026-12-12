//! Scan pipeline: mounts -> Docker root -> walks -> probes -> reconciliation -> rules.

use crate::model::*;
use crate::mounts::{mount_of, real_mounts};
use crate::probes::{self, Ctx, RootFacts};
use crate::rules::{self, RuleConfig};
use crate::util::{home_dir, hostname, now_unix, path_str};
use crate::walk::{walk, WalkOptions};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanOptions {
    /// Mount points to walk; empty means every real filesystem.
    pub roots: Vec<String>,
    pub min_dir_bytes: u64,
    pub top_files: usize,
    pub large_file_bytes: u64,
    pub old_days: u32,
    pub stale_days: i64,
    /// Files, projects and apps not used for this long are listed as unused.
    pub unused_days: i64,
    /// Compare the content of big files to find copies (slower).
    pub find_duplicates: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            min_dir_bytes: 4 << 20,
            top_files: 500,
            large_file_bytes: 2 << 30,
            old_days: 90,
            stale_days: 90,
            unused_days: 365,
            find_duplicates: false,
        }
    }
}

/// Results produced by the root helper, if the user chose a root scan.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Elevated {
    pub walks: Vec<WalkResult>,
    pub facts: Option<RootFacts>,
}

/// Mount points to walk for the given options.
pub fn select_roots(opts: &ScanOptions, mounts: &[MountInfo]) -> Vec<String> {
    if opts.roots.is_empty() {
        mounts.iter().map(|m| m.mount_point.clone()).collect()
    } else {
        opts.roots.clone()
    }
}

/// Build walker options for one root (shared by the app and the root helper).
pub fn walk_options(opts: &ScanOptions, root: &str, docker_root: Option<&str>) -> WalkOptions {
    let mut w = WalkOptions::new(root);
    w.min_dir_bytes = opts.min_dir_bytes;
    w.top_files = opts.top_files;
    w.old_days = opts.old_days;
    w.watch = probes::watch_paths();
    if let Some(d) = docker_root {
        w.exclude.push(PathBuf::from(d));
    }
    if let Some(m) = real_mounts().into_iter().find(|m| m.mount_point == root) {
        w.same_fs = m.extra_devs;
    }
    let downloads = dirs::download_dir().unwrap_or_else(|| home_dir().join("Downloads"));
    let dev = |p: &std::path::Path| crate::platform::dev_of(p);
    let same_fs = |a: &std::path::Path, b: &str| match (dev(a), dev(std::path::Path::new(b))) {
        (Some(x), Some(y)) => x == y || w.same_fs.contains(&x),
        _ => false,
    };
    if downloads.starts_with(root) && same_fs(&downloads, root) {
        w.old_files_dir = Some(downloads);
    }
    w
}

/// Walk all selected roots (used directly by the root helper).
pub fn walk_roots(
    opts: &ScanOptions,
    roots: &[String],
    docker_root: Option<&str>,
    cancel: &AtomicBool,
    progress: &(dyn Fn(Progress) + Send + Sync),
) -> Vec<WalkResult> {
    let mut walks = Vec::new();
    for root in roots {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let wo = walk_options(opts, root, docker_root);
        match walk(&wo, cancel, progress) {
            Ok(w) => walks.push(w),
            Err(e) => progress(Progress::Message { text: format!("Could not walk {root}: {e}") }),
        }
    }
    walks
}

pub fn reconcile(mounts: &[MountInfo], walks: &[WalkResult], probes: &[ProbeReport]) -> Vec<Reconciliation> {
    let docker_total = probes
        .iter()
        .flat_map(|p| p.items.iter())
        .find(|i| i.kind == "docker.total");
    let docker_failed = probes.iter().any(|p| p.id == "docker" && matches!(p.status, ProbeStatus::Error(_)));
    let mut out = Vec::new();
    for w in walks {
        let Some(m) = mount_of(mounts, &w.root) else { continue };
        let mut notes = Vec::new();
        let mut docker = 0u64;
        let docker_here = w.excluded.iter().any(|e| {
            docker_total
                .and_then(|d| d.meta.get("root_dir").and_then(|v| v.as_str()))
                .map_or(e.ends_with("/docker"), |r| r == e)
        });
        if docker_here {
            if let Some(d) = docker_total {
                docker = d.size;
            } else if docker_failed {
                notes.push("Docker's data root was skipped by the walk, but the Docker probe could not read it.".into());
            }
        }
        let deleted_open: u64 = probes
            .iter()
            .flat_map(|p| p.items.iter())
            .filter(|i| i.kind == "hidden.deleted_open" && i.meta.get("dev").and_then(|v| v.as_u64()) == Some(m.dev))
            .map(|i| i.size)
            .sum();
        // ZFS snapshot space is outside the dataset's df "used"; btrfs sizes need quotas.
        // Timeshift (rsync) snapshots are ordinary folders and already in the walk.
        let snapshots = 0u64;
        let unexplained = m.used as i64 - w.bytes as i64 - docker as i64 - deleted_open as i64;
        if w.permission_denied > 0 && !w.elevated {
            let mut samples: Vec<&str> = w.denied_samples.iter().map(String::as_str).collect();
            // Prefer the shallowest folders: they say the most.
            samples.sort_by_key(|p| (p.matches('/').count(), *p));
            let shown: Vec<&str> = samples.into_iter().take(6).collect();
            notes.push(format!(
                "{} entries could not be read without root, including {}. A root scan counts them.",
                w.permission_denied,
                shown.join(", ")
            ));
        }
        if w.cancelled {
            notes.push("The scan was cancelled, so the walk is incomplete.".into());
        }
        if m.fstype == "btrfs" && unexplained > (m.used / 20) as i64 {
            notes.push("On btrfs, snapshots and metadata can account for space no walk sees.".into());
        }
        if unexplained < -((m.used / 50) as i64) {
            notes.push("The walk found more than df reports: files may have been deleted during the scan, or compression/deduplication is in use.".into());
        }
        out.push(Reconciliation {
            mount_point: m.mount_point.clone(),
            used: m.used,
            walked: w.bytes,
            docker,
            deleted_open,
            snapshots,
            unexplained,
            notes,
        });
    }
    out
}

/// Run a full scan as the current user. `elevated` replaces walks done by the root helper.
pub async fn run_scan(
    opts: ScanOptions,
    elevated: Option<Elevated>,
    cancel: Arc<AtomicBool>,
    progress: Arc<dyn Fn(Progress) + Send + Sync>,
) -> anyhow::Result<Snapshot> {
    let started = now_unix();
    let mounts = real_mounts();
    progress(Progress::Message { text: "Asking Docker for its data root".into() });
    let docker_info = probes::docker::info().await;
    let docker_root = docker_info.root_dir.clone().or_else(|| {
        std::path::Path::new("/var/lib/docker").exists().then(|| "/var/lib/docker".to_string())
    });

    let elevated = elevated.unwrap_or_default();
    let walks = if !elevated.walks.is_empty() {
        elevated.walks
    } else {
        let roots = select_roots(&opts, &mounts);
        let (o, c, p, d) = (opts.clone(), cancel.clone(), progress.clone(), docker_root.clone());
        tokio::task::spawn_blocking(move || walk_roots(&o, &roots, d.as_deref(), &c, &*p)).await?
    };

    let cancelled = cancel.load(Ordering::Relaxed) || walks.iter().any(|w| w.cancelled);

    // After a cancel, keep the partial walk and skip the probes.
    let mut reports = Vec::new();
    if !cancelled {
        progress(Progress::Probe { id: "docker".into(), name: "Docker".into() });
        let docker = probes::docker::probe(docker_root.clone()).await;

        let facts = elevated.facts;
        let (mounts2, walks2, p2, o2, c2) = (mounts.clone(), walks.clone(), progress.clone(), opts.clone(), cancel.clone());
        reports = tokio::task::spawn_blocking(move || {
            let mut ctx = Ctx::new(&mounts2, &walks2);
            ctx.large_file_bytes = o2.large_file_bytes;
            ctx.unused_days = o2.unused_days;
            ctx.find_duplicates = o2.find_duplicates;
            ctx.cancel = Some(&c2);
            ctx.root = facts.as_ref();
            probes::run_sync(&ctx, &c2, |id, name| p2(Progress::Probe { id: id.into(), name: name.into() }))
        })
        .await?;
        reports.insert(0, docker);
    }
    let cancelled = cancelled || cancel.load(Ordering::Relaxed);

    let reconciliation = reconcile(&mounts, &walks, &reports);
    let findings = rules::evaluate(
        &RuleConfig { stale_days: opts.stale_days, ..Default::default() },
        &reports,
    );

    Ok(Snapshot {
        id: None,
        started_at: started,
        finished_at: now_unix(),
        hostname: hostname(),
        home: path_str(&home_dir()),
        mounts,
        walks,
        probes: reports,
        findings,
        reconciliation,
        cancelled,
    })
}
