//! Build a demo database with two made-up scans, for screenshots and UI work
//! without exposing a real machine.
//!
//!   cargo run -p fathom-core --example demo_db -- /tmp/fathom-demo/fathom.db
//!   XDG_DATA_HOME=/tmp/fathom-demo fathom   (the app reads $XDG_DATA_HOME/fathom/fathom.db)

use fathom_core::model::*;
use fathom_core::rules::{evaluate, RuleConfig};
use fathom_core::store::Store;
use fathom_core::util::now_unix;
use std::collections::BTreeMap;

const GB: u64 = 1_000_000_000;
const MB: u64 = 1_000_000;
const DAY: i64 = 86_400;

fn it(kind: &str, label: &str, path: &str, size: u64, age_days: i64, meta: &[(&str, serde_json::Value)]) -> ProbeItem {
    ProbeItem {
        kind: kind.into(),
        label: label.into(),
        path: Some(path.into()),
        size,
        reclaimable: size,
        mtime: Some(now_unix() - age_days * DAY),
        atime: None,
        meta: meta.iter().map(|(k, v)| (k.to_string(), v.clone())).collect::<BTreeMap<_, _>>(),
    }
}

fn probe(id: &str, name: &str, group: &str, items: Vec<ProbeItem>) -> ProbeReport {
    ProbeReport { id: id.into(), name: name.into(), group: group.into(), status: ProbeStatus::Ok, items, duration_ms: 40 }
}

/// (path, size) list → directory records with parents summed by the caller's numbers.
fn dirs(list: &[(&str, u64)]) -> Vec<DirRecord> {
    list.iter()
        .map(|(p, s)| DirRecord {
            path: p.to_string(),
            depth: if *p == "/" { 0 } else { p.matches('/').count() as u32 },
            size: *s,
            own_bytes: 0,
            files: s / (2 * MB),
            dirs: s / (40 * MB),
            mtime_max: now_unix() - (s % 40) as i64 * DAY,
        })
        .collect()
}

fn snapshot(growth: u64, age_days: i64) -> Snapshot {
    let now = now_unix() - age_days * DAY;
    let h = "/home/alex";
    let g = growth;
    let tree = dirs(&[
        ("/", 286 * GB + g),
        ("/home", 171 * GB + g),
        ("/home/alex", 170 * GB + g),
        ("/home/alex/projects", 58 * GB + g),
        ("/home/alex/projects/webshop", 14 * GB),
        ("/home/alex/projects/webshop/node_modules", 2 * GB),
        ("/home/alex/projects/ml-lab", 21 * GB + g),
        ("/home/alex/projects/ml-lab/.venv", 6 * GB),
        ("/home/alex/projects/ml-lab/data", 13 * GB + g),
        ("/home/alex/projects/rust-api", 9 * GB),
        ("/home/alex/projects/rust-api/target", 8 * GB),
        ("/home/alex/projects/blog", 3 * GB),
        ("/home/alex/projects/old-mobile-app", 11 * GB),
        ("/home/alex/projects/old-mobile-app/node_modules", 4 * GB),
        ("/home/alex/.cache", 41 * GB),
        ("/home/alex/.cache/go-build", 11 * GB),
        ("/home/alex/.cache/yarn", 6 * GB),
        ("/home/alex/.cache/pip", 3 * GB),
        ("/home/alex/.cache/google-chrome", 5 * GB),
        ("/home/alex/.cache/huggingface", 14 * GB),
        ("/home/alex/.local", 22 * GB),
        ("/home/alex/.local/share", 22 * GB),
        ("/home/alex/.local/share/Trash", 4 * GB),
        ("/home/alex/.local/share/pnpm", 10 * GB),
        ("/home/alex/.cargo", 4 * GB),
        ("/home/alex/.npm", 4 * GB),
        ("/home/alex/Videos", 19 * GB),
        ("/home/alex/Downloads", 12 * GB),
        ("/home/alex/Pictures", 9 * GB),
        ("/home/alex/Documents", 5 * GB),
        ("/var", 52 * GB),
        ("/var/lib", 44 * GB),
        ("/var/lib/snapd", 9 * GB),
        ("/var/lib/flatpak", 6 * GB),
        ("/var/log", 4 * GB),
        ("/var/cache", 2 * GB),
        ("/usr", 27 * GB),
        ("/usr/lib", 14 * GB),
        ("/usr/share", 8 * GB),
        ("/usr/local", 4 * GB),
        ("/opt", 9 * GB),
        ("/snap", 18 * GB),
        ("/swapfile", 0),
        ("/boot", GB / 3),
    ]);
    let tree: Vec<DirRecord> = tree.into_iter().filter(|d| d.size > 0).collect();

    let docker = probe("docker", "Docker", "Docker", vec![
        it("docker.images.dangling", "14 dangling images", "/var/lib/docker (images)", 3_400 * MB, 20, &[("count", 14.into())]),
        it("docker.images.unused", "31 images not used by any container", "/var/lib/docker (images)", 17_200 * MB, 210, &[("count", 31.into())]),
        it("docker.containers.stopped", "6 stopped containers", "/var/lib/docker (containers)", 1_900 * MB, 40, &[("count", 6.into())]),
        it("docker.volumes.unused", "5 volumes not used by any container", "/var/lib/docker/volumes", 7_800 * MB, 95, &[("count", 5.into()), ("anonymous", 3.into())]),
        {
            let mut b = it("docker.build_cache", "Build cache", "/var/lib/docker (builder)", 18_400 * MB, 9, &[("in_use", (3_300 * MB).into())]);
            b.reclaimable = 15_100 * MB;
            b
        },
        {
            let mut t = it("docker.total", "Total Docker usage", "/var/lib/docker", 52 * GB, 0, &[("root_dir", "/var/lib/docker".into())]);
            t.reclaimable = 0;
            t
        },
    ]);
    let system = vec![
        probe("apt", "APT cache", "System", vec![it("system.apt.archives", "412 downloaded .deb packages", "/var/cache/apt/archives", 1_300 * MB, 3, &[])]),
        probe("kernels", "Old kernels", "System", vec![
            it("system.kernel.old", "Kernel 6.8.0-45", "/boot, /lib/modules (6.8.0-45)", 420 * MB, 160, &[("version", "6.8.0-45".into()), ("running", "6.8.0-52".into()), ("older_than_running", true.into())]),
        ]),
        probe("snaps", "Disabled snap revisions", "System", vec![
            it("system.snap.disabled", "gnome-42-2204 revision 176 (disabled)", "/var/lib/snapd/snaps/gnome-42-2204_176.snap", 520 * MB, 30, &[("name", "gnome-42-2204".into()), ("revision", "176".into())]),
            it("system.snap.disabled", "firefox revision 4793 (disabled)", "/var/lib/snapd/snaps/firefox_4793.snap", 270 * MB, 12, &[("name", "firefox".into()), ("revision", "4793".into())]),
            it("system.snap.disabled", "code revision 172 (disabled)", "/var/lib/snapd/snaps/code_172.snap", 330 * MB, 18, &[("name", "code".into()), ("revision", "172".into())]),
        ]),
        probe("flatpak", "Unused Flatpak runtimes", "System", vec![
            it("system.flatpak.unused", "org.gnome.Platform 44 (system)", "/var/lib/flatpak/runtime/org.gnome.Platform/x86_64/44", 1_100 * MB, 300, &[]),
        ]),
        probe("journald", "systemd journal", "System", vec![it("system.journal", "systemd journal", "/var/log/journal", 3_900 * MB, 0, &[])]),
        probe("logs", "Rotated logs", "System", vec![it("system.log.rotated", "86 rotated/compressed log files", "/var/log", 640 * MB, 2, &[("count", 86.into())])]),
        probe("crash", "Crash dumps", "System", vec![it("system.crash", "4 crash dumps", "/var/crash", 380 * MB, 50, &[("count", 4.into())])]),
    ];
    let dev = vec![
        probe("dev_caches", "Developer caches", "Dev", vec![
            it("dev.huggingface", "Hugging Face cache", &format!("{h}/.cache/huggingface"), 14 * GB, 60, &[]),
            it("dev.go.build", "Go build cache", &format!("{h}/.cache/go-build"), 11 * GB, 1, &[]),
            it("dev.pnpm", "pnpm store", &format!("{h}/.local/share/pnpm/store"), 9_700 * MB, 5, &[]),
            it("dev.yarn", "Yarn cache", &format!("{h}/.cache/yarn"), 6 * GB, 70, &[]),
            it("dev.npm", "npm cache", &format!("{h}/.npm"), 4 * GB, 8, &[]),
            it("dev.cargo.registry", "Cargo registry", &format!("{h}/.cargo/registry"), 3_200 * MB, 4, &[]),
            it("dev.pip", "pip cache", &format!("{h}/.cache/pip"), 3 * GB, 22, &[]),
        ]),
        probe("dev_artifacts", "Build and dependency folders", "Dev", vec![
            it("dev.rust_target", "Rust target/", &format!("{h}/projects/rust-api/target"), 8 * GB, 3, &[]),
            it("dev.venv", "Python virtualenv", &format!("{h}/projects/ml-lab/.venv"), 6 * GB, 14, &[]),
            it("dev.node_modules", "node_modules", &format!("{h}/projects/old-mobile-app/node_modules"), 4 * GB, 400, &[]),
            it("dev.node_modules", "node_modules", &format!("{h}/projects/webshop/node_modules"), 2 * GB, 6, &[]),
        ]),
    ];
    let user = vec![
        probe("trash", "Trash", "User", vec![it("user.trash", "Trash", &format!("{h}/.local/share/Trash"), 4 * GB, 10, &[])]),
        probe("user_caches", "Thumbnails and browser caches", "User", vec![
            it("user.browser_cache", "Chrome cache", &format!("{h}/.cache/google-chrome"), 5 * GB, 0, &[]),
            it("user.thumbnails", "Thumbnail cache", &format!("{h}/.cache/thumbnails"), 900 * MB, 1, &[]),
        ]),
        probe("vms", "VM images", "User", vec![it("user.vm", "libvirt (system)", "/var/lib/libvirt/images", 24 * GB, 120, &[])]),
        probe("large_files", "Large files", "User", vec![
            it("user.large_file", "Large file", &format!("{h}/Videos/conference-2025-raw.mkv"), 9_800 * MB, 380, &[]),
            it("user.large_file", "Large file", &format!("{h}/Downloads/ubuntu-24.04-desktop-amd64.iso"), 6_100 * MB, 240, &[]),
        ]),
        probe("old_downloads", "Old downloads", "User", vec![
            it("user.old_downloads", "143 files older than 90 days", &format!("{h}/Downloads"), 9_400 * MB, 0, &[("count", 143.into()), ("days", 90.into())]),
        ]),
    ];
    let hidden = vec![
        probe("deleted_open", "Deleted files still open", "Hidden", vec![
            it("hidden.deleted_open", "postgres (pid 2211) holds a deleted file", "/var/log/postgresql/postgresql-16-main.log.1", 2_600 * MB, 7, &[("pid", 2211.into()), ("process", "postgres".into()), ("dev", 2049.into())]),
        ]),
        probe("reserved", "Reserved blocks", "Hidden", vec![{
            let mut r = it("hidden.reserved", "Blocks reserved for root on / (ext4)", "/", 25 * GB, 0, &[("fstype", "ext4".into()), ("source", "/dev/nvme0n1p2".into()), ("percent", 5.0.into())]);
            r.reclaimable = 0;
            r
        }]),
        probe("swap", "Swap files", "Hidden", vec![]),
        ProbeReport { id: "snapshots".into(), name: "Filesystem snapshots".into(), group: "Hidden".into(), status: ProbeStatus::Ok, items: vec![], duration_ms: 3 },
    ];
    let mut probes = vec![docker];
    probes.extend(system);
    probes.extend(dev);
    probes.extend(user);
    probes.extend(hidden);

    let findings = evaluate(&RuleConfig { now, ..Default::default() }, &probes);
    let walked = 286 * GB + g;
    let used = walked + 52 * GB + 2_600 * MB + 6 * GB;
    let file = |p: &str, s: u64, d: i64| FileRecord { path: format!("{h}/{p}"), size: s, apparent: s, mtime: now - d * DAY, atime: now - d * DAY };
    Snapshot {
        id: None,
        started_at: now - 52,
        finished_at: now,
        hostname: "demo".into(),
        home: h.into(),
        mounts: vec![MountInfo { mount_point: "/".into(), source: "/dev/nvme0n1p2".into(), fstype: "ext4".into(), dev: 2049, total: 502 * GB, used, avail: 502 * GB - used - 25 * GB, reserved: 25 * GB, ..Default::default() }],
        walks: vec![WalkResult {
            root: "/".into(),
            bytes: walked,
            apparent_bytes: walked + 3 * GB,
            files: 4_812_377,
            dirs: 611_204,
            permission_denied: 41,
            denied_samples: vec!["/root".into(), "/var/lib/docker".into(), "/etc/ssl/private".into()],
            excluded: vec!["/dev".into(), "/proc".into(), "/run".into(), "/sys".into(), "/var/lib/docker".into()],
            hardlink_bytes_deduped: 6_400 * MB,
            dirs_kept: tree,
            top_files: vec![
                file("Videos/conference-2025-raw.mkv", 9_800 * MB, 380),
                file("Downloads/ubuntu-24.04-desktop-amd64.iso", 6_100 * MB, 240),
                file("projects/ml-lab/data/train.parquet", 4_200 * MB + g, 2),
            ],
            duration_ms: 41_000,
            ..Default::default()
        }],
        probes,
        findings,
        reconciliation: vec![Reconciliation {
            mount_point: "/".into(),
            used,
            walked,
            docker: 52 * GB,
            deleted_open: 2_600 * MB,
            snapshots: 0,
            unexplained: 6 * GB as i64,
            notes: vec!["41 entries could not be read without root, including /root, /etc/ssl/private. A root scan counts them.".into()],
        }],
        cancelled: false,
    }
}

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).unwrap_or_else(|| "fathom-demo.db".into());
    let _ = std::fs::remove_file(&path);
    let mut store = Store::open(std::path::Path::new(&path))?;
    store.save(&snapshot(0, 7))?;
    store.save(&snapshot(9 * GB, 0))?;
    println!("wrote {path}");
    Ok(())
}
