//! User space: Trash, thumbnails and browser caches, VM images, local Kubernetes,
//! large files and old downloads.

use super::{item, report, Ctx};
use crate::model::*;
use crate::util::path_str;
use std::path::PathBuf;

const BROWSER_CACHES: &[(&str, &str)] = &[
    ("Firefox", ".cache/mozilla"),
    ("Firefox (snap)", "snap/firefox/common/.cache"),
    ("Chrome", ".cache/google-chrome"),
    ("Chromium", ".cache/chromium"),
    ("Chromium (snap)", "snap/chromium/common/.cache"),
    ("Brave", ".cache/BraveSoftware"),
    ("Edge", ".cache/microsoft-edge"),
    ("Opera", ".cache/opera"),
    ("Vivaldi", ".cache/vivaldi"),
];

const HOME_VMS: &[(&str, &str)] = &[
    ("libvirt (user)", ".local/share/libvirt/images"),
    ("GNOME Boxes", ".local/share/gnome-boxes/images"),
    ("VirtualBox", "VirtualBox VMs"),
    ("Vagrant boxes", ".vagrant.d/boxes"),
    ("Multipass", "snap/multipass/common/data/multipassd"),
];

pub const SYSTEM_WATCH: &[&str] = &["/var/lib/libvirt/images", "/var/lib/rancher/k3s", "/var/snap/multipass/common/data/multipassd"];

pub fn home_watch() -> Vec<&'static str> {
    let mut v = vec![".local/share/Trash", ".cache/thumbnails", ".minikube", ".kube/cache", "Downloads"];
    v.extend(BROWSER_CACHES.iter().map(|b| b.1));
    v.extend(HOME_VMS.iter().map(|b| b.1));
    v
}

fn dir_item(ctx: &Ctx, kind: &str, label: &str, p: PathBuf) -> Option<ProbeItem> {
    if !p.exists() {
        return None;
    }
    let s = ctx.size(&p)?;
    if s.size == 0 {
        return None;
    }
    let mut i = item(kind, label, Some(path_str(&p)), s.size);
    i.mtime = Some(s.mtime_max).filter(|t| *t > 0);
    i.meta.insert("files".into(), s.files.into());
    Some(i)
}

pub fn trash(ctx: &Ctx) -> ProbeReport {
    report("trash", "Trash", "User", || {
        let mut v = Vec::new();
        v.extend(dir_item(ctx, "user.trash", "Trash", ctx.h(".local/share/Trash")));
        // Trash folders on other mounts: <mount>/.Trash-<uid>.
        let uid = unsafe { libc::getuid() };
        for m in ctx.mounts {
            let p = PathBuf::from(&m.mount_point).join(format!(".Trash-{uid}"));
            v.extend(dir_item(ctx, "user.trash", &format!("Trash on {}", m.mount_point), p));
        }
        Ok(v)
    })
}

pub fn caches(ctx: &Ctx) -> ProbeReport {
    report("user_caches", "Thumbnails and browser caches", "User", || {
        let mut v = Vec::new();
        v.extend(dir_item(ctx, "user.thumbnails", "Thumbnail cache", ctx.h(".cache/thumbnails")));
        for (name, rel) in BROWSER_CACHES {
            v.extend(dir_item(ctx, "user.browser_cache", &format!("{name} cache"), ctx.h(rel)));
        }
        v.sort_by(|a, b| b.size.cmp(&a.size));
        Ok(v)
    })
}

pub fn vms(ctx: &Ctx) -> ProbeReport {
    report("vms", "VM images", "User", || {
        let mut v = Vec::new();
        for (name, rel) in HOME_VMS {
            v.extend(dir_item(ctx, "user.vm", name, ctx.h(rel)));
        }
        v.extend(dir_item(ctx, "user.vm", "libvirt (system)", PathBuf::from("/var/lib/libvirt/images")));
        v.extend(dir_item(ctx, "user.vm", "Multipass (system)", PathBuf::from("/var/snap/multipass/common/data/multipassd")));
        Ok(v)
    })
}

pub fn k8s(ctx: &Ctx) -> ProbeReport {
    report("k8s", "Local Kubernetes", "User", || {
        let mut v = Vec::new();
        v.extend(dir_item(ctx, "user.k8s.minikube", "minikube", ctx.h(".minikube")));
        v.extend(dir_item(ctx, "user.k8s.k3s", "k3s images and data", PathBuf::from("/var/lib/rancher/k3s")));
        v.extend(dir_item(ctx, "user.k8s.kube_cache", "kubectl cache", ctx.h(".kube/cache")));
        // kind nodes are Docker containers; their size shows up in the Docker probe.
        Ok(v)
    })
}

pub fn large_files(ctx: &Ctx) -> ProbeReport {
    report("large_files", "Large files", "User", || {
        // Active swap files are reported as hidden space, not as large files.
        let swaps: Vec<String> = std::fs::read_to_string("/proc/swaps")
            .unwrap_or_default()
            .lines()
            .skip(1)
            .filter_map(|l| l.split_whitespace().next().map(|p| p.replace("\\040", " ")))
            .collect();
        let mut v = Vec::new();
        for w in ctx.walks {
            for f in &w.top_files {
                if f.size < ctx.large_file_bytes {
                    break;
                }
                if swaps.contains(&f.path) {
                    continue;
                }
                let mut i = item("user.large_file", "Large file", Some(f.path.clone()), f.size);
                i.mtime = Some(f.mtime);
                i.atime = Some(f.atime);
                i.meta.insert("apparent".into(), f.apparent.into());
                v.push(i);
            }
        }
        v.sort_by(|a, b| b.size.cmp(&a.size));
        Ok(v)
    })
}

pub fn old_downloads(ctx: &Ctx) -> ProbeReport {
    report("old_downloads", "Old downloads", "User", || {
        let Some(o) = ctx.walks.iter().find_map(|w| w.old_files.as_ref()) else {
            return Err(ProbeStatus::Skipped("Downloads folder was not part of the scan".into()));
        };
        if o.count == 0 {
            return Ok(vec![]);
        }
        let mut i = item(
            "user.old_downloads",
            format!("{} files older than {} days", o.count, o.older_than_days),
            Some(o.dir.clone()),
            o.bytes,
        );
        i.meta.insert("count".into(), o.count.into());
        i.meta.insert("days".into(), o.older_than_days.into());
        i.meta.insert(
            "largest".into(),
            serde_json::to_value(o.largest.iter().take(10).collect::<Vec<_>>()).unwrap_or_default(),
        );
        Ok(vec![i])
    })
}
