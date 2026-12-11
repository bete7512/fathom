//! User space: Trash, thumbnails and browser caches, VM images, local Kubernetes,
//! large files and old downloads.

use super::{item, report, Ctx};
use crate::model::*;
use crate::util::path_str;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
mod paths {
    pub const BROWSER_CACHES: &[(&str, &str)] = &[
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
    pub const HOME_VMS: &[(&str, &str)] = &[
        ("libvirt (user)", ".local/share/libvirt/images"),
        ("GNOME Boxes", ".local/share/gnome-boxes/images"),
        ("VirtualBox", "VirtualBox VMs"),
        ("Vagrant boxes", ".vagrant.d/boxes"),
        ("Multipass", "snap/multipass/common/data/multipassd"),
    ];
    pub const SYSTEM_VMS: &[(&str, &str)] =
        &[("libvirt (system)", "/var/lib/libvirt/images"), ("Multipass (system)", "/var/snap/multipass/common/data/multipassd")];
    pub const TRASH: &str = ".local/share/Trash";
    pub const THUMBNAILS: Option<&str> = Some(".cache/thumbnails");
    pub const K3S: Option<&str> = Some("/var/lib/rancher/k3s");
    pub const MOBILE_BACKUPS: &[&str] = &[];
}

#[cfg(target_os = "macos")]
mod paths {
    pub const BROWSER_CACHES: &[(&str, &str)] = &[
        ("Safari", "Library/Caches/com.apple.Safari"),
        ("Chrome", "Library/Caches/Google/Chrome"),
        ("Firefox", "Library/Caches/Firefox"),
        ("Brave", "Library/Caches/BraveSoftware"),
        ("Edge", "Library/Caches/Microsoft Edge"),
        ("Arc", "Library/Caches/Arc"),
        ("Opera", "Library/Caches/com.operasoftware.Opera"),
    ];
    pub const HOME_VMS: &[(&str, &str)] = &[
        ("Parallels", "Parallels"),
        ("VMware Fusion", "Virtual Machines.localized"),
        ("UTM", "Library/Containers/com.utmapp.UTM/Data/Documents"),
        ("VirtualBox", "VirtualBox VMs"),
        ("Vagrant boxes", ".vagrant.d/boxes"),
    ];
    pub const SYSTEM_VMS: &[(&str, &str)] = &[];
    pub const TRASH: &str = ".Trash";
    pub const THUMBNAILS: Option<&str> = None;
    pub const K3S: Option<&str> = None;
    pub const MOBILE_BACKUPS: &[&str] = &["Library/Application Support/MobileSync/Backup"];
}

#[cfg(windows)]
mod paths {
    pub const BROWSER_CACHES: &[(&str, &str)] = &[
        ("Chrome", "AppData/Local/Google/Chrome/User Data/Default/Cache"),
        ("Edge", "AppData/Local/Microsoft/Edge/User Data/Default/Cache"),
        ("Brave", "AppData/Local/BraveSoftware/Brave-Browser/User Data/Default/Cache"),
        ("Firefox", "AppData/Local/Mozilla/Firefox/Profiles"),
        ("Opera", "AppData/Local/Opera Software"),
    ];
    pub const HOME_VMS: &[(&str, &str)] = &[("VirtualBox", "VirtualBox VMs"), ("Vagrant boxes", ".vagrant.d/boxes")];
    pub const SYSTEM_VMS: &[(&str, &str)] = &[("Hyper-V", "C:/ProgramData/Microsoft/Windows/Virtual Hard Disks")];
    pub const TRASH: &str = "";
    pub const THUMBNAILS: Option<&str> = Some("AppData/Local/Microsoft/Windows/Explorer");
    pub const K3S: Option<&str> = None;
    pub const MOBILE_BACKUPS: &[&str] = &["AppData/Roaming/Apple Computer/MobileSync/Backup", "Apple/MobileSync/Backup"];
}

use paths::*;

/// Absolute paths outside the home folder that the walker should total.
pub fn system_watch() -> Vec<&'static str> {
    let mut v: Vec<&str> = SYSTEM_VMS.iter().map(|x| x.1).collect();
    v.extend(K3S);
    v
}

pub fn home_watch() -> Vec<&'static str> {
    let mut v = vec![".minikube", ".kube/cache", "Downloads"];
    v.extend(Some(TRASH).filter(|t| !t.is_empty()));
    v.extend(THUMBNAILS);
    v.extend(BROWSER_CACHES.iter().map(|b| b.1));
    v.extend(HOME_VMS.iter().map(|b| b.1));
    v.extend(MOBILE_BACKUPS.iter().copied());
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
        if !TRASH.is_empty() {
            v.extend(dir_item(ctx, "user.trash", "Trash", ctx.h(TRASH)));
        }
        // Trash folders on other mounts: <mount>/.Trash-<uid> (Linux),
        // <volume>/.Trashes/<uid> (macOS), <drive>/$Recycle.Bin (Windows).
        for m in ctx.mounts {
            let p = match crate::platform::uid() {
                Some(uid) if cfg!(target_os = "macos") => PathBuf::from(&m.mount_point).join(format!(".Trashes/{uid}")),
                Some(uid) => PathBuf::from(&m.mount_point).join(format!(".Trash-{uid}")),
                None => PathBuf::from(&m.mount_point).join("$Recycle.Bin"),
            };
            v.extend(dir_item(ctx, "user.trash", &format!("Trash on {}", m.mount_point), p));
        }
        Ok(v)
    })
}

pub fn caches(ctx: &Ctx) -> ProbeReport {
    report("user_caches", "Thumbnails and browser caches", "User", || {
        let mut v = Vec::new();
        if let Some(t) = THUMBNAILS {
            v.extend(dir_item(ctx, "user.thumbnails", "Thumbnail cache", ctx.h(t)));
        }
        for (name, rel) in BROWSER_CACHES {
            v.extend(dir_item(ctx, "user.browser_cache", &format!("{name} cache"), ctx.h(rel)));
        }
        v.sort_by_key(|x| std::cmp::Reverse(x.size));
        Ok(v)
    })
}

pub fn vms(ctx: &Ctx) -> ProbeReport {
    report("vms", "VM images", "User", || {
        let mut v = Vec::new();
        for (name, rel) in HOME_VMS {
            v.extend(dir_item(ctx, "user.vm", name, ctx.h(rel)));
        }
        for (name, p) in SYSTEM_VMS {
            v.extend(dir_item(ctx, "user.vm", name, PathBuf::from(p)));
        }
        Ok(v)
    })
}

pub fn k8s(ctx: &Ctx) -> ProbeReport {
    report("k8s", "Local Kubernetes", "User", || {
        let mut v = Vec::new();
        v.extend(dir_item(ctx, "user.k8s.minikube", "minikube", ctx.h(".minikube")));
        if let Some(p) = K3S {
            v.extend(dir_item(ctx, "user.k8s.k3s", "k3s images and data", PathBuf::from(p)));
        }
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
                if swaps.contains(&f.path) || is_windows_system_file(&f.path) {
                    continue;
                }
                let mut i = item("user.large_file", "Large file", Some(f.path.clone()), f.size);
                i.mtime = Some(f.mtime);
                i.atime = Some(f.atime);
                i.meta.insert("apparent".into(), f.apparent.into());
                v.push(i);
            }
        }
        v.sort_by_key(|x| std::cmp::Reverse(x.size));
        Ok(v)
    })
}

/// pagefile.sys, swapfile.sys and hiberfil.sys are reported as hidden space.
fn is_windows_system_file(p: &str) -> bool {
    cfg!(windows)
        && p.len() == 15
        && ["pagefile.sys", "swapfile.sys", "hiberfil.sys"].iter().any(|n| p[3..].eq_ignore_ascii_case(n))
}

/// iPhone and iPad backups made by Finder or iTunes.
pub fn mobile_backups(ctx: &Ctx) -> ProbeReport {
    report("mobile_backups", "Device backups", "User", || {
        let mut v = Vec::new();
        for rel in MOBILE_BACKUPS {
            v.extend(dir_item(ctx, "user.ios_backup", "iPhone/iPad backups", ctx.h(rel)));
        }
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
