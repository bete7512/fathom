//! Windows system space: update downloads, temp folders, a previous Windows
//! installation. Compiled everywhere, run only on Windows.

use super::{item, report, Ctx};
use crate::model::*;
use crate::util::path_str;
use std::path::PathBuf;

/// Folders outside the home folder, relative to the system drive.
pub const SYSTEM_DIRS: &[(&str, &str, &str)] = &[
    ("system.win.update_cache", "Windows Update downloads", "Windows/SoftwareDistribution/Download"),
    ("system.win.temp", "Windows temp folder", "Windows/Temp"),
    ("system.win.old", "Previous Windows installation", "Windows.old"),
];

pub fn system_drive() -> String {
    let d = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    format!("{}/", d.trim_end_matches(['/', '\\']))
}

pub fn watch() -> Vec<PathBuf> {
    let root = system_drive();
    SYSTEM_DIRS.iter().map(|(_, _, rel)| PathBuf::from(format!("{root}{rel}"))).collect()
}

pub fn system(ctx: &Ctx) -> ProbeReport {
    report("windows", "Windows system files", "System", || {
        let root = system_drive();
        let mut v = Vec::new();
        for (kind, label, rel) in SYSTEM_DIRS {
            let p = PathBuf::from(format!("{root}{rel}"));
            if !p.exists() {
                continue;
            }
            let Some(s) = ctx.size(&p) else { continue };
            if s.size == 0 {
                continue;
            }
            let mut i = item(kind, *label, Some(path_str(&p)), s.size);
            i.mtime = Some(s.mtime_max).filter(|t| *t > 0);
            i.meta.insert("files".into(), s.files.into());
            v.push(i);
        }
        let temp = ctx.h("AppData/Local/Temp");
        if let Some(s) = temp.exists().then(|| ctx.size(&temp)).flatten().filter(|s| s.size > 0) {
            let mut i = item("user.temp", "Your temp folder", Some(path_str(&temp)), s.size);
            i.mtime = Some(s.mtime_max).filter(|t| *t > 0);
            i.meta.insert("files".into(), s.files.into());
            v.push(i);
        }
        Ok(v)
    })
}
