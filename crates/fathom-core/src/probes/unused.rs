//! Things nobody has used for a long time: big files, projects, duplicates,
//! installers that did their job, and apps.
//!
//! No single timestamp can be trusted, so the newest of several counts. When a
//! person last opened something is private: it decides what is listed, but the
//! AI summary leaves this whole group out.

use super::{item, report, Ctx};
use crate::model::*;
use crate::util::{now_unix, path_str, run, CmdOut};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

const DAY: i64 = 86_400;
const MB: u64 = 1 << 20;

/// Under the home folder, and not inside a hidden folder: something a person put there.
fn personal(home: &str, path: &str) -> bool {
    let Some(rest) = path.strip_prefix(home).and_then(|r| r.strip_prefix('/')) else { return false };
    let app_data = ["snap/", "Library/", "AppData/", "Applications/"].iter().any(|d| rest.starts_with(d));
    !app_data && !rest.split('/').any(|c| c.starts_with('.') || c.ends_with(".app") || c.ends_with(".photoslibrary"))
}

/// Inside a folder that is rebuilt or downloaded by tools, or belongs to a VM.
fn in_generated(ctx: &Ctx, path: &str) -> bool {
    ctx.walks.iter().flat_map(|w| &w.artifacts).any(|a| path.starts_with(&a.path) && path.as_bytes().get(a.path.len()) == Some(&b'/'))
        || path.contains("/VirtualBox VMs/")
}

// ------------------------------------------------------------- stale files

pub fn stale_files(ctx: &Ctx) -> ProbeReport {
    report("unused_files", "Files not used for a long time", "Unused", || {
        let home = path_str(&ctx.home);
        let cutoff = now_unix() - ctx.unused_days * DAY;
        let silent = no_access_times();
        let mut found: Vec<&FileRecord> = ctx
            .walks
            .iter()
            .flat_map(|w| &w.top_files)
            .filter(|f| f.size >= 100 * MB && f.mtime.max(f.atime) < cutoff && personal(&home, &f.path) && !in_generated(ctx, &f.path))
            .collect();
        found.sort_by_key(|f| std::cmp::Reverse(f.size));
        found.truncate(200);
        let paths: Vec<&str> = found.iter().map(|f| f.path.as_str()).collect();
        let opened = last_opened(&ctx.home, &paths);
        Ok(found
            .into_iter()
            .filter(|f| opened.get(&f.path).is_none_or(|t| *t < cutoff))
            .map(|f| {
                let what = file_kind(&f.path);
                let mut i = item("unused.file", what.1, Some(f.path.clone()), f.size);
                i.mtime = Some(f.mtime);
                i.atime = Some(f.atime);
                i.meta.insert("what".into(), what.0.into());
                let records = !cfg!(windows) && silent.iter().filter(|(m, _)| crate::util::is_under(&f.path, m)).max_by_key(|(m, _)| m.len()).is_none_or(|(_, no)| !no);
                i.meta.insert("access_recorded".into(), records.into());
                i.meta.insert("days".into(), ((now_unix() - f.mtime.max(f.atime)) / DAY).into());
                i
            })
            .collect())
    })
}

/// Every mount point, and whether it does not record when files are read (Linux).
fn no_access_times() -> Vec<(String, bool)> {
    parse_noatime(&std::fs::read_to_string("/proc/self/mounts").unwrap_or_default())
}

fn parse_noatime(s: &str) -> Vec<(String, bool)> {
    s.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            Some((f.get(1)?.replace("\\040", " "), f.get(3)?.split(',').any(|o| o == "noatime")))
        })
        .collect()
}

/// (id, name) for a file by its extension.
fn file_kind(path: &str) -> (&'static str, &'static str) {
    let ext = path.rsplit('/').next().and_then(|n| n.rsplit_once('.')).map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "iso" | "img" | "dmg" => ("image", "Disk image"),
        "vdi" | "vmdk" | "qcow2" | "vhd" | "vhdx" | "ova" => ("vm", "Virtual machine disk"),
        "deb" | "rpm" | "pkg" | "msi" | "exe" | "appimage" | "apk" | "ipa" => ("installer", "Installer"),
        "zip" | "tar" | "gz" | "tgz" | "xz" | "bz2" | "zst" | "7z" | "rar" => ("archive", "Archive"),
        "mp4" | "mkv" | "mov" | "avi" | "webm" | "m4v" | "wmv" => ("video", "Video"),
        "gguf" | "safetensors" | "pt" | "pth" | "onnx" | "ckpt" => ("model", "AI model"),
        "csv" | "parquet" | "jsonl" | "json" | "sql" | "dump" | "bak" | "db" | "sqlite" | "h5" | "hdf5" => ("data", "Data file"),
        _ => ("other", "Large file"),
    }
}

/// When a person last opened each file, where the desktop remembers it.
fn last_opened(home: &Path, paths: &[&str]) -> HashMap<String, i64> {
    if cfg!(target_os = "linux") {
        return std::fs::read_to_string(home.join(".local/share/recently-used.xbel")).map(|s| parse_xbel(&s)).unwrap_or_default();
    }
    if cfg!(target_os = "macos") {
        return paths.iter().take(100).filter_map(|p| Some((p.to_string(), spotlight_last_used(p)?))).collect();
    }
    // Windows keeps a shortcut "name.ext.lnk" in Recent for each opened document.
    let recent = home.join("AppData/Roaming/Microsoft/Windows/Recent");
    paths
        .iter()
        .filter_map(|p| {
            let name = p.rsplit('/').next()?;
            Some((p.to_string(), crate::util::file_mtime(&recent.join(format!("{name}.lnk")))?))
        })
        .collect()
}

fn parse_xbel(s: &str) -> HashMap<String, i64> {
    let attr = |tag: &str, k: &str| {
        let i = tag.find(&format!(" {k}=\""))? + k.len() + 3;
        Some(tag[i..].split('"').next()?.to_string())
    };
    let when = |t: String| chrono::DateTime::parse_from_rfc3339(&t).ok().map(|d| d.timestamp());
    let mut m = HashMap::new();
    for tag in s.split("<bookmark ").skip(1) {
        let tag = format!(" {}", tag.split('>').next().unwrap_or(""));
        let Some(path) = attr(&tag, "href").and_then(|h| h.strip_prefix("file://").map(|p| percent_decode(&p.replace("&amp;", "&").replace("&apos;", "'")))) else { continue };
        let t = attr(&tag, "visited").and_then(when).max(attr(&tag, "modified").and_then(when));
        if let Some(t) = t {
            m.insert(path, t);
        }
    }
    m
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%').then(|| b.get(i + 1..i + 3)).flatten().and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        match hex {
            Some(h) => {
                out.push(h);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// macOS Spotlight's "last opened" date.
fn spotlight_last_used(path: &str) -> Option<i64> {
    let CmdOut::Ok(s) = run("mdls", &["-raw", "-name", "kMDItemLastUsedDate", path], Duration::from_secs(5)) else { return None };
    chrono::DateTime::parse_from_str(s.trim(), "%Y-%m-%d %H:%M:%S %z").ok().map(|d| d.timestamp())
}

// ---------------------------------------------------------------- projects

/// Last commit, checkout or edit of a git project. Edits are seen at the top
/// level, where most tools leave a trace.
pub fn project_activity(dir: &Path) -> Option<i64> {
    let git = dir.join(".git");
    let marks = ["logs/HEAD", "index", "HEAD"].iter().filter_map(|f| crate::util::file_mtime(&git.join(f)));
    let top = std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| {
        let n = e.file_name();
        let skip = matches!(n.to_str(), Some(".git" | "node_modules" | "target" | ".venv" | "venv"));
        if skip { None } else { crate::util::file_mtime(&e.path()) }
    });
    marks.chain(top).max()
}

/// Git projects found by the walk, outermost only (no submodules or vendored copies).
fn projects<'a>(ctx: &'a Ctx) -> Vec<&'a str> {
    let home = path_str(&ctx.home);
    let mut all: Vec<&str> = ctx.walks.iter().flat_map(|w| &w.projects).map(String::as_str).filter(|p| personal(&home, p)).collect();
    all.sort();
    let mut out: Vec<&'a str> = Vec::new();
    for p in all {
        if out.last().is_none_or(|l| !crate::util::is_under(p, l)) {
            out.push(p);
        }
    }
    out
}

pub fn stale_projects(ctx: &Ctx) -> ProbeReport {
    report("unused_projects", "Projects not touched for a long time", "Unused", || {
        let cutoff = now_unix() - ctx.unused_days * DAY;
        let sizes: HashMap<&str, u64> = ctx.walks.iter().flat_map(|w| &w.dirs_kept).map(|d| (d.path.as_str(), d.size)).collect();
        let mut v = Vec::new();
        for p in projects(ctx) {
            let Some(total) = sizes.get(p) else { continue };
            let rebuildable: u64 = ctx.walks.iter().flat_map(|w| &w.artifacts).filter(|a| crate::util::is_under(&a.path, p)).map(|a| a.size).sum();
            let own = total.saturating_sub(rebuildable);
            if own < 50 * MB {
                continue;
            }
            let Some(last) = project_activity(Path::new(p)).filter(|t| *t < cutoff) else { continue };
            let remote = std::fs::read_to_string(Path::new(p).join(".git/config")).is_ok_and(|c| c.contains("[remote "));
            let mut i = item("unused.project", "Project", Some(p.to_string()), own);
            i.mtime = Some(last);
            i.meta.insert("rebuildable".into(), rebuildable.into());
            i.meta.insert("remote".into(), remote.into());
            v.push(i);
        }
        v.sort_by_key(|i| std::cmp::Reverse(i.size));
        Ok(v)
    })
}

// -------------------------------------------------------------- duplicates

/// Files of at least this size are compared.
const DUP_MIN: u64 = 10 * MB;

pub fn duplicates(ctx: &Ctx) -> ProbeReport {
    report("duplicates", "Duplicate files", "Unused", || {
        if !ctx.find_duplicates {
            return Err(ProbeStatus::Skipped("Turned off. Turn on \"Look for duplicate files\" in Settings".into()));
        }
        let home = path_str(&ctx.home);
        let mut files = Vec::new();
        collect(&ctx.home, &home, ctx, &mut files);
        let groups = same_content(files, ctx.cancel);
        let mut v: Vec<ProbeItem> = groups
            .into_iter()
            .map(|(size, mut paths)| {
                // Suggest keeping the one that looks most like the original: outside
                // Downloads, then the shortest path.
                paths.sort_by_key(|p| (p.contains("/Downloads/"), p.len(), p.clone()));
                let keep = paths.remove(0);
                let mut i = item("unused.duplicate", format!("{} copies", paths.len() + 1), Some(paths[0].clone()), size * paths.len() as u64);
                i.mtime = crate::util::file_mtime(Path::new(&paths[0]));
                i.meta.insert("keep".into(), keep.into());
                i.meta.insert("copies".into(), paths.into());
                i
            })
            .collect();
        v.sort_by_key(|i| std::cmp::Reverse(i.size));
        v.truncate(200);
        Ok(v)
    })
}

struct Candidate {
    path: PathBuf,
    len: u64,
    disk: u64,
    id: (u64, u64),
}

fn cancelled(c: Option<&AtomicBool>) -> bool {
    c.is_some_and(|c| c.load(Relaxed))
}

fn collect(dir: &Path, home: &str, ctx: &Ctx, out: &mut Vec<Candidate>) {
    if cancelled(ctx.cancel) {
        return;
    }
    let here = crate::platform::dev_of(dir);
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let Ok(m) = e.metadata() else { continue };
        let path = e.path();
        let s = path_str(&path);
        if m.is_dir() {
            let name = e.file_name();
            let generated = matches!(name.to_str(), Some("node_modules" | "target" | "venv" | "__pycache__"));
            if !generated && personal(home, &s) && !in_generated(ctx, &format!("{s}/")) && crate::platform::dev_of(&path) == here {
                collect(&path, home, ctx, out);
            }
        } else if m.is_file() && m.len() >= DUP_MIN && personal(home, &s) && !crate::platform::online_only(&m) {
            let st = crate::platform::stat(&m);
            out.push(Candidate { path, len: m.len(), disk: st.disk, id: (st.dev, st.ino) });
        }
    }
}

/// Groups of files with identical content: same size, then same ends, then same hash.
fn same_content(files: Vec<Candidate>, cancel: Option<&AtomicBool>) -> Vec<(u64, Vec<String>)> {
    use rayon::prelude::*;
    let mut by_len: BTreeMap<u64, Vec<Candidate>> = BTreeMap::new();
    for f in files {
        let g = by_len.entry(f.len).or_default();
        // Two names for one file take space once. Windows reports no id (0, 0).
        if f.id == (0, 0) || !g.iter().any(|o| o.id == f.id) {
            g.push(f);
        }
    }
    let split = |g: Vec<Candidate>, whole: bool| -> Vec<Vec<Candidate>> {
        let hashed: Vec<(Option<[u8; 32]>, Candidate)> = g.into_par_iter().map(|f| (digest(&f.path, f.len, whole, cancel), f)).collect();
        let mut m: HashMap<[u8; 32], Vec<Candidate>> = HashMap::new();
        for (h, f) in hashed {
            if let Some(h) = h {
                m.entry(h).or_default().push(f);
            }
        }
        m.into_values().filter(|g| g.len() > 1).collect()
    };
    by_len
        .into_values()
        .filter(|g| g.len() > 1)
        .flat_map(|g| split(g, false))
        .flat_map(|g| split(g, true))
        .map(|g| (g[0].disk, g.iter().map(|f| path_str(&f.path)).collect()))
        .collect()
}

/// SHA-256 of the whole file, or of its first and last 64 KB.
fn digest(path: &Path, len: u64, whole: bool, cancel: Option<&AtomicBool>) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; if whole { 1 << 20 } else { 64 << 10 }];
    if whole {
        loop {
            if cancelled(cancel) {
                return None;
            }
            match f.read(&mut buf).ok()? {
                0 => break,
                n => h.update(&buf[..n]),
            }
        }
    } else {
        f.read_exact(&mut buf).ok()?;
        h.update(&buf);
        f.seek(SeekFrom::Start(len.saturating_sub(buf.len() as u64))).ok()?;
        f.read_exact(&mut buf).ok()?;
        h.update(&buf);
    }
    Some(h.finalize().into())
}

// -------------------------------------------------------------- installers

pub fn installers(ctx: &Ctx) -> ProbeReport {
    report("installers", "Leftover installers", "Unused", || {
        let dir = dirs::download_dir().unwrap_or_else(|| ctx.h("Downloads"));
        let apps = if cfg!(target_os = "macos") { mac_apps() } else { Vec::new() };
        let mut v = Vec::new();
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let Ok(m) = e.metadata() else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            if !m.is_file() || !is_installer(&name) {
                continue;
            }
            let path = path_str(&e.path());
            let mut i = item("unused.installer", name.clone(), Some(path.clone()), crate::platform::disk_size(&m));
            i.mtime = Some(crate::platform::mtime(&m));
            let installed = if name.ends_with(".deb") {
                deb_installed(&path)
            } else if cfg!(target_os = "macos") {
                apps.iter().find(|a| same_app(&name, a)).cloned()
            } else {
                None
            };
            if let Some(a) = installed {
                i.meta.insert("installed".into(), a.into());
            }
            v.push(i);
        }
        v.sort_by_key(|i| std::cmp::Reverse(i.size));
        Ok(v)
    })
}

fn is_installer(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if cfg!(target_os = "linux") {
        // An AppImage is the app itself, not its installer.
        n.ends_with(".deb") || n.ends_with(".rpm")
    } else if cfg!(target_os = "macos") {
        n.ends_with(".dmg") || n.ends_with(".pkg")
    } else {
        n.ends_with(".msi") || (n.ends_with(".exe") && (n.contains("setup") || n.contains("install")))
    }
}

/// "package version" if this .deb, or a newer version of it, is installed.
fn deb_installed(path: &str) -> Option<String> {
    let t = Duration::from_secs(10);
    let CmdOut::Ok(pkg) = run("dpkg-deb", &["--field", path, "Package"], t) else { return None };
    let pkg = pkg.trim();
    if pkg.is_empty() || pkg.starts_with('-') {
        return None;
    }
    let CmdOut::Ok(s) = run("dpkg-query", &["-W", "-f=${db:Status-Status} ${Version}", pkg], t) else { return None };
    s.strip_prefix("installed ").map(|v| format!("{pkg} {v}"))
}

fn mac_apps() -> Vec<String> {
    std::fs::read_dir("/Applications")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.strip_suffix(".app").map(str::to_string))
        .collect()
}

/// "Slack-4.39.dmg" installs "Slack". Short names are too easy to match by accident.
fn same_app(file: &str, app: &str) -> bool {
    let norm = |s: &str| s.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase();
    let (f, a) = (norm(file), norm(app));
    a.len() >= 4 && f.starts_with(&a)
}

// -------------------------------------------------------------------- apps

pub fn unused_apps(ctx: &Ctx) -> ProbeReport {
    report("unused_apps", "Apps not opened for a long time", "Unused", || {
        let cutoff = now_unix() - ctx.unused_days * DAY;
        let mut v = if cfg!(target_os = "linux") {
            let state = std::fs::read_to_string(ctx.h(".local/share/gnome-shell/application_state"))
                .map_err(|_| ProbeStatus::Skipped("This desktop does not record when apps were last opened".into()))?;
            parse_app_state(&state)
                .into_iter()
                .filter(|(_, seen)| *seen > 0 && *seen < cutoff)
                .filter_map(|(id, seen)| linux_app(&id, seen))
                .collect::<Vec<_>>()
        } else if cfg!(target_os = "macos") {
            mac_apps()
                .into_iter()
                .filter_map(|a| {
                    let path = format!("/Applications/{a}.app");
                    let seen = spotlight_last_used(&path).filter(|t| *t < cutoff)?;
                    let size = ctx.size(Path::new(&path))?.size;
                    let mut i = item("unused.app", a, Some(path), size);
                    i.atime = Some(seen);
                    Some(i)
                })
                .collect()
        } else {
            return Err(ProbeStatus::Skipped("Windows does not let programs read when apps were last opened without administrator rights".into()));
        };
        v.retain(|i| i.size >= 100 * MB);
        v.sort_by_key(|i| std::cmp::Reverse(i.size));
        Ok(v)
    })
}

/// GNOME's own record of app use: (desktop file id, last seen).
fn parse_app_state(s: &str) -> Vec<(String, i64)> {
    s.split("<application ")
        .skip(1)
        .filter_map(|t| {
            let val = |k: &str| t.split(&format!("{k}=\"")).nth(1)?.split('"').next();
            Some((val("id")?.strip_suffix(".desktop")?.to_string(), val("last-seen")?.parse().ok()?))
        })
        .collect()
}

/// Size and removal command for an installed app, or None if it is gone already.
fn linux_app(id: &str, seen: i64) -> Option<ProbeItem> {
    let t = Duration::from_secs(10);
    let (size, label, path, command) = if let Some((snap, _)) = id.split_once('_').filter(|(s, _)| Path::new("/snap").join(s).join("current").exists()) {
        let rev = std::fs::read_link(format!("/snap/{snap}/current")).ok()?;
        let file = format!("/var/lib/snapd/snaps/{snap}_{}.snap", rev.to_string_lossy());
        (std::fs::metadata(file).ok()?.len(), snap.to_string(), format!("/snap/{snap}"), format!("sudo snap remove {snap}"))
    } else {
        let desktop = format!("/usr/share/applications/{id}.desktop");
        if !Path::new(&desktop).exists() {
            return None;
        }
        let CmdOut::Ok(owner) = run("dpkg-query", &["-S", &desktop], t) else { return None };
        let pkg = owner.split(':').next()?.trim().to_string();
        let CmdOut::Ok(kb) = run("dpkg-query", &["-W", "-f=${Installed-Size}", &pkg], t) else { return None };
        (kb.trim().parse::<u64>().ok()? * 1024, pkg.clone(), desktop, format!("sudo apt remove {pkg}   # read the list of packages it removes before saying yes"))
    };
    let mut i = item("unused.app", label, Some(path), size);
    i.atime = Some(seen);
    i.meta.insert("command".into(), command.into());
    Some(i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personal_files_only() {
        assert!(personal("/home/a", "/home/a/Videos/x.mkv"));
        assert!(!personal("/home/a", "/home/a/.cache/x"));
        assert!(!personal("/home/a", "/home/a/work/.git/objects/x"));
        assert!(!personal("/home/a", "/home/ab/x"));
        assert!(!personal("/home/a", "/usr/lib/x"));
    }

    #[test]
    fn access_times() {
        let m = parse_noatime("/dev/a / ext4 rw,relatime 0 0\n/dev/b /mnt/my\\040disk btrfs rw,noatime,ssd 0 0\n");
        assert_eq!(m, [("/".to_string(), false), ("/mnt/my disk".to_string(), true)]);
    }

    #[test]
    fn desktop_records() {
        let x = parse_xbel(r#"<xbel><bookmark href="file:///home/a/My%20Film%20%C3%A9.mkv" added="2020-01-01T00:00:00Z" modified="2024-01-01T00:00:00Z" visited="2025-01-01T00:00:00.5Z"><info></info></bookmark></xbel>"#);
        assert_eq!(x.get("/home/a/My Film é.mkv"), Some(&1735689600));
        let s = parse_app_state(r#"<application id="gimp.desktop" score="1" last-seen="1700000000"/> <application id="x" score="1"/>"#);
        assert_eq!(s, [("gimp".to_string(), 1700000000)]);
        assert!(same_app("Slack-4.39.90-macOS.dmg", "Slack") && !same_app("Slack.dmg", "Zoom") && !same_app("vlc.dmg", "VLC"));
    }

    #[test]
    fn finds_duplicates() {
        let d = tempfile::tempdir().unwrap();
        let write = |n: &str, f: &dyn Fn(usize) -> u8| {
            let data: Vec<u8> = (0..300_000).map(f).collect();
            std::fs::write(d.path().join(n), data).unwrap();
        };
        write("a", &|i| i as u8);
        write("b", &|i| i as u8);
        // Same size and same ends, different middle.
        write("c", &|i| if i == 150_000 { 7 } else { i as u8 });
        write("d", &|i| (i / 3) as u8);
        #[cfg(unix)]
        std::fs::hard_link(d.path().join("a"), d.path().join("a2")).unwrap();
        let files = std::fs::read_dir(d.path())
            .unwrap()
            .flatten()
            .map(|e| {
                let m = e.metadata().unwrap();
                let s = crate::platform::stat(&m);
                Candidate { path: e.path(), len: m.len(), disk: s.disk, id: (s.dev, s.ino) }
            })
            .collect();
        let g = same_content(files, None);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].1.len(), 2, "a hardlink is not a copy: {g:?}");
        assert!(g[0].1.iter().any(|p| p.ends_with("/b")));
    }

    #[test]
    fn project_dates() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join(".git/logs")).unwrap();
        std::fs::write(d.path().join(".git/HEAD"), "x").unwrap();
        assert!(project_activity(d.path()).unwrap() > now_unix() - 60);
    }
}
