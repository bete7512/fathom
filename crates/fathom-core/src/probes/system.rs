//! System-level probes: APT, kernels, snaps, Flatpak, journald, logs, crash dumps.

use super::{item, report, Ctx};
use crate::model::*;
use crate::util::{parse_size, path_str, run, CmdOut};
use regex::Regex;
use std::collections::{BTreeMap, HashSet};
use crate::platform::{disk_size, mtime as mtime_of};
use std::path::Path;
use std::time::Duration;

/// Linux system folders the walker totals (and the root helper sizes).
pub const SYSTEM_DIRS: &[&str] = &["/var/cache/apt", "/var/log/journal", "/var/crash", "/var/lib/systemd/coredump"];

/// Where each OS keeps crash reports and core dumps.
fn crash_dirs(ctx: &Ctx) -> Vec<String> {
    if cfg!(target_os = "macos") {
        vec![path_str(&ctx.h("Library/Logs/DiagnosticReports")), "/Library/Logs/DiagnosticReports".into()]
    } else if cfg!(windows) {
        let root = super::windows::system_drive();
        vec![format!("{root}Windows/Minidump"), path_str(&ctx.h("AppData/Local/CrashDumps"))]
    } else {
        vec!["/var/crash".into(), "/var/lib/systemd/coredump".into()]
    }
}

const T: Duration = Duration::from_secs(20);

fn not_installed(what: &str) -> ProbeStatus {
    ProbeStatus::Skipped(format!("{what} is not installed"))
}

pub fn apt(ctx: &Ctx) -> ProbeReport {
    report("apt", "APT cache", "System", || {
        let dir = Path::new("/var/cache/apt");
        if !dir.exists() {
            return Err(ProbeStatus::Skipped("no /var/cache/apt (not a Debian/Ubuntu system?)".into()));
        }
        let mut debs = 0u64;
        let mut deb_bytes = 0u64;
        let mut newest = 0i64;
        for sub in ["archives", "archives/partial"] {
            if let Ok(rd) = std::fs::read_dir(dir.join(sub)) {
                for e in rd.flatten() {
                    if e.path().extension().is_some_and(|x| x == "deb") {
                        if let Ok(m) = e.metadata() {
                            debs += 1;
                            deb_bytes += disk_size(&m);
                            newest = newest.max(mtime_of(&m));
                        }
                    }
                }
            }
        }
        let mut v = Vec::new();
        if debs > 0 {
            let mut i = item("system.apt.archives", format!("{debs} downloaded .deb packages"), Some("/var/cache/apt/archives".into()), deb_bytes);
            i.mtime = Some(newest);
            i.meta.insert("count".into(), debs.into());
            v.push(i);
        }
        if let Some(s) = ctx.size(dir) {
            let lists = s.size.saturating_sub(deb_bytes);
            if lists > 0 {
                let mut i = item("system.apt.pkgcache", "APT package index cache", Some("/var/cache/apt".into()), lists);
                i.mtime = Some(s.mtime_max);
                v.push(i);
            }
        }
        Ok(v)
    })
}

fn kernel_version_key(v: &str) -> Vec<u64> {
    v.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect()
}

/// Parse `dpkg-query` lines into installed-size (bytes) per kernel version.
pub fn group_kernel_packages(text: &str) -> BTreeMap<String, (u64, Vec<String>)> {
    let re = Regex::new(
        r"^linux-(?:image|image-unsigned|modules|modules-extra|headers|objects|signatures|tools|cloud-tools|buildinfo|ipu6-modules|modules-ipu6|modules-iwlwifi)-(\d+\.\d+\.\d+-\d+)(?:-[a-z0-9]+)?$",
    )
    .unwrap();
    let mut by: BTreeMap<String, (u64, Vec<String>)> = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split('\t');
        let (Some(pkg), Some(status), Some(size)) = (parts.next(), parts.next(), parts.next()) else { continue };
        if !status.ends_with(" installed") {
            continue;
        }
        let Some(c) = re.captures(pkg) else { continue };
        let e = by.entry(c[1].to_string()).or_default();
        e.0 += size.trim().parse::<u64>().unwrap_or(0) * 1024;
        e.1.push(pkg.to_string());
    }
    by
}

pub fn kernels(_ctx: &Ctx) -> ProbeReport {
    report("kernels", "Old kernels", "System", || {
        let out = match run("dpkg-query", &["-W", "-f=${Package}\t${Status}\t${Installed-Size}\n", "linux-*"], T) {
            CmdOut::Ok(s) => s,
            CmdOut::NotInstalled => return Err(not_installed("dpkg")),
            CmdOut::Failed(e) => return Err(ProbeStatus::Error(e)),
        };
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let running: String = {
            let r = release.trim();
            let parts: Vec<&str> = r.splitn(3, '-').collect();
            if parts.len() >= 2 { format!("{}-{}", parts[0], parts[1]) } else { r.to_string() }
        };
        let by = group_kernel_packages(&out);
        let newest = by.keys().max_by_key(|v| kernel_version_key(v)).cloned();
        let mut v = Vec::new();
        for (ver, (bytes, pkgs)) in by {
            if Some(&ver) == newest.as_ref() || ver == running {
                continue;
            }
            let older_than_running = kernel_version_key(&ver) < kernel_version_key(&running);
            let modules = format!("/lib/modules/{ver}-generic");
            let mtime = crate::util::file_mtime(Path::new(&modules))
                .or_else(|| crate::util::file_mtime(Path::new(&format!("/boot/vmlinuz-{ver}-generic"))));
            let mut i = item("system.kernel.old", format!("Kernel {ver}"), Some(format!("/boot, /lib/modules ({ver})")), bytes);
            i.mtime = mtime;
            i.meta.insert("version".into(), ver.clone().into());
            i.meta.insert("running".into(), running.clone().into());
            i.meta.insert("older_than_running".into(), older_than_running.into());
            i.meta.insert("packages".into(), pkgs.into());
            v.push(i);
        }
        Ok(v)
    })
}

pub fn parse_snap_list(text: &str) -> Vec<(String, String, bool)> {
    let mut v = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let disabled = cols.last().is_some_and(|n| n.split(',').any(|x| x == "disabled"));
        v.push((cols[0].to_string(), cols[2].to_string(), disabled));
    }
    v
}

pub fn snaps(_ctx: &Ctx) -> ProbeReport {
    report("snaps", "Disabled snap revisions", "System", || {
        let out = match run("snap", &["list", "--all"], T) {
            CmdOut::Ok(s) => s,
            CmdOut::NotInstalled => return Err(not_installed("snapd")),
            CmdOut::Failed(e) => return Err(ProbeStatus::Error(e)),
        };
        let mut v = Vec::new();
        for (name, rev, disabled) in parse_snap_list(&out) {
            if !disabled {
                continue;
            }
            let file = format!("/var/lib/snapd/snaps/{name}_{rev}.snap");
            let (size, mtime) = std::fs::metadata(&file).map(|m| (disk_size(&m), Some(mtime_of(&m)))).unwrap_or((0, None));
            let mut i = item("system.snap.disabled", format!("{name} revision {rev} (disabled)"), Some(file), size);
            i.mtime = mtime;
            i.meta.insert("name".into(), name.into());
            i.meta.insert("revision".into(), rev.into());
            v.push(i);
        }
        Ok(v)
    })
}

pub fn flatpak(ctx: &Ctx) -> ProbeReport {
    report("flatpak", "Unused Flatpak runtimes", "System", || {
        let runtimes = match run("flatpak", &["list", "--runtime", "--columns=ref,installation"], T) {
            CmdOut::Ok(s) => s,
            CmdOut::NotInstalled => return Err(not_installed("flatpak")),
            CmdOut::Failed(e) => return Err(ProbeStatus::Error(e)),
        };
        let apps = match run("flatpak", &["list", "--app", "--columns=application,runtime"], T) {
            CmdOut::Ok(s) => s,
            _ => String::new(),
        };
        let mut used: HashSet<String> = HashSet::new();
        let mut prefixes: Vec<String> = Vec::new();
        for line in apps.lines() {
            let mut p = line.split('\t');
            if let Some(app) = p.next() {
                prefixes.push(format!("{}.", app.trim()));
            }
            if let Some(rt) = p.next() {
                let rt = rt.trim();
                used.insert(rt.to_string());
                if let Some(id) = rt.split('/').next() {
                    prefixes.push(format!("{id}."));
                }
            }
        }
        let mut v = Vec::new();
        for line in runtimes.lines() {
            let mut p = line.split('\t');
            let (Some(r), inst) = (p.next(), p.next().unwrap_or("system").trim()) else { continue };
            let r = r.trim();
            let parts: Vec<&str> = r.split('/').collect();
            if parts.len() != 3 {
                continue;
            }
            let id = parts[0];
            if used.contains(r) || prefixes.iter().any(|pre| id.starts_with(pre.as_str())) {
                continue;
            }
            let base = if inst == "user" {
                ctx.h(".local/share/flatpak")
            } else {
                Path::new("/var/lib/flatpak").to_path_buf()
            };
            let dir = base.join("runtime").join(id).join(parts[1]).join(parts[2]);
            let s = ctx.size(&dir).unwrap_or_default();
            let mut i = item("system.flatpak.unused", format!("{id} {} ({inst})", parts[2]), Some(path_str(&dir)), s.size);
            i.mtime = Some(s.mtime_max).filter(|t| *t > 0);
            i.meta.insert("ref".into(), r.to_string().into());
            v.push(i);
        }
        Ok(v)
    })
}

pub fn parse_journal_usage(s: &str) -> Option<u64> {
    let idx = s.find("take up ")?;
    let rest = &s[idx + 8..];
    let tok = rest.split_whitespace().next()?;
    parse_size(tok)
}

pub fn journald(ctx: &Ctx) -> ProbeReport {
    report("journald", "systemd journal", "System", || {
        let mut bytes = ctx.root.and_then(|r| r.journal_bytes);
        let mut partial = false;
        if bytes.is_none() {
            bytes = match run("journalctl", &["--disk-usage"], T) {
                CmdOut::Ok(s) => parse_journal_usage(&s),
                CmdOut::NotInstalled => return Err(not_installed("systemd-journald")),
                CmdOut::Failed(_) => None,
            };
            // Without root (or the adm/systemd-journal group) journalctl sees only user journals.
            let walked = ctx.size(Path::new("/var/log/journal")).map(|s| s.size);
            if let Some(w) = walked {
                if bytes.is_none_or(|b| w > b) {
                    bytes = Some(w);
                }
            }
            partial = true;
        }
        let Some(b) = bytes else { return Ok(vec![]) };
        let mut i = item("system.journal", "systemd journal", Some("/var/log/journal".into()), b);
        i.meta.insert("maybe_partial".into(), partial.into());
        Ok(vec![i])
    })
}

pub fn is_rotated_log(name: &str) -> bool {
    let re = Regex::new(r"(\.\d+(\.(gz|xz|zst|bz2))?|\.(gz|xz|zst|bz2|old))$").unwrap();
    re.is_match(name)
}

pub fn logs(_ctx: &Ctx) -> ProbeReport {
    report("logs", "Rotated logs", "System", || {
        let mut rotated = 0u64;
        let mut count = 0u64;
        let mut newest = 0i64;
        let mut big_active = Vec::new();
        let mut stack = vec![(Path::new("/var/log").to_path_buf(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let Ok(m) = e.metadata() else { continue };
                let p = e.path();
                if m.is_dir() {
                    if depth < 3 && p != Path::new("/var/log/journal") {
                        stack.push((p, depth + 1));
                    }
                    continue;
                }
                let size = disk_size(&m);
                let name = e.file_name().to_string_lossy().into_owned();
                if is_rotated_log(&name) {
                    rotated += size;
                    count += 1;
                    newest = newest.max(mtime_of(&m));
                } else if size >= 500 << 20 {
                    let mut i = item("system.log.large", format!("Large active log {name}"), Some(path_str(&p)), size);
                    i.mtime = Some(mtime_of(&m));
                    i.reclaimable = 0;
                    big_active.push(i);
                }
            }
        }
        let mut v = Vec::new();
        if count > 0 {
            let mut i = item("system.log.rotated", format!("{count} rotated/compressed log files"), Some("/var/log".into()), rotated);
            i.mtime = Some(newest);
            i.meta.insert("count".into(), count.into());
            v.push(i);
        }
        v.extend(big_active);
        Ok(v)
    })
}

pub fn crash(ctx: &Ctx) -> ProbeReport {
    report("crash", "Crash dumps", "System", || {
        let mut v = Vec::new();
        if let Some(r) = ctx.root.filter(|r| !r.coredumps.is_empty()) {
            v.extend(r.coredumps.iter().cloned());
        }
        for dir in crash_dirs(ctx) {
            let dir = dir.as_str();
            if v.iter().any(|i| i.path.as_deref() == Some(dir)) {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(dir) else { continue };
            let (mut n, mut b, mut newest) = (0u64, 0u64, 0i64);
            for e in rd.flatten() {
                if let Ok(m) = e.metadata() {
                    if m.is_file() {
                        n += 1;
                        b += disk_size(&m);
                        newest = newest.max(mtime_of(&m));
                    }
                }
            }
            if n > 0 {
                let mut i = item("system.crash", format!("{n} crash dumps"), Some(dir.into()), b);
                i.mtime = Some(newest);
                i.meta.insert("count".into(), n.into());
                v.push(i);
            }
        }
        if cfg!(windows) {
            let dump = format!("{}Windows/MEMORY.DMP", super::windows::system_drive());
            if let Ok(m) = std::fs::metadata(&dump) {
                let mut i = item("system.crash", "Kernel memory dump", Some(dump), disk_size(&m));
                i.mtime = Some(mtime_of(&m));
                v.push(i);
            }
        }
        Ok(v)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernels_grouped() {
        let t = "linux-image-6.8.0-149-generic\tinstall ok installed\t15000\n\
                 linux-modules-6.8.0-149-generic\tinstall ok installed\t100000\n\
                 linux-headers-6.8.0-149\tinstall ok installed\t80000\n\
                 linux-image-6.8.0-140-generic\tdeinstall ok config-files\t15000\n\
                 linux-image-6.8.0-145-generic\tinstall ok installed\t15000\n\
                 linux-firmware\tinstall ok installed\t900000\n";
        let g = group_kernel_packages(t);
        assert_eq!(g.len(), 2);
        assert_eq!(g["6.8.0-149"].0, 195000 * 1024);
        assert!(kernel_version_key("6.8.0-149") > kernel_version_key("6.8.0-45"));
    }

    #[test]
    fn snap_list() {
        let t = "Name  Version  Rev  Tracking  Publisher  Notes\n\
                 core22  2024  1380  latest/stable  canonical✓  base,disabled\n\
                 core22  2024  1439  latest/stable  canonical✓  base\n\
                 firefox  128  4650  latest/stable  mozilla✓  disabled\n";
        let v = parse_snap_list(t);
        assert_eq!(v.iter().filter(|x| x.2).count(), 2);
        assert_eq!(v[0], ("core22".into(), "1380".into(), true));
    }

    #[test]
    fn journal() {
        assert_eq!(
            parse_journal_usage("Archived and active journals take up 1.2G in the file system."),
            Some((1.2 * 1024.0 * 1024.0 * 1024.0) as u64)
        );
        assert!(is_rotated_log("syslog.1"));
        assert!(is_rotated_log("syslog.2.gz"));
        assert!(is_rotated_log("dmesg.0"));
        assert!(!is_rotated_log("syslog"));
        assert!(!is_rotated_log("kern.log"));
    }
}
