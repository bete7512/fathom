//! Deterministic rules: probe items in, findings out. Same snapshot, same findings.
//!
//! Commands are suggestions shown as text. Nothing here (or anywhere in the app)
//! executes them.

use crate::model::*;
use crate::util::{human, now_unix, shq};

const MB: u64 = 1 << 20;
const DAY: i64 = 86_400;

pub struct RuleConfig {
    pub min_bytes: u64,
    pub stale_days: i64,
    pub now: i64,
}

impl Default for RuleConfig {
    fn default() -> Self {
        Self { min_bytes: 10 * MB, stale_days: 90, now: now_unix() }
    }
}

fn age_days(now: i64, t: Option<i64>) -> Option<i64> {
    t.filter(|t| *t > 0).map(|t| (now - t).max(0) / DAY)
}

fn age_phrase(days: Option<i64>) -> String {
    match days {
        Some(0) => "changed today".into(),
        Some(1) => "last changed yesterday".into(),
        Some(d) => format!("last changed {d} days ago"),
        None => "age unknown".into(),
    }
}

fn meta_str<'a>(i: &'a ProbeItem, k: &str) -> &'a str {
    i.meta.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

fn meta_u64(i: &ProbeItem, k: &str) -> u64 {
    i.meta.get(k).and_then(|v| v.as_u64()).unwrap_or(0)
}

struct F {
    safety: Safety,
    reclaimable: u64,
    explanation: String,
    command: Option<String>,
}

fn f(safety: Safety, reclaimable: u64, explanation: impl Into<String>, command: Option<String>) -> Option<F> {
    Some(F { safety, reclaimable, explanation: explanation.into(), command })
}

fn cmd(s: impl Into<String>) -> Option<String> {
    Some(s.into())
}

const WIN: bool = cfg!(windows);
const MAC: bool = cfg!(target_os = "macos");

/// Remove a folder (or file), in this OS's shell.
fn rm(qp: &str) -> Option<String> {
    if WIN {
        cmd(format!("Remove-Item -Recurse -Force {qp}"))
    } else {
        cmd(format!("rm -rf {qp}"))
    }
}

/// Remove what is inside a folder, keeping the folder.
fn rm_inside(path: &str) -> Option<String> {
    if WIN {
        cmd(format!("Remove-Item -Recurse -Force {}", shq(&format!("{path}/*"))))
    } else {
        cmd(format!("rm -rf {}/*", shq(path)))
    }
}

/// The rule table. Returns None when an item is not worth a finding.
fn rule(cfg: &RuleConfig, i: &ProbeItem) -> Option<F> {
    use Safety::*;
    let path = i.path.clone().unwrap_or_default();
    let qp = shq(&path);
    let age = age_days(cfg.now, i.mtime);
    let stale = age.is_some_and(|d| d >= cfg.stale_days);
    let size = i.size;
    match i.kind.as_str() {
        // Docker
        "docker.images.dangling" => f(Safe, i.reclaimable, "Untagged image layers left behind by rebuilds; nothing refers to them.", cmd("docker image prune")),
        "docker.images.unused" => f(Review, i.reclaimable, format!("{} tagged images no container uses. They can be pulled or rebuilt again, at the cost of time and bandwidth.", meta_u64(i, "count")), cmd("docker image prune -a")),
        "docker.containers.stopped" => f(Review, i.reclaimable, "Stopped containers keep their writable layer. Removing them loses any files changed inside them.", cmd("docker container prune")),
        "docker.volumes.unused" => f(Risky, i.reclaimable, format!("Volumes no container uses ({} anonymous). Volumes hold data such as databases: check before removing.", meta_u64(i, "anonymous")), cmd("docker volume ls -f dangling=true   # then: docker volume rm <name>")),
        "docker.build_cache" => {
            if i.reclaimable < cfg.min_bytes {
                return None;
            }
            f(Safe, i.reclaimable, format!("BuildKit cache not used by any running build ({} more in use). It only speeds up rebuilds.", human(meta_u64(i, "in_use"))), cmd("docker builder prune"))
        }
        "docker.total" => None,

        // System
        "system.apt.archives" => f(Safe, size, "Downloaded .deb files of packages that are already installed. APT downloads them again if needed.", cmd("sudo apt clean")),
        "system.apt.pkgcache" => {
            if size < 200 * MB { return None; }
            f(Safe, size, "APT's binary package caches; rebuilt by the next apt update.", cmd("sudo apt clean"))
        }
        "system.kernel.old" => {
            let older = i.meta.get("older_than_running").and_then(|v| v.as_bool()).unwrap_or(false);
            let ver = meta_str(i, "version");
            if older {
                f(Safe, size, format!("Kernel {ver} is older than the running kernel ({}) and is not the newest installed.", meta_str(i, "running")), cmd("sudo apt autoremove --purge"))
            } else {
                f(Review, size, format!("Kernel {ver} is installed but not running and not the newest. Keep one fallback kernel."), cmd(format!("sudo apt purge 'linux-*{ver}*'")))
            }
        }
        "system.snap.disabled" => f(Safe, size, "An old snap revision kept for rollback. snapd keeps it until refresh.retain is reached.", cmd(format!("sudo snap remove {} --revision={}", meta_str(i, "name"), meta_str(i, "revision")))),
        "system.flatpak.unused" => f(Review, size, "A Flatpak runtime no installed app seems to use.", cmd("flatpak uninstall --unused")),
        "system.journal" => {
            let keep = 500 * MB;
            if size <= keep { return None; }
            f(Safe, size - keep, "systemd journal archives. Vacuuming removes the oldest entries first.", cmd("sudo journalctl --vacuum-size=500M"))
        }
        "system.log.rotated" => f(Safe, size, "Old rotated and compressed logs. Logrotate would delete them eventually.", cmd("sudo find /var/log -type f -regextype egrep -regex '.*\\.([0-9]+|[0-9]+\\.(gz|xz|zst)|gz|xz|zst|old)$' -delete")),
        "system.log.large" => f(Review, size, "An active log this large usually means something is logging in a loop. Fix the cause, then truncate.", cmd(format!("sudo tail -n 50 {qp}   # then: sudo truncate -s 0 {qp}"))),
        "system.crash" => {
            let c = if WIN {
                format!("Remove-Item -Recurse -Force {qp}   # as administrator for C:\\Windows paths")
            } else if MAC {
                format!("rm -rf {}/*", qp)
            } else {
                format!("sudo rm {}/*", qp)
            };
            f(Safe, size, "Crash reports and core dumps, useful only for debugging past crashes.", cmd(c))
        }
        "system.win.update_cache" => f(Safe, size, "Installers Windows Update already applied. Windows downloads them again if needed.", cmd("cleanmgr /sageset:1   # tick Windows Update Cleanup, then: cleanmgr /sagerun:1")),
        "system.win.temp" => f(Safe, size, "System-wide temporary files. Files in use are skipped.", cmd("Remove-Item -Recurse -Force C:\\Windows\\Temp\\* -ErrorAction SilentlyContinue   # as administrator")),
        "system.win.old" => f(Review, size, "The previous Windows installation, kept for about 10 days to allow rolling back an upgrade.", cmd("cleanmgr   # Clean up system files > Previous Windows installation(s)")),

        // Dev caches
        "dev.go.build" => f(Safe, size, "Go's build cache; rebuilt as needed.", cmd("go clean -cache")),
        "dev.go.mod" => f(Review, size, "Downloaded Go modules; re-downloaded on the next build (slow offline).", cmd("go clean -modcache")),
        "dev.cargo.registry" => f(Safe, size, "Downloaded crate sources and archives; Cargo fetches them again when needed.", cmd("cargo install cargo-cache && cargo cache --autoclean")),
        "dev.cargo.git" => f(Safe, size, "Git checkouts of crate dependencies; re-cloned when needed.", rm(&shq(&format!("{path}/checkouts")))),
        "dev.rustup.toolchains" => f(Review, size, "Installed Rust toolchains. Old nightlies are often forgotten; remove the ones you no longer use.", cmd("rustup toolchain list   # then: rustup toolchain uninstall <name>")),
        "dev.npm" => f(Safe, size, "npm's download cache.", cmd("npm cache clean --force")),
        "dev.yarn" => f(Safe, size, "Yarn's download cache.", cmd("yarn cache clean")),
        "dev.pnpm" => f(Safe, size, "pnpm's content-addressed store. Pruning removes packages no project references.", cmd("pnpm store prune")),
        "dev.pip" => f(Safe, size, "pip's download and wheel cache.", cmd("pip cache purge")),
        "dev.uv" => f(Safe, size, "uv's package cache.", cmd("uv cache clean")),
        "dev.huggingface" => f(Review, size, "Downloaded models and datasets. Large, but slow to download again.", cmd("huggingface-cli delete-cache")),
        "dev.ollama" => f(Review, size, "Local LLM weights for Ollama.", cmd("ollama list   # then: ollama rm <model>")),
        "dev.maven" => f(Review, size, "Maven's local repository; re-downloaded on the next build.", rm(&qp)),
        "dev.gradle" => f(Safe, size, "Gradle caches; rebuilt on the next build. Stop daemons first (gradle --stop).", rm(&qp)),
        "dev.gradle.wrapper" => f(Review, size, "Gradle distributions downloaded by wrappers. Old versions pile up.", cmd(if WIN { format!("Get-ChildItem {qp}") } else { format!("ls {qp}") })),
        "dev.jetbrains" => f(Safe, size, "JetBrains IDE caches and indexes; rebuilt when the IDE starts. Close the IDE first.", rm_inside(&path)),
        "dev.playwright" => f(Review, size, "Browsers downloaded by Playwright.", cmd("npx playwright uninstall --all")),
        "dev.cypress" => f(Safe, size, "Cached Cypress binaries.", cmd("npx cypress cache clear")),
        "dev.bazel" => f(Review, size, "Bazel output and repository caches.", cmd("bazel clean --expunge   # in each workspace")),
        "dev.node_gyp" | "dev.electron" => f(Safe, size, "Downloaded build headers/binaries; fetched again when needed.", rm(&qp)),
        "dev.nuget" => f(Safe, size, "NuGet's global package folder; restored on the next build.", cmd("dotnet nuget locals all --clear")),
        "dev.homebrew" => f(Safe, size, "Downloaded Homebrew bottles and source archives.", cmd("brew cleanup --prune=all")),
        "dev.cocoapods" => f(Safe, size, "CocoaPods download cache.", cmd("pod cache clean --all")),
        "dev.xcode.derived" => f(Safe, size, "Xcode build products and indexes; rebuilt on the next build. Quit Xcode first.", rm_inside(&path)),
        "dev.xcode.device_support" => f(Review, size, "Debug symbols copied from each iOS version you connected a device with. Old versions are rarely needed.", cmd(format!("ls {qp}   # then remove old versions"))),
        "dev.xcode.archives" => f(Review, size, "App archives from Xcode's Organizer. They hold the symbols needed to read crash reports from shipped builds.", cmd("open -a Xcode   # Window > Organizer > Archives")),
        "dev.simulators" => f(Review, size, "iOS simulator devices and their data. Removing unavailable ones is safe.", cmd("xcrun simctl delete unavailable")),
        "dev.nvm" => f(Review, size, "Node.js versions installed by nvm; remove the ones you no longer use.", cmd("nvm ls   # then: nvm uninstall <version>")),
        "dev.asdf" => f(Review, size, "Language runtimes installed by asdf; remove versions you no longer use.", cmd("asdf list   # then: asdf uninstall <tool> <version>")),
        "dev.vscode" | "dev.vscode.cached_data" => f(Safe, size, "VS Code's caches. Close VS Code first.", rm(&qp)),

        // Build folders
        "dev.node_modules" => {
            let s = if stale { Safe } else { Review };
            f(s, size, format!("Installed npm dependencies, {}. Reinstall with npm ci when you return to the project.", age_phrase(age)), rm(&qp))
        }
        "dev.rust_target" => {
            let s = if stale { Safe } else { Review };
            let manifest = std::path::Path::new(&path).parent().map(|p| p.join("Cargo.toml")).map(|p| crate::util::path_str(&p)).unwrap_or_default();
            f(s, size, format!("Cargo build output, {}. Rebuilt by cargo build.", age_phrase(age)), cmd(format!("cargo clean --manifest-path {}", shq(&manifest))))
        }
        "dev.venv" => f(Review, size, format!("Python virtual environment, {}. Recreate it from requirements if you need it again.", age_phrase(age)), rm(&qp)),
        "dev.cachedir" => f(Safe, size, "Marked with CACHEDIR.TAG: the program that made it says it can be regenerated.", rm(&qp)),

        // User space
        "user.trash" => f(Safe, size, "Files you already deleted to the Trash.", cmd(if WIN { "Clear-RecycleBin" } else if MAC { "osascript -e 'tell application \"Finder\" to empty trash'" } else { "gio trash --empty" })),
        "user.thumbnails" => f(Safe, size, "Image previews; regenerated when folders are opened.", if WIN { cmd("cleanmgr   # select Thumbnails") } else { rm_inside(&path) }),
        "user.browser_cache" => f(Safe, size, "Browser HTTP cache. Close the browser first; sign-ins and history are elsewhere.", rm_inside(&path)),
        "user.vm" => f(Risky, size, "Virtual machine disks. These hold whole systems: remove only VMs you no longer need, from the VM manager.", if WIN || MAC { None } else { cmd("virsh list --all   # or open the VM manager") }),
        "user.ios_backup" => f(Risky, size, "Local iPhone/iPad backups. Each may be the only copy of a device's data: delete old ones from Finder (macOS) or iTunes/Apple Devices (Windows).", None),
        "user.temp" => f(Safe, size, "Temporary files left by apps and installers. Files still in use cannot be removed and are skipped.", if WIN { cmd("Remove-Item \"$env:TEMP\\*\" -Recurse -Force -ErrorAction SilentlyContinue") } else { rm_inside(&path) }),
        "user.k8s.minikube" => f(Review, size, "minikube VMs, images and cache.", cmd("minikube delete --all --purge")),
        "user.k8s.k3s" => f(Review, size, "k3s container images and data. Unused images can be pruned.", cmd("sudo k3s crictl rmi --prune")),
        "user.k8s.kube_cache" => f(Safe, size, "kubectl discovery cache.", rm(&qp)),
        "user.large_file" => {
            let unused = age_days(cfg.now, i.atime.max(i.mtime)).is_some_and(|d| d >= cfg.stale_days);
            let what = if unused { format!("not opened or changed for {}+ days", cfg.stale_days) } else { age_phrase(age) };
            f(Review, size, format!("A single large file, {what}."), cmd(if WIN { format!("Get-Item {qp} | Format-List Length,LastWriteTime,LastAccessTime") } else { format!("ls -lh {qp}") }))
        }
        "user.old_downloads" => {
            let days = meta_u64(i, "days");
            let c = if WIN {
                format!("Get-ChildItem {qp} -Recurse -File | Where-Object LastWriteTime -lt (Get-Date).AddDays(-{days}) | Sort-Object Length -Descending | Select-Object -First 50 Length,FullName")
            } else if MAC {
                format!("find {qp} -type f -mtime +{days} -exec ls -lh {{}} + | sort -k5 -rh | head -50")
            } else {
                format!("find {qp} -type f -mtime +{days} -printf '%s\\t%p\\n' | sort -rn | head -50")
            };
            f(Review, size, format!("{} files in Downloads not changed for {days}+ days.", meta_u64(i, "count")), cmd(c))
        }

        // Hidden
        "hidden.deleted_open" => f(Review, size, format!("{} still holds this deleted file open, so its space is not freed until the process restarts.", meta_str(i, "process")), cmd(format!("ls -l /proc/{}/fd | grep deleted   # then restart {}", meta_u64(i, "pid"), meta_str(i, "process")))),
        "hidden.reserved" => {
            let cmdline = if meta_str(i, "fstype").starts_with("ext") { cmd(format!("sudo tune2fs -l {} | grep -i 'reserved block'", meta_str(i, "source"))) } else { None };
            f(Info, 0, format!("{}% of this filesystem is reserved for root, so df shows less available than free.", i.meta.get("percent").and_then(|v| v.as_f64()).unwrap_or(0.0)), cmdline)
        }
        "hidden.swapfile" => f(Info, 0, "Active swap or page file; counted in used space.", None),
        "hidden.hiberfil" => f(Review, size, "Hibernation file, as large as a share of RAM. Turning hibernation off removes it and also disables Fast Startup.", cmd("powercfg /hibernate off   # as administrator")),
        "hidden.tm_snapshot" => f(Info, 0, "Local Time Machine snapshots. macOS deletes them on its own when space runs low; they are counted as used until then.", cmd("tmutil listlocalsnapshots /")),
        "hidden.zfs_snapshot" => f(Review, size, "Space held only by this snapshot.", cmd(format!("sudo zfs destroy {qp}"))),
        "hidden.btrfs_snapshot" => f(Review, 0, "A btrfs snapshot. Space it shares with the live data is freed only when both are gone.", cmd(format!("sudo btrfs subvolume delete {qp}"))),
        "hidden.btrfs_unknown" => f(Info, 0, "btrfs snapshots can hide a lot of space. Run a root scan to list them.", None),
        "hidden.timeshift" => f(Review, size, "Timeshift system snapshots (rsync mode). Delete old ones from Timeshift.", cmd("sudo timeshift --list")),
        _ => None,
    }
}

fn category_for(kind: &str) -> &'static str {
    match kind.split('.').next().unwrap_or("") {
        "docker" => match kind {
            "docker.build_cache" => "Docker build cache",
            "docker.volumes.unused" => "Docker volumes",
            "docker.containers.stopped" => "Docker containers",
            _ => "Docker images",
        },
        "system" => match kind {
            k if k.starts_with("system.apt") => "APT cache",
            "system.kernel.old" => "Old kernels",
            "system.snap.disabled" => "Snap revisions",
            "system.flatpak.unused" => "Flatpak runtimes",
            "system.journal" => "systemd journal",
            "system.win.update_cache" => "Windows Update",
            "system.win.temp" => "Temp files",
            "system.win.old" => "Previous Windows",
            k if k.starts_with("system.log") => "Logs",
            _ => "Crash dumps",
        },
        "dev" => match kind {
            "dev.node_modules" | "dev.rust_target" | "dev.venv" | "dev.cachedir" => "Build folders",
            _ => "Dev caches",
        },
        "user" => match kind {
            "user.trash" => "Trash",
            "user.thumbnails" | "user.browser_cache" => "App caches",
            "user.vm" => "VM images",
            "user.temp" => "Temp files",
            "user.ios_backup" => "Device backups",
            k if k.starts_with("user.k8s") => "Local Kubernetes",
            "user.large_file" => "Large files",
            _ => "Old downloads",
        },
        "hidden" => "Hidden space",
        _ => "Other",
    }
}

pub fn evaluate(cfg: &RuleConfig, probes: &[ProbeReport]) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for p in probes {
        for i in &p.items {
            if i.size < cfg.min_bytes && !i.kind.starts_with("hidden.") {
                continue;
            }
            let Some(r) = rule(cfg, i) else { continue };
            out.push(Finding {
                rule: i.kind.clone(),
                category: category_for(&i.kind).to_string(),
                path: i.path.clone().unwrap_or_else(|| i.label.clone()),
                size: i.size,
                reclaimable: r.reclaimable.min(i.size),
                last_modified: i.mtime,
                last_accessed: i.atime,
                safety: r.safety,
                explanation: r.explanation,
                command: r.command,
            });
        }
    }
    // A large file inside a folder that already has a finding is not news.
    let folders: Vec<String> = out
        .iter()
        .filter(|f| f.rule != "user.large_file" && crate::util::is_abs_path(&f.path))
        .map(|f| format!("{}/", f.path.trim_end_matches('/')))
        .collect();
    out.retain(|f| f.rule != "user.large_file" || !folders.iter().any(|d| f.path.starts_with(d.as_str())));

    out.sort_by(|a, b| {
        b.reclaimable
            .cmp(&a.reclaimable)
            .then(a.safety.cmp(&b.safety))
            .then(b.size.cmp(&a.size))
            .then(a.path.cmp(&b.path))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(items: Vec<ProbeItem>) -> Vec<ProbeReport> {
        vec![ProbeReport { id: "t".into(), name: "t".into(), group: "t".into(), status: ProbeStatus::Ok, items, duration_ms: 0 }]
    }

    #[test]
    fn deterministic_and_safe() {
        let cfg = RuleConfig { now: 1_000 * DAY, ..Default::default() };
        let mut nm = ProbeItem { kind: "dev.node_modules".into(), path: Some("/home/u/p/node_modules".into()), size: 500 * MB, reclaimable: 500 * MB, mtime: Some(800 * DAY), ..Default::default() };
        let mut bc = ProbeItem { kind: "docker.build_cache".into(), path: Some("/var/lib/docker (builder)".into()), size: 18 * 1024 * MB, reclaimable: 15 * 1024 * MB, ..Default::default() };
        bc.meta.insert("in_use".into(), (3u64 * 1024 * MB).into());
        let big = ProbeItem { kind: "user.large_file".into(), path: Some("/home/u/p/node_modules/x.bin".into()), size: 3 * 1024 * MB, ..Default::default() };
        let tiny = ProbeItem { kind: "dev.npm".into(), path: Some("/home/u/.npm".into()), size: MB, ..Default::default() };
        let a = evaluate(&cfg, &probe(vec![nm.clone(), bc.clone(), big.clone(), tiny.clone()]));
        assert_eq!(a.len(), 2, "{a:#?}");
        assert_eq!(a[0].rule, "docker.build_cache");
        assert_eq!(a[0].safety, Safety::Safe);
        assert_eq!(a[0].command.as_deref(), Some("docker builder prune"));
        assert_eq!(a[1].safety, Safety::Safe, "stale node_modules is safe");
        nm.mtime = Some(995 * DAY);
        let b = evaluate(&cfg, &probe(vec![bc, nm]));
        assert_eq!(b[1].safety, Safety::Review, "recent node_modules needs review");
    }
}
