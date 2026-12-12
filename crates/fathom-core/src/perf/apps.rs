//! Who a process belongs to. A browser is one app, not forty processes; a
//! container or virtual machine has a name; `node` says which script it runs.
//!
//! Command lines are read here and never leave this module: they can hold
//! passwords, so only a script name or a process role comes out.

use crate::util::path_str;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppKind {
    App,
    /// Command-line programs, language servers, dev tools.
    Tool,
    /// Part of the operating system.
    System,
    Container,
    Vm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident {
    /// Groups processes; stable while the app runs.
    pub key: String,
    pub name: String,
    pub kind: AppKind,
    /// The part this process plays, e.g. "tab or extension" or "vite".
    pub role: Option<String>,
}

/// What is known about one process when it is first seen.
#[derive(Debug, Default, Clone)]
pub struct Raw {
    pub name: String,
    /// With `/` separators; empty when not readable.
    pub exe: String,
    pub cmd: Vec<String>,
    pub cgroup: String,
    pub kernel: bool,
    /// Runs as a system account rather than a person.
    pub system_user: bool,
}

/// Installed applications, to show "Google Chrome" instead of "chrome".
#[derive(Default)]
pub struct Catalog {
    /// (folder the app is installed in, name), for apps with their own folder.
    dirs: Vec<(String, String)>,
    /// Program file name -> app name.
    execs: HashMap<String, String>,
    /// Snap or Flatpak id -> app name.
    ids: HashMap<String, String>,
    /// Container id (64 hex) -> name, filled in by the caller.
    pub containers: HashMap<String, String>,
}

/// Folders shared by many programs: being in the same one means nothing.
const SHARED_DIRS: &[&str] = &[
    "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/lib", "/usr/local/bin", "/usr/local/sbin", "/snap/bin",
    "/usr/games", "/usr/share",
];

impl Catalog {
    pub fn load() -> Self {
        let mut c = Catalog::default();
        if cfg!(target_os = "linux") {
            let home = crate::util::home_dir();
            for dir in [
                PathBuf::from("/usr/share/applications"),
                PathBuf::from("/var/lib/snapd/desktop/applications"),
                PathBuf::from("/var/lib/flatpak/exports/share/applications"),
                home.join(".local/share/flatpak/exports/share/applications"),
                home.join(".local/share/applications"),
            ] {
                for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                    let file = e.file_name().to_string_lossy().into_owned();
                    let Some(id) = file.strip_suffix(".desktop") else { continue };
                    if let Ok(text) = std::fs::read_to_string(e.path()) {
                        c.add_desktop(id, &text, |p| std::fs::canonicalize(p).ok());
                    }
                }
            }
        }
        c
    }

    fn add_desktop(&mut self, id: &str, text: &str, resolve: impl Fn(&Path) -> Option<PathBuf>) {
        let main = text.split("\n[").next().unwrap_or(text);
        let field = |k: &str| main.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).map(str::trim);
        let (Some(name), Some(exec)) = (field("Name"), field("Exec")) else { return };
        self.ids.entry(id.to_string()).or_insert_with(|| name.to_string());
        // Snap desktop files are named <snap>_<app>.desktop.
        if let Some((snap, app)) = id.split_once('_') {
            if snap == app {
                self.ids.insert(snap.to_string(), name.to_string());
            } else {
                self.ids.entry(snap.to_string()).or_insert_with(|| name.to_string());
            }
        }
        if field("NoDisplay").is_some_and(|v| v == "true") || field("Terminal").is_some_and(|v| v == "true") {
            return;
        }
        // Web apps and launchers with arguments start a program that has its own entry.
        if exec.contains("--app-id") || exec.contains("--app=") {
            return;
        }
        let prog = exec
            .split_whitespace()
            .map(|w| w.trim_matches('"'))
            .find(|w| *w != "env" && !w.ends_with("/env") && !w.contains('=') && !w.starts_with('-'))
            .unwrap_or("");
        let base = file_name(prog);
        if base.is_empty() || INTERPRETERS.contains(&base) || matches!(base, "sh" | "bash" | "flatpak" | "snap" | "pkexec") {
            return;
        }
        self.execs.entry(base.to_string()).or_insert_with(|| name.to_string());
        let candidates = if prog.starts_with('/') { vec![PathBuf::from(prog)] } else { vec![Path::new("/usr/bin").join(prog), Path::new("/usr/local/bin").join(prog)] };
        if let Some(real) = candidates.iter().find_map(|p| resolve(p)) {
            let dir = real.parent().map(path_str).unwrap_or_default();
            if dir.matches('/').count() >= 2 && !SHARED_DIRS.contains(&dir.as_str()) && !dir.starts_with("/snap/") {
                self.dirs.push((format!("{dir}/"), name.to_string()));
            }
            self.execs.entry(file_name(&path_str(&real)).to_string()).or_insert_with(|| name.to_string());
        }
    }

    /// Work out who a process belongs to. `parent` is its parent's identity.
    pub fn identify(&self, r: &Raw, parent: Option<&Ident>) -> Ident {
        let id = |key: String, name: String, kind| Ident { key, name, kind, role: chromium_role(&r.cmd) };
        if r.kernel {
            return Ident { key: "kernel".into(), name: if cfg!(target_os = "linux") { "Linux kernel".into() } else { "Kernel".into() }, kind: AppKind::System, role: None };
        }
        if let Some(cid) = container_id(&r.cgroup) {
            let name = self.containers.get(cid).cloned().unwrap_or_else(|| format!("Container {}", &cid[..12]));
            return Ident { key: format!("container:{cid}"), name, kind: AppKind::Container, role: Some(r.name.clone()) };
        }
        let exe = r.exe.trim_end_matches(" (deleted)");
        let base = file_name(exe);
        let prog = if base.is_empty() || base.starts_with(|c: char| c.is_ascii_digit()) { r.name.as_str() } else { base };
        let prog = prog.strip_suffix(".exe").unwrap_or(prog);

        if let Some(vm) = vm_name(prog, &r.cgroup, &r.cmd) {
            return id(format!("vm:{vm}"), format!("{vm} (virtual machine)"), AppKind::Vm);
        }
        if let Some(app) = flatpak_id(&r.cgroup).filter(|_| exe.starts_with("/app/") || exe.is_empty()) {
            let name = self.ids.get(&app).cloned().unwrap_or_else(|| app.rsplit('.').next().unwrap_or(&app).to_string());
            return id(format!("flatpak:{app}"), name, AppKind::App);
        }
        if let Some(snap) = exe.strip_prefix("/snap/").and_then(|s| s.split('/').next()).filter(|s| *s != "snapd") {
            let name = self.ids.get(snap).cloned().unwrap_or_else(|| snap.to_string());
            return id(format!("snap:{snap}"), name, AppKind::App);
        }
        if let Some(app) = mac_bundle(exe) {
            let kind = if exe.starts_with("/System/") { AppKind::System } else { AppKind::App };
            return id(format!("app:{app}"), app.to_string(), kind);
        }
        // Processes an app starts to do its own work.
        if is_helper(prog) {
            if let Some(p) = parent.filter(|p| p.kind != AppKind::System) {
                return Ident { role: Some(prog.to_string()), ..p.clone() };
            }
        }
        if let Some((_, name)) = self.dirs.iter().filter(|(d, _)| exe.starts_with(d.as_str())).max_by_key(|(d, _)| d.len()) {
            return id(format!("app:{name}"), name.clone(), AppKind::App);
        }
        let interp = INTERPRETERS.iter().find(|i| prog == **i || prog.strip_prefix(**i).is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '.')));
        if let Some(interp) = interp {
            if let Some(script) = script_name(interp, &r.cmd) {
                let kind = if r.system_user { AppKind::System } else { AppKind::Tool };
                return Ident { key: format!("script:{interp}:{script}"), name: format!("{script} ({interp})"), kind, role: None };
            }
        }
        if let Some(name) = self.execs.get(prog) {
            return id(format!("app:{name}"), name.clone(), AppKind::App);
        }
        let system = r.system_user
            || ["/usr/lib/systemd/", "/lib/systemd/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "/System/", "/usr/lib/"].iter().any(|d| exe.starts_with(d))
            || exe.to_ascii_lowercase().starts_with("c:/windows/")
            || describe(prog).is_some_and(|d| d.1);
        id(format!("prog:{prog}"), prog.to_string(), if system { AppKind::System } else { AppKind::Tool })
    }
}

pub(crate) fn file_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

const INTERPRETERS: &[&str] = &["node", "python", "ruby", "java", "perl", "php", "deno", "bun", "dotnet"];

fn is_helper(prog: &str) -> bool {
    (prog.starts_with("WebKit") && (prog.ends_with("Process") || prog.ends_with("Proces")))
        || matches!(prog, "chrome_crashpad_handler" | "crashpad_handler" | "QtWebEngineProcess" | "msedgewebview2")
}

/// The last path component before `.app/`, taking the outermost bundle.
fn mac_bundle(exe: &str) -> Option<&str> {
    let end = exe.find(".app/")?;
    exe[..end].rsplit('/').next().filter(|s| !s.is_empty())
}

/// Docker, Podman or containerd container id from a cgroup path.
fn container_id(cgroup: &str) -> Option<&str> {
    cgroup.split('/').rev().find_map(|part| {
        let p = part.strip_suffix(".scope").unwrap_or(part);
        let p = ["docker-", "libpod-", "cri-containerd-", "crio-"].iter().find_map(|x| p.strip_prefix(x)).unwrap_or(p);
        (p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit())).then_some(p)
    })
}

fn flatpak_id(cgroup: &str) -> Option<String> {
    let s = cgroup.split('/').find_map(|p| p.strip_prefix("app-flatpak-"))?;
    let s = s.strip_suffix(".scope")?;
    Some(s.rsplit_once('-')?.0.replace("\\x2d", "-"))
}

fn vm_name(prog: &str, cgroup: &str, cmd: &[String]) -> Option<String> {
    if let Some(m) = cgroup.split('/').find_map(|p| p.strip_prefix("machine-qemu\\x2d")) {
        let m = m.strip_suffix(".scope").unwrap_or(m).replace("\\x2d", "-");
        return Some(m.split_once('-').map_or(m.clone(), |(_, n)| n.to_string()));
    }
    let after = |flag: &str| cmd.iter().position(|a| a == flag).and_then(|i| cmd.get(i + 1));
    if prog.starts_with("qemu-system") {
        let n = after("-name")?;
        let n = n.split(',').next().unwrap_or(n);
        return Some(n.strip_prefix("guest=").unwrap_or(n).to_string());
    }
    if prog.starts_with("VirtualBoxVM") || prog == "VBoxHeadless" {
        return after("--comment").cloned();
    }
    None
}

/// Chromium-based apps (browsers, VS Code, Slack) say what each process is for.
fn chromium_role(cmd: &[String]) -> Option<String> {
    let val = |k: &str| cmd.iter().flat_map(|a| a.split(' ')).find_map(|a| a.strip_prefix(k));
    Some(match val("--type=")? {
        "renderer" if val("--extension-process").is_some() => "extension".into(),
        "renderer" => "tab or window".into(),
        "gpu-process" => "graphics".into(),
        "utility" => match val("--utility-sub-type=").unwrap_or("") {
            s if s.contains("NetworkService") => "network".into(),
            s if s.contains("Audio") => "audio".into(),
            s if s.contains("Storage") => "storage".into(),
            s if s.contains("NodeService") => "background service".into(),
            _ => "helper".into(),
        },
        "zygote" => "process launcher".into(),
        "crashpad-handler" => "crash reporter".into(),
        _ => "helper".into(),
    })
}

/// The script or package an interpreter is running, without its arguments.
fn script_name(interp: &str, cmd: &[String]) -> Option<String> {
    let mut args = cmd.iter().skip(1);
    if interp == "java" {
        let v: Vec<&String> = args.collect();
        if let Some(i) = v.iter().position(|a| *a == "-jar") {
            return v.get(i + 1).map(|j| file_name(&j.replace('\\', "/")).to_string());
        }
        let mut it = v.into_iter();
        while let Some(a) = it.next() {
            if matches!(a.as_str(), "-cp" | "-classpath" | "--class-path" | "-p" | "--module-path" | "--add-opens" | "--add-modules") {
                it.next();
            } else if !a.starts_with('-') && !a.starts_with('@') {
                return a.rsplit(['.', '/']).next().map(str::to_string);
            }
        }
        return None;
    }
    while let Some(a) = args.next() {
        match a.as_str() {
            "-m" if interp == "python" => return args.next().cloned(),
            "-c" | "-e" | "--eval" | "-p" => return Some("inline script".into()),
            "-r" | "--require" | "--import" | "--loader" | "-W" | "-X" | "-I" => {
                args.next();
            }
            s if s.starts_with('-') => {}
            s => {
                let s = s.replace('\\', "/");
                // Not a script: deno run, bun run, dotnet exec...
                if matches!(s.as_str(), "run" | "exec" | "x") {
                    continue;
                }
                if let Some((_, rest)) = s.rsplit_once("node_modules/") {
                    let rest = rest.strip_prefix(".bin/").unwrap_or(rest);
                    let mut parts = rest.split('/');
                    let first = parts.next()?;
                    return Some(if first.starts_with('@') { format!("{first}/{}", parts.next().unwrap_or("")) } else { first.to_string() });
                }
                let base = file_name(&s).to_string();
                let stem = base.split('.').next().unwrap_or("");
                if matches!(stem, "index" | "main" | "server" | "cli" | "app" | "manage" | "__main__" | "run" | "start") {
                    if let Some(dir) = s.rsplit('/').nth(1).filter(|d| !d.is_empty() && *d != ".") {
                        return Some(format!("{dir}/{base}"));
                    }
                }
                return Some(base);
            }
        }
    }
    None
}

/// Plain words for programs people ask about: (what it is, part of the OS).
pub fn describe(prog: &str) -> Option<(&'static str, bool)> {
    let p = prog.to_ascii_lowercase();
    Some(match p.as_str() {
        "linux kernel" | "kernel" => ("The core of the system. Its work shows up here when disks, network or memory are busy.", true),
        "gnome-shell" => ("Draws your desktop, windows and top bar.", true),
        "xorg" | "xwayland" => ("Puts windows on the screen.", true),
        "kwin_wayland" | "kwin_x11" | "plasmashell" => ("Draws your KDE desktop and windows.", true),
        "systemd" => ("Starts and supervises the system's services.", true),
        "systemd-journald" => ("Writes the system log. Busy when another program logs a lot.", true),
        "systemd-resolved" => ("Looks up internet addresses.", true),
        "tracker-miner-fs-3" | "tracker-miner-fs" | "localsearch-3" | "tracker-extract-3" => ("Indexes your files for search. It finishes by itself.", true),
        "baloo_file" | "baloo_file_extractor" => ("Indexes your files for KDE search. It finishes by itself.", true),
        "packagekitd" | "unattended-upgrade" | "apt-get" | "apt" | "dpkg" | "fwupd" => ("Checks for or installs updates. It finishes by itself.", true),
        "snapd" => ("Installs and updates snap apps.", true),
        "dockerd" | "containerd" | "containerd-shim-runc-v2" => ("Runs Docker containers.", false),
        "pipewire" | "pipewire-pulse" | "wireplumber" | "pulseaudio" => ("Plays and records sound.", true),
        "networkmanager" => ("Manages Wi-Fi and network connections.", true),
        "ibus-daemon" | "ibus-x11" => ("Keyboard input methods.", true),
        "gjs" => ("Runs desktop extensions such as the dock or desktop icons.", true),
        "rust-analyzer" => ("Reads your Rust code for the editor. Large projects need a lot of memory.", false),
        "gopls" | "tsserver" | "typescript-language-server" | "pyright" | "clangd" | "jdtls" => ("Reads your code for the editor.", false),
        "rustc" | "cargo" | "cc1" | "cc1plus" | "clang" | "go" | "ld" | "lld" | "gradle" | "ninja" => ("Builds software. Using every core while it runs is normal.", false),
        "ollama" | "ollama_llama_server" => ("Runs AI models on this computer. It keeps a model in memory after use.", false),
        // macOS
        "kernel_task" => ("The macOS core. High CPU here usually means macOS is slowing things down to cool the computer.", true),
        "windowserver" => ("Draws everything on the screen.", true),
        "mds" | "mds_stores" | "mdworker_shared" | "mdworker" => ("Spotlight indexing your files. It finishes by itself.", true),
        "photoanalysisd" | "photolibraryd" => ("Photos looking for faces and scenes. It finishes by itself.", true),
        "backupd" => ("Time Machine backup.", true),
        "cloudd" | "bird" => ("Syncs iCloud.", true),
        "softwareupdated" => ("Checks for macOS updates.", true),
        // Windows
        "system" | "registry" | "memory compression" | "secure system" => ("The Windows core.", true),
        "svchost" => ("Hosts Windows services.", true),
        "dwm" => ("Draws windows on the screen.", true),
        "explorer" => ("The desktop, taskbar and file windows.", true),
        "msmpeng" => ("Microsoft Defender checking files.", true),
        "searchindexer" | "searchprotocolhost" | "searchhost" => ("Indexes your files for search. It finishes by itself.", true),
        "tiworker" | "trustedinstaller" | "wuauclt" | "mousocoreworker" => ("Installs Windows updates. It finishes by itself.", true),
        "compattelrunner" => ("Windows diagnostics. It finishes by itself.", true),
        _ => return None,
    })
}

/// Busy by design: a compiler at full speed needs no advice.
pub fn busy_is_normal(prog: &str) -> bool {
    describe(prog).is_some_and(|(d, _)| d.contains("normal") || d.contains("finishes by itself"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split(' ').map(str::to_string).collect()
    }
    fn raw(name: &str, exe: &str, cmd: &str) -> Raw {
        Raw { name: name.into(), exe: exe.into(), cmd: v(cmd), ..Default::default() }
    }

    fn catalog() -> Catalog {
        let mut c = Catalog::default();
        c.add_desktop("google-chrome", "[Desktop Entry]\nName=Google Chrome\nExec=/usr/bin/google-chrome-stable %U\n\n[Desktop Action x]\nName=New Window\nExec=foo\n", |p| {
            (p == Path::new("/usr/bin/google-chrome-stable")).then(|| PathBuf::from("/opt/google/chrome/google-chrome"))
        });
        c.add_desktop("code_code", "[Desktop Entry]\nName=Visual Studio Code\nExec=env X=1 /snap/bin/code %F\n", |_| None);
        c
    }

    #[test]
    fn groups_apps() {
        let c = catalog();
        let tab = c.identify(&raw("chrome", "/opt/google/chrome/chrome", "/opt/google/chrome/chrome --type=renderer --lang=en"), None);
        assert_eq!((tab.name.as_str(), tab.role.as_deref()), ("Google Chrome", Some("tab or window")));
        let crash = c.identify(&raw("chrome_crashpad", "/opt/google/chrome/chrome_crashpad_handler", "x"), None);
        assert_eq!(crash.key, tab.key);
        let code = c.identify(&raw("code", "/snap/code/283/usr/share/code/code", "code"), None);
        assert_eq!((code.name.as_str(), code.kind), ("Visual Studio Code", AppKind::App));
        // Started by VS Code, but its own program.
        let ra = c.identify(&raw("rust-analyzer", "/home/a/.vscode/extensions/x/server/rust-analyzer", "rust-analyzer"), Some(&code));
        assert_eq!((ra.name.as_str(), ra.kind), ("rust-analyzer", AppKind::Tool));
        let web = c.identify(&raw("WebKitWebProces", "/usr/lib/x86_64-linux-gnu/webkit2gtk-4.1/WebKitWebProcess", "x"), Some(&ra));
        assert_eq!(web.key, ra.key);
        let versioned = c.identify(&raw("claude", "/home/a/.local/share/claude/versions/2.1.346", "claude"), None);
        assert_eq!(versioned.name, "claude");
    }

    #[test]
    fn containers_vms_and_bundles() {
        let mut c = catalog();
        let id = "a".repeat(64);
        let mut r = raw("postgres", "", "postgres");
        r.cgroup = format!("/system.slice/docker-{id}.scope");
        assert_eq!(c.identify(&r, None).name, "Container aaaaaaaaaaaa");
        c.containers.insert(id, "shop-db".into());
        assert_eq!(c.identify(&r, None).name, "shop-db");
        let mut q = raw("qemu-system-x86", "", "");
        q.cgroup = "/machine.slice/machine-qemu\\x2d2\\x2dtest2.scope/libvirt/emulator".into();
        assert_eq!(c.identify(&q, None).key, "vm:test2");
        let m = c.identify(&raw("Helper", "/Applications/Slack.app/Contents/Frameworks/Slack Helper.app/Contents/MacOS/Slack Helper", "x"), None);
        assert_eq!(m.name, "Slack");
    }

    #[test]
    fn scripts_without_arguments() {
        assert_eq!(script_name("node", &v("node /p/node_modules/.bin/vite --port 1 --token=secret")).unwrap(), "vite");
        assert_eq!(script_name("node", &v("node --max-old-space-size=4096 /p/node_modules/@scope/pkg/cli.js")).unwrap(), "@scope/pkg");
        assert_eq!(script_name("python", &v("python3 -m http.server 80")).unwrap(), "http.server");
        assert_eq!(script_name("python", &v("python3 -c print('password')")).unwrap(), "inline script");
        assert_eq!(script_name("node", &v("node /srv/shop/server.js")).unwrap(), "shop/server.js");
        assert_eq!(script_name("java", &v("java -cp a:b -Xmx1g org.gradle.launcher.GradleDaemon")).unwrap(), "GradleDaemon");
    }
}
