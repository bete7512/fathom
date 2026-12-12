//! Running programs that behave unlike normal ones, and who listens on the network.

use super::{alert, Alert, Confidence::*, Listener};
use crate::perf::apps::file_name;
use crate::perf::net::Socket;
use crate::util::{path_str, shq};
use std::collections::{BTreeMap, HashMap};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, ThreadKind, UpdateKind};

#[derive(Debug, Clone, Default)]
pub struct P {
    pub pid: u32,
    pub name: String,
    /// Empty when another user's program cannot be looked into.
    pub exe: String,
    /// The program file is gone from where it was started.
    pub deleted: bool,
    pub kernel: bool,
    pub started: i64,
}

pub fn list() -> anyhow::Result<Vec<P>> {
    let mut sys = System::new().map_err(|e| anyhow::anyhow!("{e:?}"))?;
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing().with_exe(UpdateKind::Always).without_tasks());
    Ok(sys
        .processes()
        .values()
        .map(|p| {
            let pid = p.pid().as_u32();
            let mut exe = p.exe().map(path_str).unwrap_or_default();
            if cfg!(target_os = "linux") {
                if let Ok(l) = std::fs::read_link(format!("/proc/{pid}/exe")) {
                    exe = path_str(&l);
                }
            }
            let deleted = exe.ends_with(" (deleted)");
            P {
                pid,
                name: p.name().to_string_lossy().into_owned(),
                exe: exe.trim_end_matches(" (deleted)").to_string(),
                deleted,
                kernel: matches!(p.thread_kind(), Some(ThreadKind::Kernel)) || (cfg!(target_os = "linux") && (pid == 2 || p.parent().is_some_and(|x| x.as_u32() == 2))),
                started: p.start_time() as i64,
            }
        })
        .collect())
}

/// A folder programs are not installed in: emptied, shared, or for downloads.
pub(crate) fn odd_place(exe: &str) -> Option<&'static str> {
    let l = exe.to_ascii_lowercase();
    // AppImages unpack themselves to /tmp/.mount_* while they run.
    if l.starts_with("/tmp/.mount_") {
        return None;
    }
    if ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/"].iter().any(|d| l.starts_with(d)) || l.contains("/appdata/local/temp/") || l.starts_with("c:/windows/temp/") {
        return Some("a folder for temporary files");
    }
    if l.starts_with("/dev/shm/") || l.starts_with("/run/shm/") {
        return Some("memory, where it leaves no trace on disk");
    }
    if l.starts_with("c:/users/public/") {
        return Some("a folder every user can write to");
    }
    None
}

/// Names only the system uses, and the places the real ones live in.
fn imitates_system(p: &P) -> Option<String> {
    if p.kernel || p.exe.is_empty() {
        return None;
    }
    let n = file_name(&p.exe).to_ascii_lowercase();
    if cfg!(target_os = "linux") {
        let kernel_name = ["kworker", "ksoftirqd", "kthreadd", "migration/", "rcu_sched", "kswapd", "kdevtmpfs"].iter().any(|k| p.name.starts_with(k) || n.starts_with(k));
        return (kernel_name || p.name.starts_with('[')).then(|| "a part of the Linux kernel, which never runs from a file".into());
    }
    let windows: &[&str] = &["svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe", "smss.exe", "wininit.exe", "spoolsv.exe", "taskhostw.exe", "dwm.exe"];
    let lookalike: &[&str] = &["svch0st.exe", "scvhost.exe", "svhost.exe", "svchosts.exe", "lsas.exe", "isass.exe", "csrs.exe", "expl0rer.exe", "explorer32.exe", "winlogin.exe"];
    if lookalike.contains(&n.as_str()) {
        return Some("a Windows system program, with a slightly different name".into());
    }
    let real = p.exe.to_ascii_lowercase().starts_with("c:/windows/") || p.exe.to_ascii_lowercase().starts_with("//?/c:/windows/");
    (windows.contains(&n.as_str()) && p.exe.contains(":/") && !real).then(|| "a Windows system program, but it does not run from the Windows folder".into())
}

const MALWARE: &[&str] = &["kinsing", "kdevtmpfsi", "kthreaddi", "kerberods", "watchdogs", "sysrv", "xmrigdaemon"];
const MINERS: &[&str] = &["xmrig", "minerd", "cpuminer", "nbminer", "t-rex", "lolminer", "phoenixminer", "ethminer", "ccminer", "nicehash"];

fn stop_hint(pid: u32) -> String {
    if cfg!(windows) { format!("Stop-Process -Id {pid}") } else { format!("kill {pid}") }
}

pub fn alerts(procs: &[P], sockets: &[Socket]) -> Vec<Alert> {
    let mut online: HashMap<u32, usize> = HashMap::new();
    for s in sockets {
        if let Some(pid) = s.pid {
            *online.entry(pid).or_default() += usize::from(s.exposed() || (!s.listening && !crate::perf::net::is_loopback(&s.remote)));
        }
    }
    let me = std::process::id();
    let mut out = Vec::new();
    for p in procs.iter().filter(|p| !p.kernel && p.pid != me) {
        let look = if cfg!(target_os = "linux") {
            format!("ls -l /proc/{0}/exe /proc/{0}/cwd && tr '\\0' ' ' < /proc/{0}/cmdline", p.pid)
        } else if cfg!(windows) {
            format!("Get-CimInstance Win32_Process -Filter \"ProcessId={}\" | Format-List Name,ExecutablePath,CommandLine,ParentProcessId", p.pid)
        } else {
            format!("ps -o pid,ppid,user,lstart,command -p {}", p.pid)
        };
        let add = |a: Alert| a.saw("Program", p.name.clone()).saw("File", p.exe.clone()).saw("Process", p.pid.to_string()).inspect(look.clone()).remove(stop_hint(p.pid));
        let name = file_name(&p.exe).trim_end_matches(".exe").to_ascii_lowercase();
        let name = if name.is_empty() { p.name.to_ascii_lowercase() } else { name };

        if MALWARE.contains(&name.as_str()) {
            out.push(add(alert(format!("proc.malware:{name}"), High, format!("{} has the name of known malware", p.name), "Programs with this exact name are known to break in through badly protected servers and use your processor to mine cryptocurrency.")));
            continue;
        }
        if MINERS.iter().any(|m| name.starts_with(m)) {
            out.push(add(alert(format!("proc.miner:{}", p.exe), Medium, format!("{} mines cryptocurrency", p.name), "Fine if you installed it. Otherwise someone else is earning money with your processor and electricity.")));
            continue;
        }
        if let Some(what) = imitates_system(p) {
            out.push(add(alert(format!("proc.imitates:{}", p.exe), High, format!("{} pretends to be part of the system", p.name), format!("It is named like {what}. Malware does this to go unnoticed."))));
            continue;
        }
        if p.exe.starts_with("/memfd:") {
            // Container tools copy themselves to memory on purpose.
            if !p.exe.contains("runc") && !p.exe.contains("crun") {
                out.push(add(alert(format!("proc.memory:{}", p.name), Medium, format!("{} runs from memory, without a file", p.name), "Some developer tools do this, but it is also how malware avoids leaving a file behind.")));
            }
            continue;
        }
        if let Some(place) = odd_place(&p.exe) {
            let net = online.get(&p.pid).copied().unwrap_or(0) > 0;
            let hidden = p.exe.split('/').skip(2).any(|c| c.starts_with('.'));
            let c = if place.starts_with("memory") || p.deleted || (net && hidden) { High } else if net || hidden { Medium } else { Low };
            let mut why = format!("It runs from {place}. Installers and programs you are developing do this for a short time; installed software does not.");
            if p.deleted {
                why += " Its file was deleted after it started, which hides it from a virus scanner.";
            }
            if net {
                why += " It is also connected to the network.";
            }
            out.push(add(alert(format!("proc.place:{}", p.exe), c, format!("{} runs from an unusual place", p.name), why)));
            continue;
        }
        if p.deleted && !std::path::Path::new(&p.exe).exists() && !p.exe.starts_with("/snap/") && !p.exe.starts_with("/app/") {
            out.push(add(alert(format!("proc.deleted:{}", p.exe), Low, format!("{} is running, but its file is gone", p.name), "Usually the program was updated or uninstalled while it was open. Restarting it, or the computer, clears this up.")));
        }
    }
    out
}

/// What usually uses a port, in plain words.
pub fn about_port(port: u16) -> Option<&'static str> {
    Some(match port {
        22 => "Remote login (SSH)",
        25 | 465 | 587 => "Mail server",
        53 => "Name lookups (DNS)",
        67 | 68 => "Getting a network address (DHCP)",
        80 | 443 | 8080 | 8443 => "Web server",
        111 | 2049 => "Network file sharing (NFS)",
        123 => "Setting the clock",
        135 | 593 => "Windows services (RPC)",
        137..=139 | 445 => "Windows file sharing",
        631 => "Printing",
        1433 => "Microsoft SQL Server",
        1900 => "Finding devices on the network",
        2375 | 2376 => "Docker remote control",
        3000 | 4200 | 5173 | 8000 | 8888 => "Often a development server",
        3306 => "MySQL database",
        3389 => "Remote desktop",
        5000 | 7000 => "Development server, or AirPlay on a Mac",
        5353 | 5355 => "Finding devices on the network",
        5432 => "PostgreSQL database",
        5672 | 15672 => "RabbitMQ",
        5900..=5903 => "Screen sharing (VNC)",
        6379 => "Redis database",
        6443 | 10250 => "Kubernetes",
        9000 => "Often a development or storage server",
        9090 => "Prometheus or Cockpit",
        9200 | 9300 => "Elasticsearch",
        11211 => "Memcached",
        11434 => "Ollama",
        27017 => "MongoDB database",
        _ => return None,
    })
}

pub fn listeners(procs: &[P], sockets: &[Socket]) -> Vec<Listener> {
    let names: HashMap<u32, &str> = procs.iter().map(|p| (p.pid, p.name.as_str())).collect();
    let mut m: BTreeMap<(bool, u16, String, Option<u32>), Listener> = BTreeMap::new();
    for s in sockets.iter().filter(|s| s.listening && s.local_port != 0) {
        // Programs open short-lived UDP ports to receive answers; those are not services.
        if s.proto == "udp" && s.local_port >= 32768 {
            continue;
        }
        let exposed = s.exposed();
        m.entry((!exposed, s.local_port, s.proto.clone(), s.pid)).or_insert_with(|| Listener {
            port: s.local_port,
            proto: s.proto.clone(),
            address: s.local.clone(),
            exposed,
            program: s.pid.and_then(|p| names.get(&p)).map(|n| n.to_string()),
            pid: s.pid,
            about: about_port(s.local_port).map(str::to_string),
        });
    }
    m.into_values().collect()
}

/// Where a file is, quoted for the commands above.
pub(crate) fn file_look(path: &str) -> String {
    if cfg!(windows) { format!("Get-Item {0} | Format-List; Get-AuthenticodeSignature {0}", shq(path)) } else { format!("ls -l {0} && file {0}", shq(path)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, name: &str, exe: &str) -> P {
        P { pid, name: name.into(), exe: exe.into(), ..Default::default() }
    }

    #[test]
    fn normal_programs_are_quiet() {
        let v = [
            p(1, "chrome", "/opt/google/chrome/chrome"),
            p(2, "Obsidian", "/tmp/.mount_ObsidiX/obsidian"),
            P { kernel: true, ..p(3, "kworker/0:1", "") },
            p(4, "node", "/home/a/.nvm/versions/node/v22/bin/node"),
            p(5, "root-owned", ""),
            p(6, "runc:[2:INIT]", "/memfd:runc_cloned:/proc/self/exe"),
        ];
        assert!(alerts(&v, &[]).is_empty(), "{:?}", alerts(&v, &[]));
    }

    #[test]
    fn suspicious_programs() {
        let mut gone = p(1, "x", "/tmp/.x/run");
        gone.deleted = true;
        let v = [gone, p(2, "kdevtmpfsi", "/tmp/kdevtmpfsi"), p(3, "build", "/tmp/build-1/app")];
        let a = alerts(&v, &[]);
        let level = |id: &str| a.iter().find(|a| a.id.starts_with(id)).map(|a| a.confidence);
        assert_eq!(level("proc.place:/tmp/.x/run"), Some(High));
        assert_eq!(level("proc.malware:kdevtmpfsi"), Some(High));
        assert_eq!(level("proc.place:/tmp/build-1/app"), Some(Low));
        #[cfg(target_os = "linux")]
        assert_eq!(alerts(&[p(9, "kworker/u8:2", "/usr/local/bin/k")], &[])[0].confidence, High);
        #[cfg(windows)]
        {
            assert_eq!(alerts(&[p(9, "svchost.exe", "C:/Users/a/svchost.exe")], &[])[0].confidence, High);
            assert!(alerts(&[p(9, "svchost.exe", "C:/Windows/System32/svchost.exe")], &[]).is_empty());
        }
    }

    #[test]
    fn who_listens() {
        let s = |local: &str, port| Socket { proto: "tcp".into(), local: local.into(), local_port: port, listening: true, pid: Some(1), ..Default::default() };
        let l = listeners(&[p(1, "postgres", "")], &[s("127.0.0.1", 5432), s("0.0.0.0", 8000), s("::", 8000)]);
        assert_eq!(l.len(), 2);
        assert!(l[0].exposed && l[0].port == 8000, "reachable ones come first");
        assert_eq!(l[1].about.as_deref(), Some("PostgreSQL database"));
    }
}
