//! What is using the processor, memory, disk and network right now, and who.
//!
//! A `Monitor` takes a reading each time `sample` is called and keeps a short
//! history in memory. It only runs while someone is looking (or, at a low rate,
//! when performance history is turned on), and it only reads.

pub mod advice;
pub mod apps;
pub mod net;

use crate::util::path_str;
use apps::{AppKind, Catalog, Ident, Raw};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};
use sysinfo::{Components, CpuRefreshKind, MemoryRefreshKind, Networks, Pid, ProcessRefreshKind, ProcessesToUpdate, System, ThreadKind, UpdateKind, Users};

/// Readings closer together than this are too noisy to be useful.
pub const MIN_INTERVAL: Duration = Duration::from_millis(700);
/// How much history to keep in memory.
const HISTORY: Duration = Duration::from_secs(20 * 60);
/// After a pause this long, rates start again from scratch.
const GAP: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Cpu {
    /// Percent of the whole machine, 0 to 100.
    pub usage: f32,
    pub cores: Vec<f32>,
    pub brand: String,
    pub mhz: u64,
    /// Average number of programs wanting a core over the last minute (not on Windows).
    pub load: Option<f64>,
    pub temp: Option<f32>,
    /// The temperature at which this processor protects itself, when known.
    pub temp_critical: Option<f32>,
    /// Percent of time something had to wait for a core (Linux).
    pub pressure: Option<f32>,
    /// Times the processor slowed itself down because of heat since the last reading.
    pub throttled: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Memory {
    pub total: u64,
    /// In use and not available to others: total - available.
    pub used: u64,
    pub available: u64,
    /// File cache and similar: handed back as soon as something needs it.
    pub cache: u64,
    pub free: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    /// Bytes per second moved from and to swap (Linux).
    pub swap_in: f64,
    pub swap_out: f64,
    /// Percent of time something had to wait for memory (Linux).
    pub pressure: Option<f32>,
    /// Programs the system killed for lack of memory since it started (Linux).
    pub oom_kills: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Disk {
    pub read: f64,
    pub write: f64,
    pub pressure: Option<f32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    pub rx: f64,
    pub tx: f64,
    pub rx_total: u64,
    pub tx_total: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Net {
    pub rx: f64,
    pub tx: f64,
    pub interfaces: Vec<Interface>,
    /// Whose traffic the per-app numbers cover.
    pub coverage: net::Coverage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    pub role: Option<String>,
    pub user: String,
    pub cpu: f32,
    pub memory: u64,
    pub disk: f64,
    pub net: f64,
    pub started: i64,
    pub path: String,
    /// Owned by the person running Fathom.
    pub mine: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct App {
    pub key: String,
    pub name: String,
    pub kind: AppKind,
    /// What it is, in plain words, for well-known programs.
    pub about: Option<String>,
    /// The app it was started from, e.g. the editor or a terminal.
    pub started_by: Option<String>,
    /// Percent of the whole machine.
    pub cpu: f32,
    /// The same in processor cores: 2.5 means two and a half cores busy.
    pub cores: f32,
    pub memory: u64,
    pub swap: u64,
    pub disk_read: f64,
    pub disk_write: f64,
    pub rx: f64,
    pub tx: f64,
    pub processes: u32,
    /// Percent of the machine, oldest first, for a small chart.
    pub cpu_trend: Vec<f32>,
    pub memory_trend: Vec<u64>,
    /// Filled in only for the apps the caller asked to expand.
    pub procs: Vec<Proc>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Point {
    /// Unix milliseconds.
    pub t: i64,
    pub cpu: f32,
    pub memory: u64,
    pub swap: u64,
    pub disk_read: f64,
    pub disk_write: f64,
    pub rx: f64,
    pub tx: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sample {
    pub t: i64,
    pub uptime: u64,
    pub cpu: Cpu,
    pub memory: Memory,
    pub disk: Disk,
    pub net: Net,
    pub apps: Vec<App>,
    pub processes: u32,
    pub history: Vec<Point>,
    pub advice: Vec<advice::Advice>,
}

/// An open connection, or a port a program listens on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    /// None when it belongs to another user's program.
    pub app: Option<String>,
    pub key: Option<String>,
    pub pid: Option<u32>,
    pub proto: String,
    /// The other side, or the local address when listening.
    pub address: String,
    pub port: u16,
    pub listening: bool,
    pub exposed: bool,
    pub about: Option<String>,
    pub count: u32,
}

/// One app's recent past, for trends and advice.
#[derive(Default, Clone)]
pub(crate) struct Track {
    pub points: VecDeque<(Instant, f32, u64)>,
}

struct Cached {
    start: u64,
    ident: Ident,
    /// Seen young, when a program may still turn into another one (fork, then exec).
    settled: bool,
    memory: Option<(Instant, u64, u64)>,
}

#[derive(Default, Clone, Copy)]
struct Counters {
    swap_in: u64,
    swap_out: u64,
    disk_read: u64,
    disk_write: u64,
    throttle: u64,
}

pub struct Monitor {
    sys: System,
    nets: Networks,
    temps: Option<Components>,
    users: HashMap<String, String>,
    pub catalog: Catalog,
    idents: HashMap<u32, Cached>,
    tracks: HashMap<String, Track>,
    history: VecDeque<(Instant, Point)>,
    traffic: net::Traffic,
    last: Option<Instant>,
    counters: Counters,
    temps_at: Option<Instant>,
    current: Option<Sample>,
    uid: Option<String>,
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// `some avg10` from a Linux pressure file.
fn pressure(what: &str) -> Option<f32> {
    parse_pressure(&std::fs::read_to_string(format!("/proc/pressure/{what}")).ok()?)
}

fn parse_pressure(s: &str) -> Option<f32> {
    s.lines().find(|l| l.starts_with("some"))?.split_whitespace().find_map(|w| w.strip_prefix("avg10="))?.parse().ok()
}

/// `key value` lines (/proc/vmstat) or `Key: value kB` lines (smaps_rollup).
fn field(s: &str, key: &str) -> Option<u64> {
    s.lines().find_map(|l| l.strip_prefix(key)?.trim_start_matches(':').split_whitespace().next()?.parse().ok())
}

/// Whole physical disks only: partitions and layered devices would count twice.
fn disk_counters(s: &str, is_disk: impl Fn(&str) -> bool) -> (u64, u64) {
    s.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            is_disk(f.get(2)?).then_some(())?;
            Some((f.get(5)?.parse::<u64>().ok()? * 512, f.get(9)?.parse::<u64>().ok()? * 512))
        })
        .fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
}

fn read_counters() -> Counters {
    if !cfg!(target_os = "linux") {
        return Counters::default();
    }
    let vm = std::fs::read_to_string("/proc/vmstat").unwrap_or_default();
    let page = 4096;
    let (disk_read, disk_write) = disk_counters(&std::fs::read_to_string("/proc/diskstats").unwrap_or_default(), |d| {
        std::path::Path::new("/sys/block").join(d).join("device").exists()
    });
    let throttle = std::fs::read_to_string("/sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    Counters {
        swap_in: field(&vm, "pswpin ").unwrap_or(0) * page,
        swap_out: field(&vm, "pswpout ").unwrap_or(0) * page,
        disk_read,
        disk_write,
        throttle,
    }
}

/// Interfaces that carry real traffic, not copies of it (bridges, containers, VPN tunnels).
fn is_physical(name: &str) -> bool {
    if cfg!(target_os = "linux") {
        std::path::Path::new("/sys/class/net").join(name).join("device").exists()
    } else if cfg!(target_os = "macos") {
        name.starts_with("en") || name.starts_with("pdp_ip")
    } else {
        let n = name.to_ascii_lowercase();
        !["loopback", "vethernet", "virtual", "vmware", "npcap", "wfp", "qos", "filter", "pseudo", "teredo", "isatap"].iter().any(|x| n.contains(x))
    }
}

impl Monitor {
    pub fn new() -> anyhow::Result<Self> {
        let users = Users::new_with_refreshed_list()
            .map(|u| u.iter().map(|u| (u.id().to_string(), u.name().to_string())).collect())
            .unwrap_or_default();
        Ok(Monitor {
            sys: System::new().map_err(|e| anyhow::anyhow!("{e:?}"))?,
            nets: Networks::new_with_refreshed_list().map_err(|e| anyhow::anyhow!("{e:?}"))?,
            temps: Components::new_with_refreshed_list().ok(),
            users,
            catalog: Catalog::load(),
            idents: HashMap::new(),
            tracks: HashMap::new(),
            history: VecDeque::new(),
            traffic: net::Traffic::default(),
            last: None,
            counters: Counters::default(),
            temps_at: None,
            current: None,
            uid: None,
        })
    }

    /// When the last reading was taken.
    pub fn age(&self) -> Option<Duration> {
        self.last.map(|t| t.elapsed())
    }

    /// Container names, so the list can say "shop-db" instead of an id.
    pub fn set_containers(&mut self, names: HashMap<String, String>) {
        if names != self.catalog.containers {
            self.catalog.containers = names;
            self.idents.retain(|_, c| c.ident.kind != AppKind::Container);
        }
    }

    fn refresh(&mut self) {
        self.sys.refresh_memory_specifics(MemoryRefreshKind::everything());
        self.sys.refresh_cpu_specifics(CpuRefreshKind::everything());
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_disk_usage()
                .with_user(UpdateKind::OnlyIfNotSet)
                .with_exe(UpdateKind::OnlyIfNotSet)
                .with_cmd(UpdateKind::OnlyIfNotSet)
                .without_tasks(),
        );
        let young: Vec<Pid> = self.sys.processes().values().filter(|p| p.run_time() < 10).map(|p| p.pid()).collect();
        if !young.is_empty() {
            let kind = ProcessRefreshKind::nothing().with_exe(UpdateKind::Always).with_cmd(UpdateKind::Always).without_tasks();
            self.sys.refresh_processes_specifics(ProcessesToUpdate::Some(&young), false, kind);
        }
        self.nets.refresh(true);
    }

    /// Take a reading, or return the previous one if it is still fresh.
    /// `expand` lists the app keys whose processes are wanted.
    /// `watch_net` measures traffic per app every time instead of now and then.
    pub fn sample(&mut self, expand: &[String], watch_net: bool) -> Sample {
        if let (Some(last), Some(s)) = (self.last, &self.current) {
            if last.elapsed() < MIN_INTERVAL {
                let mut s = s.clone();
                for a in &mut s.apps {
                    if !expand.contains(&a.key) {
                        a.procs.clear();
                    }
                }
                return s;
            }
        }
        if self.last.is_none_or(|t| t.elapsed() > GAP) {
            // Use is measured between two readings, so the first needs a short wait.
            self.refresh();
            self.counters = read_counters();
            self.traffic.reset();
            self.traffic.rates(Duration::ZERO);
            self.last = Some(Instant::now());
            std::thread::sleep(Duration::from_millis(500));
        }
        let secs = self.last.map_or(1.0, |t| t.elapsed().as_secs_f64()).max(0.05);
        self.refresh();
        let now = Instant::now();
        let t = unix_ms();
        self.last = Some(now);

        let counters = read_counters();
        let rate = |new: u64, old: u64| new.saturating_sub(old) as f64 / secs;
        let mut disk = Disk { read: rate(counters.disk_read, self.counters.disk_read), write: rate(counters.disk_write, self.counters.disk_write), pressure: pressure("io") };
        let cpu = self.cpu(now, counters.throttle.saturating_sub(self.counters.throttle));
        let mut memory = self.memory();
        memory.swap_in = rate(counters.swap_in, self.counters.swap_in);
        memory.swap_out = rate(counters.swap_out, self.counters.swap_out);
        self.counters = counters;

        let (coverage, traffic) = self.traffic.rates(if watch_net { Duration::ZERO } else { Duration::from_secs(8) });
        let traffic = traffic.clone();
        let net = self.net(secs, coverage);
        let (mut apps, processes) = self.apps(secs, &traffic);
        if !cfg!(target_os = "linux") {
            disk.read = apps.iter().map(|a| a.disk_read).sum();
            disk.write = apps.iter().map(|a| a.disk_write).sum();
        }

        let point = Point { t, cpu: cpu.usage, memory: memory.used, swap: memory.swap_used, disk_read: disk.read, disk_write: disk.write, rx: net.rx, tx: net.tx };
        self.history.push_back((now, point));
        while self.history.front().is_some_and(|(i, _)| now.duration_since(*i) > HISTORY) {
            self.history.pop_front();
        }
        self.remember(now, &mut apps);

        let uptime = System::uptime().unwrap_or(0);
        let advice = advice::advise(&advice::Input { cpu: &cpu, memory: &memory, disk: &disk, apps: &apps, tracks: &self.tracks, now });
        let s = Sample { t, uptime, cpu, memory, disk, net, apps, processes, history: self.history.iter().map(|p| p.1).collect(), advice };
        self.current = Some(s.clone());
        let mut s = s;
        for a in &mut s.apps {
            if !expand.contains(&a.key) {
                a.procs = Vec::new();
            }
        }
        s
    }

    /// Who is connected to what, and which programs accept connections.
    pub fn connections(&self) -> Vec<Connection> {
        let mut m: std::collections::BTreeMap<(bool, String, String, u16, String), Connection> = Default::default();
        for s in net::sockets() {
            if (s.proto == "udp" && s.listening && s.local_port >= 32768) || (!s.listening && net::is_loopback(&s.remote)) {
                continue;
            }
            let id = s.pid.and_then(|p| self.idents.get(&p)).map(|c| &c.ident);
            let (address, port) = if s.listening { (s.local.clone(), s.local_port) } else { (s.remote.clone(), s.remote_port) };
            let app = id.map(|i| i.name.clone());
            // Listening on every address is one thing, whether for IPv4 or IPv6.
            let place = if s.listening { s.exposed().to_string() } else { address.clone() };
            let c = m.entry((!s.listening, app.clone().unwrap_or_default(), place, port, s.proto.clone())).or_insert_with(|| Connection {
                exposed: s.exposed(),
                app,
                key: id.map(|i| i.key.clone()),
                pid: s.pid,
                proto: s.proto.clone(),
                address,
                port,
                listening: s.listening,
                about: crate::security::processes::about_port(port).map(str::to_string),
                count: 0,
            });
            c.count += 1;
        }
        m.into_values().collect()
    }

    fn cpu(&mut self, now: Instant, throttled: u64) -> Cpu {
        // Sensors are slow on some machines: now and then is enough.
        if self.temps_at.is_none_or(|t| now.duration_since(t) > Duration::from_secs(10)) {
            if let Some(c) = &mut self.temps {
                c.refresh(false);
            }
            self.temps_at = Some(now);
        }
        let best = self.temps.as_ref().and_then(|c| {
            let rank = |l: &str| {
                let l = l.to_ascii_lowercase();
                ["package", "tctl", "tdie", "cpu", "core", "soc"].iter().position(|k| l.contains(k))
            };
            c.iter().filter_map(|c| Some((rank(c.label())?, c))).min_by_key(|(r, _)| *r).map(|(_, c)| c)
        });
        let cpus = self.sys.cpus();
        Cpu {
            usage: self.sys.global_cpu_usage(),
            cores: cpus.iter().map(|c| c.usage()).collect(),
            brand: cpus.first().map(|c| c.brand().trim().to_string()).unwrap_or_default(),
            mhz: if cpus.is_empty() { 0 } else { cpus.iter().map(|c| c.frequency()).sum::<u64>() / cpus.len() as u64 },
            load: System::load_average().ok().map(|l| l.one).filter(|_| !cfg!(windows)),
            temp: best.and_then(|c| c.temperature()).filter(|t| t.is_finite() && *t > 0.0),
            temp_critical: best.and_then(|c| c.critical()).filter(|t| t.is_finite() && *t > 0.0),
            pressure: pressure("cpu"),
            throttled,
        }
    }

    fn memory(&self) -> Memory {
        let (total, available, free) = (self.sys.total_memory(), self.sys.available_memory(), self.sys.free_memory());
        let vm = std::fs::read_to_string("/proc/vmstat").ok();
        Memory {
            total,
            used: total.saturating_sub(available),
            available,
            cache: available.saturating_sub(free),
            free: free.min(available),
            swap_total: self.sys.total_swap(),
            swap_used: self.sys.used_swap(),
            pressure: pressure("memory"),
            oom_kills: vm.and_then(|v| field(&v, "oom_kill ")),
            ..Default::default()
        }
    }

    fn net(&self, secs: f64, coverage: net::Coverage) -> Net {
        let mut interfaces: Vec<Interface> = self
            .nets
            .iter()
            .filter(|(n, _)| is_physical(&n.to_string_lossy()))
            .map(|(n, d)| Interface {
                name: n.to_string_lossy().into_owned(),
                rx: d.received() as f64 / secs,
                tx: d.transmitted() as f64 / secs,
                rx_total: d.total_received(),
                tx_total: d.total_transmitted(),
            })
            .collect();
        interfaces.sort_by(|a, b| (b.rx_total + b.tx_total).cmp(&(a.rx_total + a.tx_total)).then(a.name.cmp(&b.name)));
        Net { rx: interfaces.iter().map(|i| i.rx).sum(), tx: interfaces.iter().map(|i| i.tx).sum(), interfaces, coverage }
    }

    /// Identify a process, its ancestors first.
    fn ident(&mut self, pid: Pid, depth: u32) -> Option<Ident> {
        let (start, young, parent) = {
            let p = self.sys.process(pid)?;
            (p.start_time(), p.run_time() < 10, p.parent())
        };
        if let Some(c) = self.idents.get(&pid.as_u32()) {
            if c.start == start && c.settled {
                return Some(c.ident.clone());
            }
        }
        let parent_ident = parent.filter(|pp| *pp != pid && depth < 24).and_then(|pp| self.ident(pp, depth + 1));
        let p = self.sys.process(pid)?;
        let kernel = matches!(p.thread_kind(), Some(ThreadKind::Kernel)) || (cfg!(target_os = "linux") && (pid.as_u32() == 2 || parent.is_some_and(|x| x.as_u32() == 2)));
        let raw = Raw {
            name: p.name().to_string_lossy().into_owned(),
            exe: p.exe().map(path_str).unwrap_or_default(),
            cmd: p.cmd().iter().map(|s| s.to_string_lossy().into_owned()).collect(),
            cgroup: if cfg!(target_os = "linux") && !kernel {
                std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok().and_then(|s| s.lines().last().map(str::to_string)).unwrap_or_default()
            } else {
                String::new()
            },
            kernel,
            system_user: is_system_user(p.user_id().map(|u| u.to_string()).as_deref()),
        };
        let ident = self.catalog.identify(&raw, parent_ident.as_ref());
        let memory = self.idents.get(&pid.as_u32()).filter(|c| c.start == start).and_then(|c| c.memory);
        self.idents.insert(pid.as_u32(), Cached { start, ident: ident.clone(), settled: !young, memory });
        Some(ident)
    }

    /// Memory that is really this process's: shared pages split between their users.
    /// Reading that is slow, so each reading refreshes a few processes, biggest first.
    #[cfg(target_os = "linux")]
    fn measure_memory(&mut self, now: Instant) {
        let mut due: Vec<(u32, u64)> = self
            .sys
            .processes()
            .values()
            .filter(|p| p.memory() > 0)
            .filter_map(|p| {
                let pid = p.pid().as_u32();
                let age = self.idents.get(&pid)?.memory.map_or(1e6, |(t, ..)| now.duration_since(t).as_secs_f64());
                (age > 8.0).then(|| (pid, (p.memory() as f64 * age) as u64))
            })
            .collect();
        due.sort_by_key(|d| std::cmp::Reverse(d.1));
        let budget = if self.current.is_none() { Duration::from_millis(250) } else { Duration::from_millis(12) };
        for (pid, _) in due {
            if now.elapsed() > budget {
                break;
            }
            let exact = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).ok().filter(|s| !s.is_empty()).and_then(|s| Some((field(&s, "Pss")? * 1024, field(&s, "SwapPss").unwrap_or(0) * 1024)));
            // Another user's process: its own pages, without the ones it shares.
            let m = exact.or_else(|| {
                let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
                // A virtual machine's memory is shared memory, and it is the machine's own.
                let vm = self.idents.get(&pid).is_some_and(|c| c.ident.kind == AppKind::Vm);
                let shared = if vm { field(&s, "RssShmem").unwrap_or(0) } else { 0 };
                Some(((field(&s, "RssAnon")? + shared) * 1024, field(&s, "VmSwap").unwrap_or(0) * 1024))
            });
            if let (Some((m, swap)), Some(c)) = (m, self.idents.get_mut(&pid)) {
                c.memory = Some((now, m, swap));
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn measure_memory(&mut self, _now: Instant) {}

    fn apps(&mut self, secs: f64, traffic: &HashMap<u32, (f64, f64)>) -> (Vec<App>, u32) {
        let pids: Vec<Pid> = self.sys.processes().keys().copied().collect();
        let alive: HashSet<u32> = pids.iter().map(|p| p.as_u32()).collect();
        self.idents.retain(|p, _| alive.contains(p));
        for p in &pids {
            self.ident(*p, 0);
        }
        self.measure_memory(Instant::now());
        if self.uid.is_none() {
            self.uid = sysinfo::get_current_pid().ok().and_then(|p| self.sys.process(p)).and_then(|p| p.user_id()).map(|u| u.to_string());
        }

        let ncpu = self.sys.cpus().len().max(1) as f32;
        let mut by_key: HashMap<String, App> = HashMap::new();
        for (pid, p) in self.sys.processes() {
            let pid32 = pid.as_u32();
            // Windows counts unused processor time as a process.
            if cfg!(windows) && pid32 == 0 {
                continue;
            }
            let Some(c) = self.idents.get(&pid32) else { continue };
            let (memory, swap) = c.memory.map_or((p.memory(), 0), |(_, m, s)| (m, s));
            let du = p.disk_usage();
            let (rx, tx) = traffic.get(&pid32).copied().unwrap_or_default();
            let cpu = p.cpu_usage() / ncpu;
            let uid = p.user_id().map(|u| u.to_string()).unwrap_or_default();
            let a = by_key.entry(c.ident.key.clone()).or_insert_with(|| App {
                key: c.ident.key.clone(),
                name: c.ident.name.clone(),
                kind: c.ident.kind,
                about: apps::describe(&c.ident.name).map(|d| d.0.to_string()),
                started_by: None,
                cpu: 0.0,
                cores: 0.0,
                memory: 0,
                swap: 0,
                disk_read: 0.0,
                disk_write: 0.0,
                rx: 0.0,
                tx: 0.0,
                processes: 0,
                cpu_trend: Vec::new(),
                memory_trend: Vec::new(),
                procs: Vec::new(),
            });
            a.cpu += cpu;
            a.cores += p.cpu_usage() / 100.0;
            a.memory += memory;
            a.swap += swap;
            a.disk_read += du.read_bytes as f64 / secs;
            a.disk_write += du.written_bytes as f64 / secs;
            a.rx += rx;
            a.tx += tx;
            a.processes += 1;
            a.procs.push(Proc {
                pid: pid32,
                name: p.name().to_string_lossy().into_owned(),
                role: c.ident.role.clone(),
                mine: self.uid.as_deref() == Some(uid.as_str()),
                user: self.users.get(&uid).cloned().unwrap_or(uid),
                cpu,
                memory,
                disk: (du.read_bytes + du.written_bytes) as f64 / secs,
                net: rx + tx,
                started: p.start_time() as i64,
                path: p.exe().map(path_str).unwrap_or_default(),
            });
        }
        let mut apps: Vec<App> = by_key.into_values().collect();
        for a in &mut apps {
            a.procs.sort_by(|x, y| y.cpu.total_cmp(&x.cpu).then(y.memory.cmp(&x.memory)).then(x.pid.cmp(&y.pid)));
            if matches!(a.kind, AppKind::Tool) {
                let first = a.procs.iter().min_by_key(|p| (p.started, p.pid)).map(|p| p.pid);
                a.started_by = first.and_then(|p| self.starter(p, &a.key));
            }
        }
        apps.sort_by(|a, b| b.cpu.total_cmp(&a.cpu).then(b.memory.cmp(&a.memory)).then(a.key.cmp(&b.key)));
        (apps, alive.len() as u32)
    }

    /// The nearest ancestor that is an app of its own, past shells and launchers.
    fn starter(&self, pid: u32, key: &str) -> Option<String> {
        let mut pid = Pid::from_u32(pid);
        for _ in 0..24 {
            pid = self.sys.process(pid)?.parent()?;
            let i = &self.idents.get(&pid.as_u32())?.ident;
            let shell = matches!(i.name.as_str(), "bash" | "zsh" | "fish" | "sh" | "dash" | "sudo" | "su" | "tmux: server" | "tmux" | "screen" | "pwsh" | "powershell" | "cmd" | "systemd" | "init" | "launchd" | "login");
            if i.key != key && !shell {
                return (i.kind != AppKind::System || i.name.contains("terminal")).then(|| i.name.clone());
            }
        }
        None
    }

    fn remember(&mut self, now: Instant, apps: &mut [App]) {
        for a in apps.iter_mut() {
            let t = self.tracks.entry(a.key.clone()).or_default();
            t.points.push_back((now, a.cores, a.memory));
            while t.points.front().is_some_and(|p| now.duration_since(p.0) > HISTORY) {
                t.points.pop_front();
            }
            // About the last minute and a half, at most 40 points.
            let skip = t.points.len().saturating_sub(40);
            let ncpu = self.sys.cpus().len().max(1) as f32;
            a.cpu_trend = t.points.iter().skip(skip).map(|p| p.1 / ncpu * 100.0).collect();
            a.memory_trend = t.points.iter().skip(skip).map(|p| p.2).collect();
        }
        // An app that closed: forget it once its last reading is old.
        self.tracks.retain(|_, t| t.points.back().is_some_and(|p| now.duration_since(p.0) < Duration::from_secs(120)));
    }
}

/// Accounts that belong to the system rather than a person.
fn is_system_user(uid: Option<&str>) -> bool {
    match uid {
        #[cfg(target_os = "linux")]
        Some(u) => u.parse::<u32>().is_ok_and(|u| u < 1000 || u == 65534),
        #[cfg(target_os = "macos")]
        Some(u) => u.parse::<u32>().is_ok_and(|u| u < 500),
        #[cfg(windows)]
        Some(u) => matches!(u, "S-1-5-18" | "S-1-5-19" | "S-1-5-20") || u.starts_with("S-1-5-80") || u.starts_with("S-1-5-90") || u.starts_with("S-1-5-96"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        assert_eq!(parse_pressure("some avg10=12.50 avg60=3.00 avg300=1.00 total=5\nfull avg10=0.00 avg60=0.00\n"), Some(12.5));
        let smaps = "55 rollup\nRss:  900 kB\nPss:  400 kB\nPss_Dirty:  1 kB\nSwapPss:  8 kB\n";
        assert_eq!((field(smaps, "Pss"), field(smaps, "SwapPss")), (Some(400), Some(8)));
        let d = "8 0 sda 1 0 100 0 1 0 200 0 0 0 0\n8 1 sda1 1 0 100 0 1 0 200 0 0 0 0\n";
        assert_eq!(disk_counters(d, |n| n == "sda"), (51200, 102400));
    }

    /// Runs on every OS in CI: this very process must be found and measured.
    #[test]
    fn sees_itself() {
        let mut m = Monitor::new().unwrap();
        let s = m.sample(&[], true);
        assert!(s.memory.total > 0 && s.memory.used <= s.memory.total);
        assert!(!s.cpu.cores.is_empty() && s.processes > 3);
        assert!(s.apps.iter().all(|a| a.procs.is_empty()), "processes are only sent when asked for");
        let keys: Vec<String> = s.apps.iter().map(|a| a.key.clone()).collect();
        let s = m.sample(&keys, false);
        let me = std::process::id();
        let p = s.apps.iter().flat_map(|a| &a.procs).find(|p| p.pid == me).expect("own process");
        assert!(p.mine && p.memory > 0);
        assert!(!serde_json::to_string(&s).unwrap().contains("NaN"));
    }
}
