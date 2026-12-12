//! Turns readings into plain sentences: what is wrong, who is causing it, and
//! what to do. High use alone is not a problem; pressure and waste are.

use super::apps::{busy_is_normal, AppKind};
use super::{App, Cpu, Disk, Memory, Track};
use crate::util::human;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Slowing the computer down now.
    Serious,
    Warning,
    /// Worth knowing; nothing is wrong.
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Advice {
    pub id: String,
    pub level: Level,
    pub title: String,
    pub detail: String,
    /// What the person can do.
    pub action: String,
    /// Keys of the apps involved, biggest first.
    pub apps: Vec<String>,
}

pub(crate) struct Input<'a> {
    pub cpu: &'a Cpu,
    pub memory: &'a Memory,
    pub disk: &'a Disk,
    pub apps: &'a [App],
    pub tracks: &'a HashMap<String, Track>,
    pub now: Instant,
}

const GB: u64 = 1_000_000_000;

/// How long an app has used most of a core without a real break.
fn busy_for(t: &Track, now: Instant) -> Duration {
    let (mut since, mut high, mut all) = (now, 0u32, 0u32);
    for (at, cores, _) in t.points.iter().rev() {
        all += 1;
        if *cores >= 0.7 {
            high += 1;
            since = *at;
        }
        if all >= 5 && high * 10 < all * 8 {
            break;
        }
    }
    if all < 5 { Duration::ZERO } else { now.duration_since(since) }
}

/// (how much it grew, over how long) if memory has only gone up.
fn growth(t: &Track, now: Instant) -> Option<(u64, Duration)> {
    let first = t.points.front()?;
    let span = now.duration_since(first.0);
    if span < Duration::from_secs(8 * 60) || t.points.len() < 12 {
        return None;
    }
    // Compare averages of six slices: steady growth rises in each of them.
    let n = t.points.len();
    let avg: Vec<u64> = (0..6)
        .map(|i| {
            let s: Vec<u64> = t.points.range(i * n / 6..(i + 1) * n / 6).map(|p| p.2).collect();
            s.iter().sum::<u64>() / s.len().max(1) as u64
        })
        .collect();
    let grew = avg[5].saturating_sub(avg[0]);
    let steady = avg.windows(2).all(|w| w[1] > w[0]);
    (steady && grew > 300_000_000 && grew > avg[0] / 5).then_some((grew, span))
}

fn minutes(d: Duration) -> String {
    match d.as_secs() / 60 {
        0 | 1 => "over a minute".into(),
        m => format!("{m} minutes"),
    }
}

fn names(apps: &[&App]) -> String {
    let n: Vec<&str> = apps.iter().map(|a| a.name.as_str()).collect();
    match n.as_slice() {
        [] => String::new(),
        [a] => a.to_string(),
        [a, b] => format!("{a} and {b}"),
        [a, rest @ ..] => format!("{a}, {}", names_tail(rest)),
    }
}

fn names_tail(rest: &[&str]) -> String {
    match rest {
        [a, b] => format!("{a} and {b}"),
        [a, r @ ..] if !r.is_empty() => format!("{a}, {}", names_tail(r)),
        _ => rest.join(""),
    }
}

pub(crate) fn advise(i: &Input) -> Vec<Advice> {
    let mut out: Vec<Advice> = Vec::new();
    let m = i.memory;
    let mut by_mem: Vec<&App> = i.apps.iter().filter(|a| a.key != "kernel").collect();
    by_mem.sort_by_key(|a| std::cmp::Reverse(a.memory + a.swap));
    let top: Vec<&App> = by_mem.iter().take(3).copied().collect();
    let keys = |v: &[&App]| v.iter().map(|a| a.key.clone()).collect::<Vec<_>>();
    let share = |part: u64, whole: u64| if whole == 0 { 0.0 } else { part as f64 / whole as f64 };

    // Memory
    let swap_rate = m.swap_in + m.swap_out;
    let left = share(m.available, m.total);
    let waiting = m.pressure.unwrap_or(0.0);
    if m.total > 0 && (waiting >= 10.0 || left < 0.06 || (swap_rate > 20e6 && left < 0.25)) {
        let mut d = format!("{} of {} is left.", human(m.available), human(m.total));
        if swap_rate > 1e6 {
            d += &format!(" Programs are being moved to and from the disk at {}/s, which is much slower than memory.", human(swap_rate as u64));
        }
        if waiting >= 10.0 {
            d += &format!(" Programs spent {waiting:.0}% of the last seconds waiting for memory.");
        }
        out.push(Advice {
            id: "memory.low".into(),
            level: Level::Serious,
            title: "Your computer is short of memory".into(),
            detail: d,
            action: format!("{} use the most. Closing one of them, or some of its tabs and windows, helps right away.", names(&top)),
            apps: keys(&top),
        });
    } else if m.swap_total > GB / 2 && share(m.swap_used, m.swap_total) > 0.85 {
        let mut by_swap: Vec<&App> = i.apps.iter().filter(|a| a.swap > 100_000_000).collect();
        by_swap.sort_by_key(|a| std::cmp::Reverse(a.swap));
        by_swap.truncate(3);
        let known: u64 = i.apps.iter().map(|a| a.swap).sum();
        let mut who = if by_swap.is_empty() { String::new() } else { format!(" {} hold the most that can be traced.", names(&by_swap)) };
        if known < m.swap_used / 2 {
            who += &format!(" {} cannot be traced to a program; it is usually shared memory, such as that of virtual machines.", human(m.swap_used - known));
        }
        out.push(Advice {
            id: "memory.swap_full".into(),
            level: Level::Warning,
            title: "Swap space is almost full".into(),
            detail: format!("{} of {} is used.{who} There is enough memory at the moment, but there is little room left if a program needs a lot more, and the system may then close one.", human(m.swap_used), human(m.swap_total)),
            action: "Close or restart big programs you are not using; their part of the swap is freed at once.".into(),
            apps: keys(&by_swap),
        });
    }
    for a in i.apps {
        if let Some((grew, span)) = i.tracks.get(&a.key).and_then(|t| growth(t, i.now)) {
            out.push(Advice {
                id: format!("memory.growth:{}", a.key),
                level: Level::Warning,
                title: format!("{} keeps using more memory", a.name),
                detail: format!("It grew by {} in {} without a break and now uses {}. It may be loading something, or it may not be giving memory back.", human(grew), minutes(span), human(a.memory)),
                action: "If it keeps growing, save your work and restart it.".into(),
                apps: vec![a.key.clone()],
            });
        }
    }
    for a in by_mem.iter().filter(|a| a.memory > GB && a.memory as f64 > m.total as f64 * 0.04) {
        let Some(t) = i.tracks.get(&a.key) else { continue };
        let span = t.points.front().map_or(Duration::ZERO, |p| i.now.duration_since(p.0));
        let idle = span >= Duration::from_secs(180) && t.points.iter().all(|p| p.1 < 0.03);
        let ai = a.name.starts_with("ollama");
        if idle && (ai || matches!(a.kind, AppKind::Vm | AppKind::Container | AppKind::Tool)) {
            out.push(Advice {
                id: format!("memory.idle:{}", a.key),
                level: Level::Info,
                title: format!("{} is idle but holds {}", a.name, human(a.memory)),
                detail: format!("It has done almost nothing for {}.", minutes(span)),
                action: match a.kind {
                    AppKind::Vm => "Shut the virtual machine down if you are not using it.".into(),
                    AppKind::Container => "Stop the container if you are not using it.".into(),
                    _ if ai => "It frees the model a few minutes after the last question.".into(),
                    _ => "Close it if you are not using it.".into(),
                },
                apps: vec![a.key.clone()],
            });
        }
    }
    if let Some(n) = m.oom_kills.filter(|n| *n > 0) {
        out.push(Advice {
            id: "memory.oom".into(),
            level: Level::Info,
            title: format!("The system closed {} for lack of memory", if n == 1 { "a program".into() } else { format!("a program {n} times") }),
            detail: "This happened since the computer was last started. If something vanished without a message, this may be why.".into(),
            action: "To see which: journalctl -k -b | grep -i 'killed process'".into(),
            apps: vec![],
        });
    }

    // CPU
    for a in i.apps.iter().filter(|a| a.cores >= 0.5 && a.key != "kernel") {
        let Some(t) = i.tracks.get(&a.key) else { continue };
        let d = busy_for(t, i.now);
        if d < Duration::from_secs(120) {
            continue;
        }
        let normal = busy_is_normal(&a.name) || a.kind == AppKind::Vm;
        let cores = if a.cores < 1.5 { "about one core".to_string() } else { format!("about {:.0} cores", a.cores) };
        out.push(Advice {
            id: format!("cpu.busy:{}", a.key),
            level: if normal || a.cpu < 10.0 { Level::Info } else { Level::Warning },
            title: format!("{} has been busy for {}", a.name, minutes(d)),
            detail: format!("It is using {cores}, {:.0}% of the processor.{}", a.cpu, a.about.as_ref().map(|s| format!(" {s}")).unwrap_or_default()),
            action: if normal { "Nothing to do unless it never stops.".into() } else { "If you don't expect this, look for a stuck window or tab, or restart it.".into() },
            apps: vec![a.key.clone()],
        });
    }
    if i.cpu.throttled > 0 || i.cpu.temp.is_some_and(|t| t >= i.cpu.temp_critical.map_or(95.0, |c| (c - 5.0).min(98.0))) {
        out.push(Advice {
            id: "cpu.heat".into(),
            level: Level::Warning,
            title: "The processor is too hot and slows itself down".into(),
            detail: i.cpu.temp.map(|t| format!("It is at {t:.0} °C.")).unwrap_or_else(|| "It reported slowing down because of heat.".into()),
            action: "Keep the air vents free, put a laptop on a hard surface, and give heavy programs a break.".into(),
            apps: i.apps.iter().filter(|a| a.key != "kernel").take(2).map(|a| a.key.clone()).collect(),
        });
    }
    if i.cpu.pressure.unwrap_or(0.0) >= 40.0 && i.cpu.usage >= 85.0 {
        let top: Vec<&App> = i.apps.iter().filter(|a| a.key != "kernel").take(3).collect();
        out.push(Advice {
            id: "cpu.full".into(),
            level: Level::Serious,
            title: "The processor is fully used".into(),
            detail: format!("{} use the most, and other programs have to wait their turn.", names(&top)),
            action: "Wait for them to finish, or close what you don't need.".into(),
            apps: keys(&top),
        });
    }

    // Disk
    if i.disk.pressure.unwrap_or(0.0) >= 30.0 {
        let mut by: Vec<&App> = i.apps.iter().filter(|a| a.disk_read + a.disk_write > 1e6).collect();
        by.sort_by(|a, b| (b.disk_read + b.disk_write).total_cmp(&(a.disk_read + a.disk_write)));
        by.truncate(3);
        out.push(Advice {
            id: "disk.busy".into(),
            level: Level::Warning,
            title: "Programs are waiting for the disk".into(),
            detail: if by.is_empty() { "The disk is busy, but not with programs Fathom can look into.".into() } else { format!("{} are using it the most.", names(&by)) },
            action: "This passes when copying, updating or indexing is done.".into(),
            apps: keys(&by),
        });
    }

    out.sort_by_key(|a| a.level);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str, kind: AppKind, cores: f32, memory: u64) -> App {
        App {
            key: name.into(), name: name.into(), kind, about: None, started_by: None, cpu: cores * 10.0, cores, memory, swap: 0, disk_read: 0.0,
            disk_write: 0.0, rx: 0.0, tx: 0.0, processes: 1, cpu_trend: vec![], memory_trend: vec![], procs: vec![],
        }
    }
    fn track(now: Instant, secs: u64, f: impl Fn(u64) -> (f32, u64)) -> Track {
        let points = (0..=secs / 10).map(|i| (now - Duration::from_secs(secs - i * 10), f(i).0, f(i).1)).collect();
        Track { points }
    }
    fn run(memory: Memory, apps: &[App], tracks: Vec<(&str, Track)>, now: Instant) -> Vec<String> {
        let tracks = tracks.into_iter().map(|(k, t)| (k.to_string(), t)).collect();
        advise(&Input { cpu: &Cpu::default(), memory: &memory, disk: &Disk::default(), apps, tracks: &tracks, now }).into_iter().map(|a| a.id).collect()
    }
    fn healthy() -> Memory {
        Memory { total: 16 * GB, available: 8 * GB, used: 8 * GB, ..Default::default() }
    }

    #[test]
    fn memory() {
        // Far enough from the clock's start for "20 minutes ago" to exist.
        let now = Instant::now() + Duration::from_secs(3600);
        let a = [app("A", AppKind::App, 0.0, 4 * GB), app("VM", AppKind::Vm, 0.0, 3 * GB)];
        assert!(run(healthy(), &a, vec![], now).is_empty(), "high use alone is fine");
        assert_eq!(run(Memory { available: GB / 2, ..healthy() }, &a, vec![], now), ["memory.low"]);
        assert_eq!(run(Memory { swap_total: 4 * GB, swap_used: 4 * GB, ..healthy() }, &a, vec![], now), ["memory.swap_full"]);
        let leak = track(now, 900, |i| (0.0, GB + i * 20_000_000));
        assert_eq!(run(healthy(), &a, vec![("A", leak)], now), ["memory.growth:A"]);
        let wobble = track(now, 900, |i| (0.0, GB + (i % 7) * 200_000_000));
        assert!(run(healthy(), &a, vec![("A", wobble)], now).is_empty());
        let idle = track(now, 300, |_| (0.0, 3 * GB));
        assert_eq!(run(healthy(), &a, vec![("VM", idle)], now), ["memory.idle:VM"]);
    }

    #[test]
    fn cpu() {
        let now = Instant::now() + Duration::from_secs(3600);
        let a = [app("game", AppKind::App, 1.2, GB)];
        assert_eq!(run(healthy(), &a, vec![("game", track(now, 300, |_| (1.2, GB)))], now), ["cpu.busy:game"]);
        assert!(run(healthy(), &a, vec![("game", track(now, 60, |_| (1.2, GB)))], now).is_empty(), "a minute is not long");
        assert!(run(healthy(), &a, vec![("game", track(now, 300, |i| (if i % 3 == 0 { 1.2 } else { 0.1 }, GB)))], now).is_empty());
    }

    #[test]
    fn lists_names() {
        let v = [app("A", AppKind::App, 0., 0), app("B", AppKind::App, 0., 0), app("C", AppKind::App, 0., 0)];
        let r: Vec<&App> = v.iter().collect();
        assert_eq!((names(&r), names(&r[..2]), names(&r[..1])), ("A, B and C".into(), "A and B".into(), "A".into()));
    }
}
