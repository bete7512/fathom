//! Connections, listening ports and, where the OS counts it, traffic per process.
//! Addresses and byte counts only: traffic contents are never read.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
#[cfg(not(target_os = "linux"))]
use std::time::Duration;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socket {
    /// "tcp" or "udp".
    pub proto: String,
    pub local: String,
    pub local_port: u16,
    pub remote: String,
    pub remote_port: u16,
    pub listening: bool,
    /// None when it belongs to another user and we may not look.
    pub pid: Option<u32>,
}

impl Socket {
    /// Reachable from other computers, as far as the socket itself decides.
    pub fn exposed(&self) -> bool {
        self.listening && !is_loopback(&self.local)
    }
}

pub fn is_loopback(addr: &str) -> bool {
    addr.starts_with("127.") || addr == "::1" || addr == "localhost" || addr.starts_with("::ffff:127.")
}

/// Every TCP socket in use, plus bound UDP ports.
pub fn sockets() -> Vec<Socket> {
    #[cfg(target_os = "linux")]
    {
        let owners = inode_owners();
        linux_sockets().into_iter().map(|(ino, mut s)| {
            s.pid = owners.get(&ino).copied();
            s
        }).collect()
    }
    #[cfg(target_os = "macos")]
    {
        match crate::util::run("lsof", &["-nP", "-iTCP", "-iUDP", "-FpPnT"], Duration::from_secs(10)) {
            crate::util::CmdOut::Ok(s) => parse_lsof(&s),
            _ => Vec::new(),
        }
    }
    #[cfg(windows)]
    {
        match crate::util::run("netstat", &["-ano"], Duration::from_secs(15)) {
            crate::util::CmdOut::Ok(s) => parse_netstat(&s),
            _ => Vec::new(),
        }
    }
}

// ------------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
fn linux_sockets() -> Vec<(u64, Socket)> {
    let mut v = Vec::new();
    for (file, proto) in [("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")] {
        if let Ok(s) = std::fs::read_to_string(format!("/proc/net/{file}")) {
            v.extend(parse_proc_net(&s, proto));
        }
    }
    v
}

/// Socket inode -> process, for the processes we may look into (our own).
#[cfg(target_os = "linux")]
pub fn inode_owners() -> HashMap<u64, u32> {
    let mut m = HashMap::new();
    for p in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = p.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        for fd in std::fs::read_dir(p.path().join("fd")).into_iter().flatten().flatten() {
            if let Ok(l) = std::fs::read_link(fd.path()) {
                let l = l.to_string_lossy();
                if let Some(i) = l.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse().ok()) {
                    m.entry(i).or_insert(pid);
                }
            }
        }
    }
    m
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_net(s: &str, proto: &str) -> Vec<(u64, Socket)> {
    s.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (local, local_port) = hex_addr(f.get(1)?)?;
            let (remote, remote_port) = hex_addr(f.get(2)?)?;
            let state = *f.get(3)?;
            let listening = if proto == "tcp" { state == "0A" } else { remote_port == 0 };
            // Keep established and listening sockets; skip ones being closed.
            if proto == "tcp" && state != "0A" && state != "01" {
                return None;
            }
            let ino = f.get(9)?.parse().ok()?;
            Some((ino, Socket { proto: proto.into(), local, local_port, remote, remote_port, listening, pid: None }))
        })
        .collect()
}

/// `0100007F:1F90` (IPv4) or 32 hex digits (IPv6), stored in host byte order.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn hex_addr(s: &str) -> Option<(String, u16)> {
    let (a, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let word = |i: usize| u32::from_str_radix(a.get(i * 8..i * 8 + 8)?, 16).ok();
    let ip = match a.len() {
        8 => std::net::Ipv4Addr::from(word(0)?.to_le_bytes()).to_string(),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?.to_le_bytes());
            }
            let ip = std::net::Ipv6Addr::from(b);
            ip.to_ipv4_mapped().map_or_else(|| ip.to_string(), |v4| v4.to_string())
        }
        _ => return None,
    };
    Some((ip, port))
}

// --------------------------------------------------------- macOS and Windows

/// `lsof -F` output: one field per line, its first letter naming it.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_lsof(s: &str) -> Vec<Socket> {
    let mut out: Vec<Socket> = Vec::new();
    let mut pid = None;
    let mut proto = String::new();
    let mut keep = Vec::new();
    for l in s.lines() {
        let Some(c) = l.chars().next() else { continue };
        let v = &l[c.len_utf8()..];
        match c {
            'p' => pid = v.parse().ok(),
            'P' => proto = v.to_ascii_lowercase(),
            'n' => {
                let (l, r) = v.split_once("->").unwrap_or((v, ""));
                let (local, local_port) = host_port(l);
                let (remote, remote_port) = host_port(r);
                let udp = proto == "udp";
                out.push(Socket { proto: proto.clone(), local, local_port, remote, remote_port, listening: udp && r.is_empty(), pid });
                keep.push(udp && local_port != 0);
            }
            'T' => {
                if let (Some(st), Some(last), Some(k)) = (v.strip_prefix("ST="), out.last_mut(), keep.last_mut()) {
                    last.listening = st == "LISTEN";
                    *k = st == "LISTEN" || st == "ESTABLISHED";
                }
            }
            _ => {}
        }
    }
    let mut it = keep.into_iter();
    out.retain(|_| it.next().unwrap_or(false));
    out
}

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_netstat(s: &str) -> Vec<Socket> {
    s.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let proto = match *f.first()? {
                "TCP" => "tcp",
                "UDP" => "udp",
                _ => return None,
            };
            let (local, local_port) = host_port(f.get(1)?);
            let (remote, remote_port) = host_port(f.get(2)?);
            let pid = f.last()?.parse().ok().filter(|p| *p != 0);
            // State names are translated on localized Windows; a listening socket has no remote port.
            let listening = remote_port == 0;
            if proto == "tcp" && !listening && f.get(3).is_some_and(|s| s.contains("WAIT") || s.contains("CLOS")) {
                return None;
            }
            Some(Socket { proto: proto.into(), local, local_port, remote, remote_port, listening, pid })
        })
        .collect()
}

/// `1.2.3.4:80`, `[::1]:80` or `*:80`.
fn host_port(s: &str) -> (String, u16) {
    let (h, p) = s.rsplit_once(':').unwrap_or((s, ""));
    let h = h.trim_start_matches('[').trim_end_matches(']');
    let h = match h {
        "*" => "0.0.0.0",
        h => h,
    };
    (h.to_string(), p.parse().unwrap_or(0))
}

// ----------------------------------------------------------------- traffic

/// How much of the traffic can be matched to a program on this OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    /// Linux: TCP connections of your own programs.
    TcpOwn,
    /// macOS: every process, through nettop.
    All,
    #[default]
    None,
}

/// Running byte counters, turned into per-process rates.
#[derive(Default)]
pub struct Traffic {
    last: HashMap<u64, (u64, u64)>,
    #[cfg(target_os = "linux")]
    owners: HashMap<u64, u32>,
    /// Connections whose owner we looked for and may not see.
    #[cfg(target_os = "linux")]
    foreign: std::collections::HashSet<u64>,
    at: Option<std::time::Instant>,
    rates: HashMap<u32, (f64, f64)>,
    coverage: Coverage,
}

impl Traffic {
    /// Bytes per second (received, sent) per process. Counting costs some work,
    /// so it is done at most every `every`; in between, the last answer stands.
    pub fn rates(&mut self, every: std::time::Duration) -> (Coverage, &HashMap<u32, (f64, f64)>) {
        if self.at.is_none_or(|t| t.elapsed() >= every) {
            self.update();
        }
        (self.coverage, &self.rates)
    }

    fn update(&mut self) {
        let counters = self.counters();
        let now = std::time::Instant::now();
        let secs = self.at.replace(now).map(|t| now.duration_since(t).as_secs_f64().max(0.05));
        self.rates.clear();
        let Some((coverage, rows)) = counters else {
            self.coverage = Coverage::None;
            return;
        };
        self.coverage = coverage;
        let mut next = HashMap::new();
        for (id, pid, rx, tx) in rows {
            let e = next.entry(id).or_insert((0u64, 0u64));
            e.0 += rx;
            e.1 += tx;
            let (Some(secs), Some(pid)) = (secs, pid) else { continue };
            // A connection first seen now moved all its bytes since the last look.
            let (prx, ptx) = self.last.get(&id).copied().unwrap_or((0, 0));
            let o = self.rates.entry(pid).or_default();
            o.0 += rx.saturating_sub(prx) as f64 / secs;
            o.1 += tx.saturating_sub(ptx) as f64 / secs;
        }
        self.last = next;
    }

    /// Forget the counters, e.g. after a pause.
    pub fn reset(&mut self) {
        self.last.clear();
        self.rates.clear();
        self.at = None;
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::type_complexity)]
    fn counters(&mut self) -> Option<(Coverage, Vec<(u64, Option<u32>, u64, u64)>)> {
        let crate::util::CmdOut::Ok(s) = crate::util::run("ss", &["-tineHO"], std::time::Duration::from_secs(3)) else { return None };
        let rows = parse_ss(&s);
        // Reading every process's open files is the costly part: do it only when a
        // connection appears that has not been looked up yet.
        if rows.iter().any(|r| !self.owners.contains_key(&r.0) && !self.foreign.contains(&r.0)) {
            self.owners = inode_owners();
            self.foreign = rows.iter().map(|r| r.0).filter(|i| !self.owners.contains_key(i)).collect();
        }
        Some((Coverage::TcpOwn, rows.into_iter().map(|(ino, rx, tx)| (ino, self.owners.get(&ino).copied(), rx, tx)).collect()))
    }

    #[cfg(target_os = "macos")]
    #[allow(clippy::type_complexity)]
    fn counters(&mut self) -> Option<(Coverage, Vec<(u64, Option<u32>, u64, u64)>)> {
        let args = ["-P", "-x", "-L", "1", "-J", "bytes_in,bytes_out"];
        let crate::util::CmdOut::Ok(s) = crate::util::run("nettop", &args, Duration::from_secs(5)) else { return None };
        let rows = parse_nettop(&s);
        (!rows.is_empty()).then(|| (Coverage::All, rows.into_iter().map(|(pid, rx, tx)| (u64::from(pid), Some(pid), rx, tx)).collect()))
    }

    #[cfg(windows)]
    #[allow(clippy::type_complexity)]
    fn counters(&mut self) -> Option<(Coverage, Vec<(u64, Option<u32>, u64, u64)>)> {
        None
    }
}

/// `ss -tineHO`: (inode, received, sent) per connection, without loopback.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_ss(s: &str) -> Vec<(u64, u64, u64)> {
    s.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let num = |k: &str| f.iter().find_map(|w| w.strip_prefix(k)).and_then(|v| v.parse::<u64>().ok());
            if is_loopback(&host_port(f.get(4)?).0) {
                return None;
            }
            Some((num("ino:")?, num("bytes_received:").unwrap_or(0), num("bytes_acked:").unwrap_or(0)))
        })
        .collect()
}

/// `nettop -P -x -L 1 -J bytes_in,bytes_out`: lines of `name.pid,in,out,`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_nettop(s: &str) -> Vec<(u32, u64, u64)> {
    s.lines()
        .filter_map(|l| {
            let mut f = l.trim_end_matches(',').rsplitn(3, ',');
            let tx = f.next()?.trim().parse().ok()?;
            let rx = f.next()?.trim().parse().ok()?;
            let pid = f.next()?.trim_end_matches(',').rsplit('.').next()?.parse().ok()?;
            Some((pid, rx, tx))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_net() {
        let s = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0 100 0 0 10 0\n\
                   1: 0500000A:C350 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 4243 1 0 20 4 30 10 -1\n\
                   2: 0500000A:C351 08080808:01BB 06 00000000:00000000 00:00000000 00000000  1000        0 0 1 0 20 4 30 10 -1\n";
        let v = parse_proc_net(s, "tcp");
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].0, v[0].1.local.as_str(), v[0].1.local_port, v[0].1.listening, v[0].1.exposed()), (4242, "127.0.0.1", 8080, true, false));
        assert_eq!((v[1].1.remote.as_str(), v[1].1.remote_port), ("8.8.8.8", 443));
        assert_eq!(hex_addr("00000000000000000000000001000000:0050").unwrap(), ("::1".to_string(), 80));
    }

    #[test]
    fn other_systems() {
        let l = parse_lsof("p12\nf3\nPTCP\nn127.0.0.1:3000\nTST=LISTEN\nf4\nPTCP\nn10.0.0.2:5000->1.1.1.1:443\nTST=ESTABLISHED\nf5\nPTCP\nn10.0.0.2:5001->1.1.1.1:443\nTST=CLOSE_WAIT\np13\nf1\nPUDP\nn*:5353\n");
        assert_eq!(l.len(), 3);
        assert!(l[0].listening && !l[0].exposed() && l[0].pid == Some(12));
        assert!(l[2].listening && l[2].exposed() && l[2].pid == Some(13));
        let n = parse_netstat("  Proto  Local Address          Foreign Address        State           PID\n  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       996\n  TCP    [::1]:49670            [::]:0                 ABH\u{d6}REN         5\n  TCP    10.0.0.2:5000          1.1.1.1:443            ESTABLISHED     77\n  TCP    10.0.0.2:5001          1.1.1.1:443            TIME_WAIT       0\n  UDP    0.0.0.0:5353           *:*                                    88\n");
        assert_eq!(n.len(), 4);
        assert!(n[0].exposed() && !n[1].exposed() && n[1].listening && !n[2].listening);
        assert_eq!(n[3].pid, Some(88));
        assert_eq!(parse_nettop(",bytes_in,bytes_out,\nlaunchd.1,0,0,\nGoogle Chrome He.432,1200,34,\n"), [(1, 0, 0), (432, 1200, 34)]);
    }

    #[test]
    fn ss_rows() {
        let s = "ESTAB 0 0 10.0.0.2:1 1.1.1.1:443 uid:1000 ino:77 sk:1 cubic bytes_sent:10 bytes_acked:9 bytes_received:500 x\n\
                 ESTAB 0 0 127.0.0.1:1 127.0.0.1:2 uid:1000 ino:78 sk:2 cubic bytes_acked:9 bytes_received:500\n\
                 ESTAB 0 0 10.0.0.2:3 1.1.1.1:443 ino:79 sk:3 cubic\n";
        assert_eq!(parse_ss(s), [(77, 500, 9), (79, 0, 0)]);
    }
}
