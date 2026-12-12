//! CI smoke test on each OS: take a few live readings and check they hang together.
//!
//!   cargo run -p fathom-core --example perf_smoke [readings]

use fathom_core::perf::{net, Monitor};
use fathom_core::util::human;

fn main() -> anyhow::Result<()> {
    let n: u32 = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(3);
    let net_too = std::env::args().nth(2).is_some();
    let mut m = Monitor::new()?;
    m.set_containers(tokio::runtime::Runtime::new()?.block_on(fathom_core::probes::docker::names()));
    let mut s = m.sample(&[], net_too);
    for _ in 1..n {
        std::thread::sleep(std::time::Duration::from_millis(2000));
        let t = std::time::Instant::now();
        s = m.sample(&[], net_too);
        println!("reading took {:?}", t.elapsed());
    }
    let mem = &s.memory;
    println!("cpu {:.1}% of {} cores, {} MHz, {:?} °C, load {:?}", s.cpu.usage, s.cpu.cores.len(), s.cpu.mhz, s.cpu.temp, s.cpu.load);
    println!("memory {} of {} used, cache {}, swap {} of {}", human(mem.used), human(mem.total), human(mem.cache), human(mem.swap_used), human(mem.swap_total));
    println!("disk r {}/s w {}/s, net rx {}/s tx {}/s {:?}", human(s.disk.read as u64), human(s.disk.write as u64), human(s.net.rx as u64), human(s.net.tx as u64), s.net.coverage);
    println!("{} processes in {} apps", s.processes, s.apps.len());
    let mut a = s.apps.clone();
    let row = |a: &fathom_core::perf::App| println!("  {:<34} {:?} cpu {:>5.1}% mem {:>9} swap {:>9} net {:>8}/s x{} {}", a.name, a.kind, a.cpu, human(a.memory), human(a.swap), human((a.rx + a.tx) as u64), a.processes, a.started_by.as_deref().map(|b| format!("from {b}")).unwrap_or_default());
    a.iter().take(8).for_each(row);
    a.sort_by_key(|a| std::cmp::Reverse(a.memory));
    println!("by memory:");
    a.iter().take(16).for_each(row);
    println!("sum of apps: {}", human(a.iter().map(|a| a.memory).sum()));
    for x in &s.advice {
        println!("{:?}: {} | {} | {}", x.level, x.title, x.detail, x.action);
    }
    let socks = net::sockets();
    println!("{} sockets, {} listening, {} with a known owner", socks.len(), socks.iter().filter(|s| s.listening).count(), socks.iter().filter(|s| s.pid.is_some()).count());
    anyhow::ensure!(mem.total > 0 && mem.used <= mem.total, "memory numbers");
    anyhow::ensure!(s.processes > 5 && !s.apps.is_empty(), "no processes");
    anyhow::ensure!(!socks.is_empty(), "no sockets");
    Ok(())
}
