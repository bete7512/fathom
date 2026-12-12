//! CI smoke test on each OS: run the security check and print what it found.
//!
//!   cargo run -p fathom-core --example security_smoke

use fathom_core::security;
use std::sync::atomic::AtomicBool;

fn main() -> anyhow::Result<()> {
    let r = security::check(&AtomicBool::new(false), &mut |s| println!("- {s}"))?;
    println!("{} ms, {} processes", r.duration_ms, r.processes);
    for a in &r.alerts {
        println!("{:?}: {}\n    {:?}", a.confidence, a.title, a.evidence);
    }
    println!("{} startup entries, {} not from a package:", r.startup.len(), r.startup.iter().filter(|s| !s.packaged).count());
    for s in r.startup.iter().filter(|s| !s.packaged).take(25) {
        println!("  {} | {} | {} | {:?}", s.kind, s.name, s.command.chars().take(90).collect::<String>(), s.signed);
    }
    println!("{} listeners, {} reachable from outside", r.listeners.len(), r.listeners.iter().filter(|l| l.exposed).count());
    for p in &r.protection {
        println!("  {}: {:?} ({})", p.name, p.state, p.detail);
    }
    for l in &r.limits {
        println!("limit: {l}");
    }
    anyhow::ensure!(r.processes > 5, "no processes");
    anyhow::ensure!(!r.protection.is_empty(), "no protection status");
    Ok(())
}
