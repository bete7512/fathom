//! CI smoke test on each OS: discover filesystems, walk the home folder, run the
//! probes and rules, and check the result hangs together. Reads only.
//!
//!   cargo run -p fathom-core --example scan_smoke

use fathom_core::mounts::real_mounts;
use fathom_core::probes::{self, Ctx};
use fathom_core::rules::{evaluate, RuleConfig};
use fathom_core::util::{home_dir, human};
use fathom_core::walk::{walk, WalkOptions};
use std::sync::atomic::AtomicBool;

fn main() -> anyhow::Result<()> {
    let mounts = real_mounts();
    println!("{} filesystems ({}):", mounts.len(), fathom_core::platform::OS);
    for m in &mounts {
        println!("  {} {} {}: {} used of {}", m.mount_point, m.fstype, m.source, human(m.used), human(m.total));
        anyhow::ensure!(m.total >= m.used, "used > total on {}", m.mount_point);
    }
    anyhow::ensure!(!mounts.is_empty(), "no filesystems found");

    let home = home_dir();
    let mut o = WalkOptions::new(&home);
    o.watch = probes::watch_paths();
    let cancel = AtomicBool::new(false);
    let w = walk(&o, &cancel, |_| {})?;
    println!("home: {} files, {} dirs, {} ({} denied)", w.files, w.dirs, human(w.bytes), w.permission_denied);
    anyhow::ensure!(w.files > 0 && w.bytes > 0, "walked nothing");
    let root = w.dirs_kept.iter().find(|d| d.depth == 0).expect("root dir record");
    anyhow::ensure!(root.size == w.bytes, "root total {} != walk total {}", root.size, w.bytes);

    let walks = vec![w];
    let mut ctx = Ctx::new(&mounts, &walks);
    ctx.find_duplicates = true;
    let reports = probes::run_sync(&ctx, &cancel, |_, _| {});
    for r in &reports {
        println!("  probe {:<16} {:?} items={}", r.id, r.status, r.items.len());
        if r.duration_ms > 300 {
            println!("    took {} ms", r.duration_ms);
        }
    }
    let findings = evaluate(&RuleConfig::default(), &reports);
    println!("{} findings", findings.len());
    for f in findings.iter().filter(|f| f.rule.starts_with("unused.")).take(12).chain(findings.iter().take(6)) {
        println!("  {:?} {} {} -> {:?}", f.safety, human(f.reclaimable), f.path, f.command);
    }
    Ok(())
}
