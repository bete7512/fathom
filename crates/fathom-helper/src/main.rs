//! fathom-helper: the only part of Fathom that may run as root (via pkexec).
//!
//! It reads; it never writes, deletes or changes anything. It accepts a fixed set
//! of subcommands, prints one JSON document on stdout and progress lines on stderr.
//! With --cancel-on-eof, closing its stdin cancels a running scan.
//!
//!   fathom-helper facts
//!   fathom-helper scan [--cancel-on-eof] [--min-dir-bytes N] [--docker-root PATH] MOUNT...

use fathom_core::mounts::real_mounts;
use fathom_core::probes::hidden::root_facts;
use fathom_core::scan::{walk_roots, Elevated, ScanOptions};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Under pkexec, point HOME at the invoking user's home so home-relative paths
/// (caches, Downloads) match the user's own scan.
#[cfg(not(unix))]
fn adopt_invoking_user_home() {}

#[cfg(unix)]
fn adopt_invoking_user_home() {
    let Some(uid) = std::env::var("PKEXEC_UID").ok().and_then(|s| s.parse::<u32>().ok()) else { return };
    unsafe {
        let pw = libc::getpwuid(uid);
        if !pw.is_null() && !(*pw).pw_dir.is_null() {
            let dir = std::ffi::CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned();
            std::env::set_var("HOME", dir);
        }
    }
}

fn usage() -> ! {
    eprintln!("usage: fathom-helper facts | fathom-helper scan [--cancel-on-eof] [--min-dir-bytes N] [--docker-root PATH] MOUNT...");
    std::process::exit(2);
}

fn main() -> anyhow::Result<()> {
    adopt_invoking_user_home();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else { usage() };
    let mounts = real_mounts();
    let out = match cmd.as_str() {
        "facts" => serde_json::to_string(&root_facts(&mounts))?,
        "scan" => {
            let mut opts = ScanOptions::default();
            let mut docker_root: Option<String> = None;
            let mut roots = Vec::new();
            let mut cancel_on_eof = false;
            let mut it = args.iter().skip(1);
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--min-dir-bytes" => opts.min_dir_bytes = it.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage()),
                    "--cancel-on-eof" => cancel_on_eof = true,
                    "--docker-root" => docker_root = Some(it.next().cloned().unwrap_or_else(|| usage())),
                    s if s.starts_with('-') => usage(),
                    s => roots.push(s.to_string()),
                }
            }
            // Only real mount points may be walked.
            for r in &roots {
                if !mounts.iter().any(|m| &m.mount_point == r) {
                    eprintln!("not a mounted filesystem: {r}");
                    std::process::exit(2);
                }
            }
            if roots.is_empty() {
                roots = mounts.iter().map(|m| m.mount_point.clone()).collect();
            }
            if let Some(d) = &docker_root {
                if !d.starts_with('/') {
                    usage();
                }
            }

            let cancel = Arc::new(AtomicBool::new(false));
            let c2 = cancel.clone();
            if cancel_on_eof { std::thread::spawn(move || {
                let mut buf = [0u8; 64];
                let mut stdin = std::io::stdin();
                loop {
                    match stdin.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                c2.store(true, Ordering::Relaxed);
            }); }

            let progress = |p: fathom_core::Progress| {
                if let Ok(line) = serde_json::to_string(&p) {
                    let mut e = std::io::stderr().lock();
                    let _ = writeln!(e, "{line}");
                }
            };
            let mut walks = walk_roots(&opts, &roots, docker_root.as_deref(), &cancel, &progress);
            for w in &mut walks {
                w.elevated = true;
            }
            let facts = if cancel.load(Ordering::Relaxed) { None } else { Some(root_facts(&mounts)) };
            serde_json::to_string(&Elevated { walks, facts })?
        }
        _ => usage(),
    };
    let mut so = std::io::stdout().lock();
    so.write_all(out.as_bytes())?;
    so.write_all(b"\n")?;
    Ok(())
}
