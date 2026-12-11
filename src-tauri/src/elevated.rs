//! Root scans through pkexec and the read-only `fathom-helper`.
//!
//! The Tauri app itself never runs as root. The helper prints JSON and nothing
//! else; closing its stdin cancels it.

use fathom_core::scan::Elevated;
use fathom_core::Progress;
use std::path::PathBuf;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{ChildStdin, Command};

pub const INSTALLED_HELPER: &str = "/usr/lib/fathom/fathom-helper";

/// Installed helper first (the polkit policy names that path), then one next to
/// the app binary (development builds).
pub fn helper_path() -> Option<PathBuf> {
    let installed = PathBuf::from(INSTALLED_HELPER);
    if installed.is_file() {
        return Some(installed);
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    for cand in [dir.join("fathom-helper"), dir.join("../release/fathom-helper"), dir.join("../debug/fathom-helper")] {
        if cand.is_file() {
            return cand.canonicalize().ok();
        }
    }
    None
}

/// Start the helper. Returns the stdin handle (drop it to cancel) and a future for the result.
pub async fn run(
    roots: &[String],
    min_dir_bytes: u64,
    docker_root: Option<String>,
    progress: impl Fn(Progress) + Send + 'static,
    stdin_slot: &std::sync::Mutex<Option<ChildStdin>>,
) -> anyhow::Result<Elevated> {
    let helper = helper_path().ok_or_else(|| {
        anyhow::anyhow!("fathom-helper was not found. Install the .deb package, or build it with `cargo build -p fathom-helper`.")
    })?;
    let mut cmd = Command::new("pkexec");
    cmd.arg(&helper)
        .arg("scan")
        .arg("--cancel-on-eof")
        .arg("--min-dir-bytes")
        .arg(min_dir_bytes.to_string());
    if let Some(d) = docker_root {
        cmd.arg("--docker-root").arg(d);
    }
    cmd.args(roots)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| anyhow::anyhow!("could not start pkexec: {e}"))?;
    *stdin_slot.lock().unwrap() = child.stdin.take();

    let stderr = child.stderr.take().expect("piped");
    let err_task = tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        let mut other = Vec::new();
        while let Ok(Some(line)) = lines.next_line().await {
            match serde_json::from_str::<Progress>(&line) {
                Ok(p) => progress(p),
                Err(_) => other.push(line),
            }
        }
        other
    });
    let mut out = String::new();
    child.stdout.take().expect("piped").read_to_string(&mut out).await?;
    let status = child.wait().await?;
    let stderr_text = err_task.await.unwrap_or_default().join("\n");
    stdin_slot.lock().unwrap().take();
    match status.code() {
        Some(0) => Ok(serde_json::from_str(out.trim())?),
        Some(126) => anyhow::bail!("Authorization was cancelled."),
        Some(127) => anyhow::bail!("Not authorized to run the root helper. {stderr_text}"),
        _ => anyhow::bail!("Root helper failed ({status}). {stderr_text}"),
    }
}
