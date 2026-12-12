//! Runs ClamAV, if the person installed it, on the folders where downloads land.
//! ClamAV is told only to look: never to move or remove.

use super::{alert, processes::file_look, Alert, Confidence::*};
use crate::util::{home_dir, path_str, shq};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

pub fn available() -> Option<&'static str> {
    ["clamscan"].into_iter().find(|p| matches!(crate::util::run(p, &["--version"], std::time::Duration::from_secs(20)), crate::util::CmdOut::Ok(_)))
}

pub fn folders() -> Vec<String> {
    let mut v: Vec<String> = dirs::download_dir().iter().chain(dirs::desktop_dir().iter()).map(|p| path_str(p)).collect();
    v.push(path_str(&home_dir().join(".local/bin")));
    v.push(path_str(&std::env::temp_dir()));
    v.retain(|p| std::path::Path::new(p).is_dir());
    v
}

/// Scan `folders` and return what ClamAV recognised.
pub fn scan(folders: &[String], cancel: &AtomicBool) -> anyhow::Result<Vec<Alert>> {
    let prog = available().ok_or_else(|| anyhow::anyhow!("ClamAV is not installed."))?;
    let mut child = crate::util::command(prog)
        .args(["--recursive", "--infected", "--no-summary", "--stdout", "--max-filesize=200M", "--max-scansize=400M"])
        .args(folders)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    // Read on another thread: a full pipe would stop ClamAV.
    let mut pipe = child.stdout.take().expect("piped");
    let reader = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = std::io::Read::read_to_end(&mut pipe, &mut s);
        String::from_utf8_lossy(&s).into_owned()
    });
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if cancel.load(Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("Stopped.");
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    let text = reader.join().unwrap_or_default();
    let found = parse(&text);
    // 0: clean, 1: found something, 2: an error such as a missing database.
    if status.code() == Some(2) && found.is_empty() {
        anyhow::bail!("ClamAV could not finish. Its virus database may be missing: run `sudo freshclam` and try again.");
    }
    Ok(found)
}

/// `/path/file: Win.Test.EICAR_HDB-1 FOUND`
fn parse(s: &str) -> Vec<Alert> {
    s.lines()
        .filter_map(|l| {
            let (path, name) = l.strip_suffix(" FOUND")?.rsplit_once(": ")?;
            let test = name.to_ascii_lowercase().contains("eicar");
            let pua = name.starts_with("PUA.");
            let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
            let why = if test { "The harmless EICAR file, used to test virus scanners." } else if pua { "ClamAV calls this potentially unwanted: not a virus, but often installed without asking." } else { "This file matches ClamAV's list of known malware." };
            Some(
                alert(format!("clamav:{path}"), if test || pua { Low } else { High }, format!("ClamAV recognised {file}"), why)
                    .saw("Detected as", name)
                    .saw("File", path)
                    .inspect(file_look(path))
                    .remove(if cfg!(windows) { format!("Remove-Item {}", shq(path)) } else { format!("rm {}", shq(path)) }),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output() {
        let v = parse("/home/a/Downloads/a: b.exe: Win.Trojan.Agent-1 FOUND\nLibClamAV Warning: x\n/tmp/e.txt: Win.Test.EICAR_HDB-1 FOUND\n");
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].confidence, v[0].evidence[1].1.as_str()), (High, "/home/a/Downloads/a: b.exe"));
        assert_eq!(v[1].confidence, Low);
    }
}
