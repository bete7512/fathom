//! Small helpers: time, paths, running read-only commands, parsing sizes.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// A path as a string, with `/` separators on every OS.
pub fn path_str(p: &Path) -> String {
    let s = p.to_string_lossy();
    if cfg!(windows) {
        s.replace('\\', "/")
    } else {
        s.into_owned()
    }
}

/// `/x` or `C:/x`: a real path rather than a label like "/var/lib/docker (images)".
pub fn is_abs_path(s: &str) -> bool {
    s.starts_with('/') || crate::platform::drive_dev(s).is_some()
}

/// `path` is `dir` or inside it.
pub fn is_under(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir).is_some_and(|r| r.is_empty() || r.starts_with('/') || dir.ends_with('/'))
}

pub fn home_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"))
}

pub fn hostname() -> String {
    crate::platform::hostname()
}

/// Outcome of running an external, read-only command with fixed arguments.
pub enum CmdOut {
    Ok(String),
    NotInstalled,
    Failed(String),
}

/// A command that opens no console window on Windows.
pub(crate) fn command(prog: &str) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(prog);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c
}

/// Run a fixed command (no shell) with a timeout and return its stdout.
pub fn run(prog: &str, args: &[&str], timeout: Duration) -> CmdOut {
    let child = command(prog)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return CmdOut::NotInstalled,
        Err(e) => return CmdOut::Failed(e.to_string()),
    };
    // Read while it runs: a program blocks once the pipe is full.
    fn drain(p: Option<impl std::io::Read + Send + 'static>) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(mut p) = p {
                let _ = p.read_to_end(&mut v);
            }
            v
        })
    }
    let (stdout, stderr) = (drain(child.stdout.take()), drain(child.stderr.take()));
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return CmdOut::Failed(format!("{prog} timed out"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return CmdOut::Failed(e.to_string()),
        }
    };
    if status.success() {
        CmdOut::Ok(String::from_utf8_lossy(&stdout.join().unwrap_or_default()).into_owned())
    } else {
        CmdOut::Failed(String::from_utf8_lossy(&stderr.join().unwrap_or_default()).trim().to_string())
    }
}

/// Parse sizes like `1.2G`, `512M`, `3.4 GB`, `100K`, `12B`, `1.5GiB` into bytes.
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let split = s.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: f64 = num.parse().ok()?;
    let unit = unit.trim().trim_end_matches("iB").trim_end_matches('B').to_ascii_uppercase();
    let mul: f64 = match unit.as_str() {
        "" => 1.0,
        "K" => 1024.0,
        "M" => 1024.0_f64.powi(2),
        "G" => 1024.0_f64.powi(3),
        "T" => 1024.0_f64.powi(4),
        "P" => 1024.0_f64.powi(5),
        _ => return None,
    };
    Some((n * mul) as u64)
}

pub fn human(bytes: u64) -> String {
    const U: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1000.0 && i < U.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

pub fn file_mtime(p: &Path) -> Option<i64> {
    std::fs::symlink_metadata(p).ok().map(|m| crate::platform::mtime(&m))
}

/// Quote a path for display in a suggested command (POSIX shell, or PowerShell
/// on Windows; both use single quotes, with different escaping).
pub fn shq(s: &str) -> String {
    if s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-~+:@".contains(c)) {
        s.to_string()
    } else if cfg!(windows) {
        format!("'{}'", s.replace('\'', "''"))
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn long_output_does_not_hang() {
        let CmdOut::Ok(s) = run("seq", &["1", "100000"], Duration::from_secs(10)) else { panic!("failed") };
        assert_eq!(s.lines().count(), 100_000);
    }
    #[test]
    fn sizes() {
        assert_eq!(parse_size("1.5G"), Some(1610612736));
        assert_eq!(parse_size("512M"), Some(536870912));
        assert_eq!(parse_size("3 GB"), Some(3221225472));
        assert_eq!(parse_size("100K"), Some(102400));
        assert_eq!(parse_size("12B"), Some(12));
        assert_eq!(parse_size("2GiB"), Some(2147483648));
        assert_eq!(parse_size("x"), None);
        assert_eq!(human(15_100_000_000), "15.1 GB");
        assert_eq!(shq("/a b"), "'/a b'");
    }
}
