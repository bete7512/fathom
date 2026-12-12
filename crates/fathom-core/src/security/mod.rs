//! A read-only second opinion on security: what starts by itself, what runs from
//! odd places, what listens to the network, and whether the system's own
//! protection is on.
//!
//! It is not an antivirus. It never removes, blocks or stops anything, sends
//! nothing anywhere, and says what it could not check.

pub mod clamav;
pub mod files;
pub mod processes;
pub mod protection;
pub mod startup;

use crate::util::{now_unix, run, CmdOut};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Legitimate software hardly ever does this.
    High,
    /// Unusual; there is often an innocent reason.
    Medium,
    /// Common, but worth a look.
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    /// Stable between checks, so "I trust this" is remembered.
    pub id: String,
    pub confidence: Confidence,
    pub title: String,
    /// Why this stands out, and the innocent explanation if there is a common one.
    pub why: String,
    /// What was seen: (label, value).
    pub evidence: Vec<(String, String)>,
    /// How to look closer. Shown as text, never run.
    pub inspect: Option<String>,
    /// How to remove it if it is unwanted. Shown as text, never run.
    pub remove: Option<String>,
    #[serde(default)]
    pub trusted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupItem {
    pub id: String,
    /// "Service", "Scheduled job", "Login item", "Shell profile", "SSH key"...
    pub kind: String,
    pub name: String,
    /// What it runs.
    pub command: String,
    /// The file or registry key that defines it.
    pub defined_in: String,
    /// The program it starts, when that is a file.
    pub target: Option<String>,
    /// Runs for the whole computer rather than just this person.
    pub system_wide: bool,
    /// Came with the operating system or an installed package.
    pub packaged: bool,
    /// Who signed the program (macOS, Windows), "unsigned", or unknown.
    pub signed: Option<String>,
    pub modified: Option<i64>,
    /// Appeared or changed since the person last looked.
    #[serde(default)]
    pub new: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Listener {
    pub port: u16,
    pub proto: String,
    pub address: String,
    /// Other computers can reach it, unless a firewall is in the way.
    pub exposed: bool,
    pub program: Option<String>,
    pub pid: Option<u32>,
    /// What usually uses this port.
    pub about: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    On,
    Off,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Protection {
    pub name: String,
    pub state: State,
    pub detail: String,
    /// What to do about it when it is off.
    pub advice: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub checked_at: i64,
    pub duration_ms: u64,
    pub alerts: Vec<Alert>,
    pub startup: Vec<StartupItem>,
    pub listeners: Vec<Listener>,
    pub protection: Vec<Protection>,
    /// What this check could not see.
    pub limits: Vec<String>,
    pub processes: usize,
    pub clamav: bool,
}

pub(crate) fn alert(id: String, confidence: Confidence, title: impl Into<String>, why: impl Into<String>) -> Alert {
    Alert { id, confidence, title: title.into(), why: why.into(), evidence: vec![], inspect: None, remove: None, trusted: false }
}

impl Alert {
    pub(crate) fn saw(mut self, label: &str, value: impl Into<String>) -> Self {
        let v: String = value.into();
        if !v.is_empty() {
            self.evidence.push((label.into(), v));
        }
        self
    }
    pub(crate) fn inspect(mut self, c: impl Into<String>) -> Self {
        self.inspect = Some(c.into());
        self
    }
    pub(crate) fn remove(mut self, c: impl Into<String>) -> Self {
        self.remove = Some(c.into());
        self
    }
}

/// Hide passwords and keys in a command line before it is shown or stored.
pub(crate) fn mask_secrets(cmd: &str) -> String {
    static R: std::sync::OnceLock<[regex::Regex; 2]> = std::sync::OnceLock::new();
    let [key, url] = R.get_or_init(|| {
        [
            regex::Regex::new(r#"(?i)((?:^|[\s"'])[-/]*[\w-]*(?:pass|passwd|password|pwd|token|secret|api[-_]?key|apikey|auth[-_]?key|credentials?)(?:=|:|\s+))("[^"]*"|'[^']*'|[^\s"']+)"#).expect("pattern"),
            regex::Regex::new(r"(://[^\s/:@]*:)[^\s/@]+(@)").expect("pattern"),
        ]
    });
    let s = url.replace_all(cmd, "${1}••••${2}");
    key.replace_all(&s, "${1}••••").into_owned()
}

/// What the background watch looks at: programs and startup entries only.
pub fn quick() -> anyhow::Result<(Vec<Alert>, Vec<StartupItem>)> {
    let sockets = crate::perf::net::sockets();
    let mut a = processes::alerts(&processes::list()?, &sockets);
    let s = startup::list();
    a.extend(startup::alerts(&s));
    Ok((a, s))
}

/// Run the whole check. `step` is told what is being looked at.
pub fn check(cancel: &AtomicBool, step: &mut dyn FnMut(&str)) -> anyhow::Result<Report> {
    let t = std::time::Instant::now();
    let mut r = Report {
        checked_at: now_unix(),
        duration_ms: 0,
        alerts: vec![],
        startup: vec![],
        listeners: vec![],
        protection: vec![],
        limits: vec![],
        processes: 0,
        clamav: clamav::available().is_some(),
    };
    let stop = || cancel.load(Relaxed);

    step("Running programs");
    let sockets = crate::perf::net::sockets();
    let procs = processes::list()?;
    r.processes = procs.len();
    r.alerts.extend(processes::alerts(&procs, &sockets));
    r.listeners = processes::listeners(&procs, &sockets);
    if stop() {
        anyhow::bail!("cancelled");
    }

    step("What starts by itself");
    r.startup = startup::list();
    r.alerts.extend(startup::alerts(&r.startup));
    if stop() {
        anyhow::bail!("cancelled");
    }

    step("Files in unusual places");
    let (found, complete) = files::alerts(cancel);
    r.alerts.extend(found);
    if !complete {
        r.limits.push("There is so much software installed that not every program folder could be looked at in time.".into());
    }
    if stop() {
        anyhow::bail!("cancelled");
    }

    step("Built-in protection");
    r.protection = protection::status();

    let hidden = procs.iter().filter(|p| p.exe.is_empty() && !p.kernel).count();
    if hidden > 0 {
        r.limits.push(format!("{hidden} programs run as another user (mostly the system), so their files could not be checked without administrator rights."));
    }
    if cfg!(target_os = "macos") {
        r.limits.push("Login items added in System Settings are not listed: macOS shows them only to administrators.".into());
    }
    r.limits.push("This finds unusual things, not every threat. It does not compare files with a virus database unless you run the ClamAV scan.".into());

    let mut seen = HashSet::new();
    r.alerts.retain(|a| seen.insert(a.id.clone()));
    r.alerts.sort_by(|a, b| a.confidence.cmp(&b.confidence).then(a.title.cmp(&b.title)));
    r.duration_ms = t.elapsed().as_millis() as u64;
    Ok(r)
}

/// Which of these files belong to an installed package (Debian and RPM systems).
/// Files missing from the answer are unknown to the package manager.
pub(crate) fn packaged(paths: &[String]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if !cfg!(target_os = "linux") || paths.is_empty() {
        return out;
    }
    // On merged-/usr systems a package may list /bin/x for what is /usr/bin/x.
    let alt = |p: &str| p.strip_prefix("/usr").filter(|r| ["/bin/", "/sbin/", "/lib"].iter().any(|d| r.starts_with(d))).map(str::to_string);
    for chunk in paths.chunks(200) {
        let mut args = vec!["-S".to_string()];
        args.extend(chunk.iter().filter(|p| p.starts_with('/')).cloned());
        args.extend(chunk.iter().filter_map(|p| alt(p)));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        // dpkg-query fails if any file is unknown, but still prints the others.
        if let Some(s) = output_even_if_failed("dpkg-query", &args) {
            for l in s.lines() {
                if let Some((pkg, file)) = l.split_once(": ") {
                    let hit = chunk.iter().find(|p| p.as_str() == file || alt(p).as_deref() == Some(file));
                    if let Some(p) = hit {
                        out.insert(p.clone(), pkg.split([',', ':']).next().unwrap_or(pkg).to_string());
                    }
                }
            }
        } else {
            for p in chunk {
                if let CmdOut::Ok(s) = run("rpm", &["-qf", "--qf", "%{NAME}", p], Duration::from_secs(5)) {
                    out.insert(p.clone(), s);
                }
            }
        }
    }
    out
}

/// Output of a fixed, read-only command whose exit code does not matter.
pub(crate) fn output_even_if_failed(prog: &str, args: &[&str]) -> Option<String> {
    crate::util::command(prog).args(args).env("LC_ALL", "C").stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Run a fixed PowerShell query and parse its JSON (Windows).
pub(crate) fn powershell(script: &str) -> Option<serde_json::Value> {
    let s = format!("[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; {script} | ConvertTo-Json -Depth 3 -Compress");
    match run("powershell", &["-NoProfile", "-NonInteractive", "-Command", &s], Duration::from_secs(60)) {
        CmdOut::Ok(o) => serde_json::from_str(o.trim().trim_start_matches('\u{feff}')).ok(),
        _ => None,
    }
}

/// PowerShell gives one object or an array of them.
pub(crate) fn rows(v: serde_json::Value) -> Vec<serde_json::Value> {
    match v {
        serde_json::Value::Array(a) => a,
        serde_json::Value::Null => vec![],
        o => vec![o],
    }
}

/// Who signed these programs, on systems that sign programs.
pub(crate) fn signatures(paths: &[String]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if cfg!(target_os = "macos") {
        for p in paths.iter().take(80) {
            // codesign writes its answer to stderr.
            let Ok(o) = crate::util::command("codesign").args(["-dv", "--verbose=2", p]).output() else { break };
            out.insert(p.clone(), parse_codesign(&String::from_utf8_lossy(&o.stderr)));
        }
    } else if cfg!(windows) {
        for chunk in paths.chunks(60) {
            let list = chunk.iter().map(|p| format!("'{}'", p.replace('\'', "''"))).collect::<Vec<_>>().join(",");
            let q = format!("@({list}) | Where-Object {{ Test-Path -LiteralPath $_ }} | ForEach-Object {{ $p=$_; $s=Get-AuthenticodeSignature -LiteralPath $p; [pscustomobject]@{{ p=$p; ok=($s.Status -eq 'Valid'); by=[string]$s.SignerCertificate.Subject }} }}");
            for v in powershell(&q).map(rows).unwrap_or_default() {
                let Some(p) = v["p"].as_str() else { continue };
                let by = v["by"].as_str().and_then(|s| s.split("CN=").nth(1)).map(|s| s.trim_start_matches('"').split([',', '"']).next().unwrap_or("").to_string());
                out.insert(p.to_string(), if v["ok"] == true { by.unwrap_or_else(|| "signed".into()) } else { "unsigned".into() });
            }
        }
    }
    out
}

fn parse_codesign(s: &str) -> String {
    if s.contains("not signed at all") {
        return "unsigned".into();
    }
    if s.contains("Signature=adhoc") {
        return "unsigned (made on this computer)".into();
    }
    let who = s.lines().find_map(|l| l.strip_prefix("Authority=")).unwrap_or("signed");
    if matches!(who, "Software Signing" | "macOS Software Signing") { "Apple".into() } else { who.trim_start_matches("Developer ID Application: ").to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_masked() {
        let m = mask_secrets("/usr/bin/nats -m 8222 --user admin --pass 123456 -x");
        assert_eq!(m, "/usr/bin/nats -m 8222 --user admin --pass •••• -x");
        assert_eq!(mask_secrets("run --token=abc DB_PASSWORD='a b' end"), "run --token=•••• DB_PASSWORD=•••• end");
        assert_eq!(mask_secrets("sync postgres://me:hunter2@db/x"), "sync postgres://me:••••@db/x");
        assert_eq!(mask_secrets("ca --password-file /etc/ca/.pass"), "ca --password-file /etc/ca/.pass");
        assert_eq!(mask_secrets("/usr/bin/passwd-helper --start"), "/usr/bin/passwd-helper --start");
    }

    #[test]
    fn codesign() {
        assert_eq!(parse_codesign("x: code object is not signed at all"), "unsigned");
        assert_eq!(parse_codesign("Executable=/x\nAuthority=Developer ID Application: Slack Technologies (ABC)\nAuthority=Apple Root CA\n"), "Slack Technologies (ABC)");
        assert_eq!(parse_codesign("Authority=Software Signing\n"), "Apple");
        assert_eq!(parse_codesign("Authority=macOS Software Signing\n"), "Apple");
    }
}
