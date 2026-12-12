//! Whether the system's own protection is on. Reported, never changed.

use super::{output_even_if_failed, powershell, rows, Protection, State};
use crate::util::{run, CmdOut};
use std::path::Path;
use std::time::Duration;

const T: Duration = Duration::from_secs(15);

fn p(name: &str, on: Option<bool>, yes: &str, no: &str, advice: &str) -> Protection {
    let (state, detail) = match on {
        Some(true) => (State::On, yes.to_string()),
        Some(false) => (State::Off, no.to_string()),
        None => (State::Unknown, "Could not be read without administrator rights.".to_string()),
    };
    Protection { name: name.into(), detail, advice: (state == State::Off).then(|| advice.to_string()), state }
}

pub fn status() -> Vec<Protection> {
    if cfg!(target_os = "linux") {
        linux()
    } else if cfg!(target_os = "macos") {
        macos()
    } else {
        windows()
    }
}

fn read(f: &str) -> Option<String> {
    std::fs::read_to_string(f).ok()
}

fn linux() -> Vec<Protection> {
    let mut v = Vec::new();

    let ufw = read("/etc/ufw/ufw.conf").map(|s| s.lines().any(|l| l.trim().eq_ignore_ascii_case("ENABLED=yes")));
    let firewalld = output_even_if_failed("systemctl", &["is-active", "firewalld"]).is_some_and(|s| s.trim() == "active");
    v.push(p("Firewall", if firewalld { Some(true) } else { ufw }, "Blocks connections you did not ask for.", "Other computers on your network can reach the programs listed under Open ports.", "sudo ufw enable   # allow SSH first if you use it: sudo ufw allow ssh"));

    let updates = read("/etc/apt/apt.conf.d/20auto-upgrades").map(|s| auto_updates(&s));
    if let Some(u) = updates {
        v.push(p("Automatic security updates", Some(u), "Security fixes are installed by themselves.", "Security fixes wait until you install them.", "sudo dpkg-reconfigure -plow unattended-upgrades"));
    }
    if Path::new("/var/run/reboot-required").exists() {
        v.push(p("Installed updates in use", Some(false), "", "An update needs a restart before it protects you.", "Restart the computer when it suits you."));
    }

    let root = match run("findmnt", &["-no", "SOURCE", "/"], T) {
        CmdOut::Ok(s) => Some(s.trim().split('[').next().unwrap_or("").to_string()),
        _ => None,
    };
    let crypt = root.and_then(|r| match run("lsblk", &["-nso", "TYPE", &r], T) {
        CmdOut::Ok(s) => Some(s.lines().any(|l| l.trim() == "crypt")),
        _ => None,
    });
    v.push(p("Disk encryption", crypt, "Your files cannot be read if the computer is stolen.", "Anyone who takes the disk out can read your files.", "It can only be turned on when installing the system. Until then, encrypt the files that matter most."));

    let sb = std::fs::read_dir("/sys/firmware/efi/efivars").ok().and_then(|d| d.flatten().find(|e| e.file_name().to_string_lossy().starts_with("SecureBoot-"))).and_then(|e| std::fs::read(e.path()).ok()).and_then(|b| b.last().map(|x| *x == 1));
    if sb.is_some() {
        v.push(p("Secure Boot", sb, "Only trusted software can start before the system.", "Software that starts before the system is not checked.", "Turn it on in the firmware (BIOS) settings. Some graphics drivers need an extra step."));
    }
    if let Some(a) = read("/sys/module/apparmor/parameters/enabled") {
        v.push(p("App confinement (AppArmor)", Some(a.trim() == "Y"), "Limits what some programs can reach if they are attacked.", "Programs are not limited if they are attacked.", "sudo systemctl enable --now apparmor"));
    }
    if let CmdOut::Ok(s) = run("gsettings", &["get", "org.gnome.desktop.screensaver", "lock-enabled"], T) {
        v.push(p("Screen lock", Some(s.trim() == "true"), "The screen asks for your password after a break.", "Anyone can use the computer when you walk away.", "Settings > Privacy & Security > Screen Lock"));
    }
    v
}

fn auto_updates(s: &str) -> bool {
    s.lines().map(str::trim).filter(|l| !l.starts_with("//")).any(|l| l.starts_with("APT::Periodic::Unattended-Upgrade") && !l.contains("\"0\""))
}

fn macos() -> Vec<Protection> {
    let has = |prog: &str, args: &[&str], yes: &str, no: &str| {
        let s = output_even_if_failed(prog, args)?;
        if s.contains(yes) { Some(true) } else if s.contains(no) { Some(false) } else { None }
    };
    let mut v = vec![
        p("Gatekeeper", has("spctl", &["--status"], "enabled", "disabled"), "macOS checks programs before they open for the first time.", "Programs from anywhere can open without a check.", "sudo spctl --global-enable"),
        p("System Integrity Protection", has("csrutil", &["status"], "enabled", "disabled"), "Nothing can change macOS itself.", "Programs with administrator rights can change macOS itself.", "Start in recovery mode and run: csrutil enable"),
        p("Disk encryption (FileVault)", has("fdesetup", &["status"], "FileVault is On", "FileVault is Off"), "Your files cannot be read if the Mac is stolen.", "Your files are less protected if the Mac is stolen.", "System Settings > Privacy & Security > FileVault"),
        p("Firewall", has("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"], "enabled", "disabled"), "Blocks connections you did not ask for.", "Other computers on your network can reach the programs listed under Open ports.", "System Settings > Network > Firewall"),
    ];
    let plist = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist";
    if let CmdOut::Ok(s) = run("plutil", &["-extract", "CFBundleShortVersionString", "raw", "-o", "-", plist], T) {
        v.push(p("Malware protection (XProtect)", Some(true), &format!("Built into macOS, version {}.", s.trim()), "", ""));
    }
    v
}

fn windows() -> Vec<Protection> {
    let mut v = Vec::new();
    let av = powershell("Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,productState").map(rows).unwrap_or_default();
    // Bits 12-15 of productState: 1 means protection is running.
    let active: Vec<&str> = av.iter().filter(|a| a["productState"].as_u64().is_some_and(|s| (s >> 12) & 0xf == 1)).filter_map(|a| a["displayName"].as_str()).collect();
    if !av.is_empty() {
        v.push(p("Virus protection", Some(!active.is_empty()), &format!("{} is watching.", active.join(" and ")), "No virus scanner is running.", "Windows Security > Virus & threat protection"));
    }
    if let Some(d) = powershell("Get-MpComputerStatus | Select-Object AntivirusSignatureAge,RealTimeProtectionEnabled") {
        if let (Some(age), true) = (d["AntivirusSignatureAge"].as_u64(), d["RealTimeProtectionEnabled"] == true) {
            v.push(p("Virus list up to date", Some(age <= 7), &format!("Updated {age} days ago."), &format!("Last updated {age} days ago."), "Windows Security > Virus & threat protection updates"));
        }
    }
    let fw = powershell("Get-NetFirewallProfile | Select-Object Name,@{n='on';e={[bool][int]$_.Enabled}}").map(rows).unwrap_or_default();
    let on = (!fw.is_empty()).then(|| fw.iter().all(|f| f["on"] == true));
    v.push(p("Firewall", on, "Blocks connections you did not ask for.", "It is off for at least one kind of network.", "Windows Security > Firewall & network protection"));
    let bl = powershell("(New-Object -ComObject Shell.Application).NameSpace('C:').Self.ExtendedProperty('System.Volume.BitLockerProtection')").and_then(|v| v.as_u64());
    v.push(p("Disk encryption (BitLocker)", bl.map(|b| matches!(b, 1 | 3 | 5)), "Your files cannot be read if the computer is stolen.", "Anyone who takes the disk out can read your files.", "Settings > Privacy & security > Device encryption"));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn updates() {
        assert!(auto_updates("APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"));
        assert!(!auto_updates("APT::Periodic::Unattended-Upgrade \"0\";\n"));
        assert!(!auto_updates("// APT::Periodic::Unattended-Upgrade \"1\";\n"));
    }
}
