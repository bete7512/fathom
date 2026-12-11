# Fathom roadmap

This is a plan, not a commitment: it records ideas we want to build after v0.1.0, how
other tools approach them, and the constraints Fathom keeps. Nothing here is scheduled yet.

Every feature below follows the rule Fathom was built on: **it reads, explains and
recommends; it never deletes, moves, quarantines or kills anything.** Where another tool
would act, Fathom shows the evidence and the command, and the person decides.

---

## 1. Unused files: "you haven't touched this in a long time"

### Goal

Today Fathom flags large files and old downloads by size and modification time. The next
step is to find files and folders that are **big and unused for a long time** across the
whole home folder, explain why we think they are unused, and suggest whether they are
safe to delete, worth archiving, or should be kept.

### Signals to combine

No single timestamp is reliable, so a finding should show which signals it is based on.

| Signal | Where it comes from | Caveat |
|---|---|---|
| Last modified (`mtime`) | every OS | Copying or extracting can reset it |
| Last accessed (`atime`) | every OS | Linux mounts default to `relatime` (updated at most daily); `noatime` disables it; Windows may not update it; macOS updates it lazily |
| Last opened by a person | macOS Spotlight `kMDItemLastUsedDate` (`mdls`); Linux `~/.local/share/recently-used.xbel`; Windows Jump Lists and Recent Items | Only covers files opened through the desktop, not from the terminal or by programs |
| App last used | macOS `kMDItemLastUsedDate` on `.app` bundles; Windows Prefetch and UserAssist (need admin); Linux `.desktop` launch history where available | Useful for "you have not opened this 4 GB app in a year" |
| Project activity | newest `mtime` and last `git` commit in a repository | Better than per-file times for `node_modules`, `target/` and venvs: they are stale when the *project* is |
| Duplicates | same size, then a partial hash, then a full hash | Only hash candidates above a size threshold, to keep the scan fast |

### What we would show

- **Stale large files:** not modified or opened for N months (configurable, default 12), above
  a size threshold. Grouped by type: videos, disk images (`.iso`, `.dmg`, `.vdi`), archives,
  installers (`.deb`, `.pkg`, `.msi`, `.exe`), datasets.
- **Stale projects:** repositories with no commits or edits for N months, with their
  rebuildable parts (`node_modules`, `target/`, `.venv`, build output) as the reclaimable
  share. The rest of the project is listed for review, never as safe.
- **Duplicates:** identical files in several places, with one copy suggested to keep.
- **Installers already installed:** a `.dmg`, `.pkg`, `.deb` or `.exe` in Downloads whose app
  is already installed.
- **Unused apps:** applications not opened for N months, with their size and data folders.

Safety levels stay conservative: personal documents, photos and anything under a
version-controlled project are **review** or **risky**, never **safe**, however old they are.
"Safe" stays reserved for things that can be rebuilt or downloaded again.

### How others do it

- **macOS Storage settings** ("Review Files" with large files, downloads and unsupported apps)
  and **CleanMyMac** (large and old files, unused apps): sorted lists by size and last
  opened date, using Spotlight metadata.
- **Windows Storage Sense:** deletes files in Downloads and the Recycle Bin older than N days
  and can make OneDrive files online-only. It acts automatically; Fathom would only
  recommend.
- **Czkawka / Krokiet** (Rust, open source): duplicates, big files, empty folders, similar
  images, broken files. A good reference for fast duplicate hashing in Rust.
- **fdupes / jdupes / rmlint:** size, then partial hash, then full hash. `rmlint` also writes a
  *script* for review instead of deleting, which matches Fathom's approach.
- **npkill / kondo:** stale `node_modules` and build folders by project, using project
  activity rather than file times.

### Open questions

- How much extra scan time is acceptable for duplicate hashing? Probably an opt-in
  "deep scan".
- Reading Spotlight metadata for every file is slow; limit it to candidates already above
  the size threshold.
- Recently-used lists and Windows Prefetch reveal a person's activity. Keep them local,
  never include them in the AI summary, and document what is read.

---

## 2. Security check: suspicious files and processes

### Goal

Add a read-only **security check** that looks for suspicious files, processes and
persistence (things set to start automatically), explains each one, and notifies the
person. It is not a replacement for an antivirus. It is a second opinion that is honest
about what it checked and what it found.

### Principles

- **Detect and explain, never act.** No quarantine, no deleting, no killing processes. Show
  the evidence, why it looks suspicious, and how to investigate or remove it.
- **Prefer the OS's own protection.** Report whether Microsoft Defender, macOS XProtect and
  Gatekeeper, or a Linux scanner are on and up to date, rather than duplicating them.
- **Few false alarms.** A security feature that cries wolf gets ignored. Every finding needs
  a clear reason and a confidence level, and the person can dismiss it with a remembered
  "I trust this".
- **Local by default.** Hash lookups against online services (VirusTotal and similar) are
  opt-in, send only hashes, and are never automatic.

### What we could check

**Processes**

- Running from temporary or unusual places (`/tmp`, `/dev/shm`, `~/Downloads`,
  `%TEMP%`, `AppData\Local\Temp`).
- The program file was deleted after it started (on Linux, `/proc/<pid>/exe` points to a
  deleted file), a common sign of malware hiding itself.
- Names that imitate system processes (`svch0st.exe`, a second `kworker` in user space).
- Unsigned or ad-hoc signed binaries on macOS and Windows, especially with network
  connections.
- Sustained high CPU from an unknown binary (cryptominers).
- Listening ports opened by unexpected programs.

**Persistence (what starts automatically)**

- Linux: systemd units and timers (system and user), cron and anacron, `~/.config/autostart`,
  `/etc/rc.local`, shell profile files (`.bashrc`, `.profile`), `LD_PRELOAD` and
  `/etc/ld.so.preload`, SSH `authorized_keys`.
- macOS: LaunchAgents and LaunchDaemons, login items, configuration profiles,
  kernel and system extensions.
- Windows: Run and RunOnce registry keys, Startup folders, scheduled tasks, services, WMI
  subscriptions.

New entries since the last scan are the most useful signal, and Fathom already keeps
scan history to compare against.

**Files**

- Executables in places where executables don't belong (Downloads, temp folders,
  hidden folders under the home folder).
- Files matching known-bad hashes or YARA rules (opt-in, see below).
- Setuid/setgid binaries outside the usual system paths (Linux, macOS).
- World-writable files in system paths, and scripts that system services run but users
  can edit.

**Configuration hygiene**

- Disk encryption off (BitLocker, FileVault, LUKS), firewall off, automatic updates off,
  antivirus off or out of date.

### How others do it

| Tool | Approach | What we can learn |
|---|---|---|
| **ClamAV** | Signature database (hashes and patterns), on-demand and on-access scanning | Signatures catch known malware only; the database is large and needs daily updates. We could *use* an installed `clamscan` instead of bundling one. |
| **YARA** | Pattern rules written by researchers; used by most security tools | Bundle a small, curated rule set for common threats (miners, web shells, known stealers). The `yara-x` crate is native Rust. |
| **Microsoft Defender** | Signatures, behaviour monitoring, cloud lookups | On Windows, read its status and recent detections (`Get-MpComputerStatus`, `Get-MpThreatDetection`) rather than compete with it. |
| **macOS XProtect and Gatekeeper** | Apple's built-in signatures and code-signing checks | Report their status; use `codesign` and `spctl` to explain unsigned apps. |
| **Objective-See tools** (KnockKnock, BlockBlock, LuLu) | KnockKnock lists everything set to persist on macOS; BlockBlock alerts when new persistence appears | The best model for us: enumerate persistence, highlight unsigned or new entries, and notify on change. |
| **Sysinternals Autoruns** (Windows) | Lists every auto-start location, with signature checks and VirusTotal hashes | Same idea for Windows; a reference for which locations to cover. |
| **rkhunter, chkrootkit, Lynis** (Linux) | Rootkit checks and hardening audits | Lynis-style checks fit the "configuration hygiene" section; rootkit checks need root and produce many false positives. |
| **osquery** | Exposes the OS as SQL tables (processes, ports, startup items) | A good reference for which data to collect on each OS, and how. |
| **Wazuh / OSSEC** | File integrity monitoring and log analysis for fleets | Beyond our scope, but file-integrity baselines (hash important files, alert on change) could be a later step. |

### Notifications

- A finding summary after each scan, plus a desktop notification for **new** high-confidence
  findings (Tauri notification plugin).
- Scheduled checks reuse the existing background and headless scan options.
- Each finding shows: what was found, why it is suspicious, confidence, how to look closer
  (the command to inspect it), and how to remove it if it is unwanted, as text only.

### Phasing

1. **Inventory (no judgement):** list running processes, listening ports and auto-start
   entries on each OS, with signatures where the OS provides them. Show what changed since
   the last scan.
2. **Heuristics:** flag the clear cases (deleted executables still running, programs in
   temp folders, unsigned new auto-start entries, imitated system names) with explanations.
3. **Protection status:** report Defender, XProtect and Gatekeeper, firewall, disk
   encryption and update status.
4. **Signatures (opt-in):** YARA rules via `yara-x`, and use ClamAV if it is installed.
   Optional hash lookup online, sending hashes only.
5. **Notify on change:** desktop notifications for new persistence or new high-confidence
   findings between scans.

### Risks and open questions

- **Permissions:** many checks need root or admin, and Full Disk Access on macOS. Reuse the
  read-only helper model and keep the app itself unprivileged.
- **Antivirus conflicts:** reading many executables can trigger other security software.
  Rate-limit scans and document this.
- **Trust:** a security feature must not become an attack surface. Rule updates must be
  signed, and nothing a rule says can make Fathom run a program.
- **Scope:** decide whether this lives inside Fathom or as a separate companion app that
  shares the core.

---

## Smaller ideas

- Code-sign and notarize the macOS app; sign the Windows installers.
- Publish to winget and Scoop for Windows, and Flathub for Linux.
- Export findings as a shell or PowerShell script the person can review and run.
- Root scans on macOS and Windows through a signed, read-only helper.
