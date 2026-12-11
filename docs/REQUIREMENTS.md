Disk usage analyzer for Ubuntu: requirements
Dec 11, 2026 · @Bete Goshme
Goal
A Tauri + Rust desktop app for Ubuntu that answers two questions: where did the disk space go, and what can be safely reclaimed? It only recommends. It never deletes anything.
Tools like ncdu, gdu, dust and Baobab already show what is big. This app adds what they lack: it knows what the big things are (Docker build cache, old snaps, target/ folders) and says which ones are safe to remove.
Architecture
Five parts, with data flowing one way: collectors produce a snapshot, rules and the optional LLM read it, and the UI shows the result.
Part
Responsibility
Tech
Collectors
One filesystem walker, plus probes that each know one category
Rust
Snapshot store
One row set per scan, with a timestamp; history allows "what grew 20 GB since last week?"
SQLite (rusqlite)
Rule engine
Turns raw sizes into findings with predictable, deterministic rules
Rust
LLM analyzer (optional)
Reads only the saved snapshot, never the filesystem
Any API, or Ollama locally
UI
Treemap or sunburst, sorted table, drill-down, findings list
Tauri v2 + Svelte or Angular
Collectors
Each collector reports sizes for one area. Together they should explain nearly all of the used space shown by df.
Filesystem walk
• Parallel walk (jwalk, or ideas from the scour walker).
• Count disk usage (st_blocks * 512), not file length, so sparse files are counted correctly.
• Count hardlinks once, keyed on (dev, inode).
• Stay on one filesystem per mount; skip /proc, /sys, /dev and /run.
• Record "permission denied" counts instead of silently missing data.
Docker
Read through the Engine API on the socket (bollard crate, /system/df):
• dangling and unused images
• stopped containers
• unused volumes
• build cache, split into reclaimable and in use
Exclude /var/lib/docker from the filesystem walk so Docker is not counted twice.
System
• APT cache
• old kernels
• disabled snap revisions (snap list --all)
• unused Flatpak runtimes
• journald (journalctl --disk-usage)
• rotated logs in /var/log
• crash dumps (/var/crash, systemd coredumps)
Dev caches
• ~/.cache/go-build and ~/go/pkg/mod
• ~/.cargo/registry and Rust target/ dirs
• node_modules, ~/.npm and the pip cache
• ~/.m2 and ~/.gradle
• Python venvs
User space
• Trash (~/.local/share/Trash)
• thumbnails and browser caches
• VM images (libvirt, VirtualBox)
• local kind, minikube and k3s images
• files over N GB, and old files in Downloads
Hidden space
These explain the gap when df and du disagree:
• deleted files still held open by a process (lsof +L1 or /proc/*/fd)
• ext4 reserved blocks
• swapfile
• btrfs and zfs snapshots
Finding model
Every recommendation is a finding with these fields:
Field
Example
Category
Docker build cache
Path or object
/var/lib/docker (builder)
Size
18.4 GB
Estimated reclaimable
15.1 GB
Last modified / accessed
2026-09-02
Safety level
safe / review / risky
Explanation
One line on what it is and why it is safe or not
Suggested command
docker builder prune, shown as text and never executed
Read-only by design
The app must be unable to change the system, not just choose not to.
• Privileges: the app runs as the normal user. For root-only paths, a small helper started via pkexec reads and returns JSON, nothing else. The Tauri app itself never runs as root.
• Tauri v2 capabilities: no shell plugin and no filesystem write scope, so even a frontend bug cannot delete anything.
• LLM access: opt-in only. The model receives a summary JSON (top N items per category, totals, ages), never file contents, and has no tools. It reads the snapshot and replies with text.
• Path privacy: optional redaction of home-directory paths before anything leaves the machine.
• API key: stored in the OS keyring (keyring crate, Secret Service), never in a config file.
• Local option: Ollama support for fully offline analysis.
Non-functional requirements
• Scan progress streams to the UI as Tauri events, and a scan can be cancelled at any time.
• Memory stays bounded: keep per-directory totals and the top K files, not every file, so millions of entries fit.
• Any snapshot can be exported as JSON.
Phases
1.  MVP: filesystem scan, Docker probe, hidden-space checks, treemap, rule-based findings.
2.  v2: remaining probes, scan history with a diff view.
3.  v3: LLM analysis and scheduled background scans.
The Docker probe and the hidden-space checks cover most "where did 80 GB go?" cases, so they come first.
