# Fathom

**Where did the disk space go, and what can be safely reclaimed?**

Fathom is a read-only disk usage analyzer for Ubuntu, built with Rust and Tauri v2.
Tools like ncdu, gdu, dust and Baobab show what is big. Fathom also knows *what* the big
things are (Docker build cache, disabled snap revisions, Rust `target/` folders, stale
`node_modules`, old kernels and so on) and says which of them are safe to remove.

It only recommends. It never deletes anything, and it is built so that it *cannot*.

![Overview](docs/screenshots/overview.png)

## Features

- **Fast, bounded walk.** A parallel walker counts real disk usage (`st_blocks × 512`, so
  sparse files are right), counts hardlinks once, stays on one filesystem, and records what it
  could not read instead of silently missing it. It scans about 5 million files in under a
  minute in roughly 100–150 MB of memory.
- **df vs. du, explained.** For each filesystem, Fathom shows how much of the space `df`
  reports as used is accounted for by files, Docker, deleted-but-still-open files, and how
  much is left unexplained.
- **Collectors that know what things are:**
  - **Docker** (Engine API `/system/df`): dangling and unused images, stopped containers,
    unused volumes, and build cache split into reclaimable and in use
  - **System:** APT cache, old kernels, disabled snap revisions, unused Flatpak runtimes,
    the systemd journal, rotated logs, crash dumps
  - **Dev caches:** Go, Cargo, npm, yarn, pnpm, pip, uv, Maven, Gradle, Hugging Face, Ollama
    and more, plus `node_modules`, Rust `target/`, Python venvs and `CACHEDIR.TAG` folders
    found anywhere
  - **User space:** Trash, thumbnails, browser caches, VM images, minikube/k3s, large files,
    old downloads
  - **Hidden space:** deleted files held open by a process, ext4 reserved blocks, swap
    files, ZFS, btrfs and Timeshift snapshots
- **Deterministic findings.** Each finding has a category, size, estimated reclaimable
  space, age, a safety level (**safe**, **review** or **risky**), a one-line explanation and
  a suggested command. The command is shown as text and never executed.
- **History.** Every scan is saved to SQLite, so you can ask "what grew 9 GB since last
  week?". Any scan can be exported as JSON.
- **Optional AI analysis.** This is opt-in. The model gets a summary of a saved scan (top
  items, totals, ages), never file contents, and has no tools. Supported providers are
  Anthropic, any OpenAI-compatible API, or Ollama for fully offline use. Home-folder paths
  can be redacted, and you can see exactly what would be sent before sending it.

| Explore | Findings |
|---|---|
| ![Explore](docs/screenshots/explore.png) | ![Findings](docs/screenshots/findings.png) |

| History | AI analysis |
|---|---|
| ![History](docs/screenshots/history.png) | ![AI analysis](docs/screenshots/ai.png) |

*The screenshots use a demo dataset (`cargo run -p fathom-core --example demo_db`).*

## Read-only by design

The app must be *unable* to change the system, not just choose not to.

- **No way to write or run anything from the UI.** The Tauri app has no shell plugin, no
  filesystem plugin and no dialog plugin, and its capability file grants only `core:default`.
  No command accepts a path to write or a program to run.
- **Runs as you.** For folders only root can read, "Scan as root…" starts a small helper
  (`fathom-helper`) through pkexec. The helper reads sizes, prints JSON and nothing else. The
  Tauri app itself never runs as root.
- **Writes only its own data:** `~/.local/share/fathom/fathom.db`,
  `~/.config/fathom/settings.json`, and JSON exports, which are new files in Downloads and
  never overwrite anything.
- **Secrets in the keyring.** API keys live in the OS keyring (Secret Service), never in a
  config file.

## Install

Download the `.deb` from Releases, or build it yourself (see below), then:

```sh
sudo apt install ./Fathom_0.1.0_amd64.deb
```

This installs the app, the helper at `/usr/lib/fathom/fathom-helper`, and a polkit policy
so the password prompt explains what it is for.

## Build from source

```sh
sudo apt install build-essential curl pkexec libwebkit2gtk-4.1-dev libsoup-3.0-dev \
  libjavascriptcoregtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev libdbus-1-dev
npm install
cargo build -p fathom-helper
npx tauri dev                      # run in development
npx tauri build --bundles deb      # build the .deb
cargo test -p fathom-core          # tests
```

You need Rust stable and Node 20 or later. [BUILDING.md](BUILDING.md) maps every part of
the design to the code.

## Scheduled scans

- **While the app is open:** Settings → Background scan (every 6 hours, daily or weekly).
- **When the app is closed:** `fathom --scan-headless` runs one scan and saves it. Settings
  shows a systemd user timer you can install yourself; Fathom does not install it.

## Project layout

```
crates/fathom-core     walker, probes, rules, SQLite store, LLM summary (no GUI deps, tested)
crates/fathom-helper   the read-only root helper, run through pkexec
src-tauri              Tauri v2 app: commands, events, settings, keyring
src                    Svelte 5 UI
docs/REQUIREMENTS.md   the original design and requirements
```

## Status

The MVP (filesystem scan, Docker probe, hidden-space checks, treemap, rule-based findings),
v2 (the remaining probes, history and diff) and v3 (LLM analysis, scheduled scans) from
[the requirements](docs/REQUIREMENTS.md) are all implemented. Ubuntu 24.04 is the target and
the only platform tested so far.
