# Fathom

**Where did the disk space go, and what can be safely reclaimed?**

Fathom is a read-only disk usage analyzer for **Linux, macOS and Windows**, built with Rust
and Tauri v2. Tools like ncdu, gdu, dust and Baobab show what is big. Fathom also knows *what*
the big things are (Docker build cache, disabled snap revisions, Xcode DerivedData, Windows
Update downloads, Rust `target/` folders, stale `node_modules`, old kernels and so on) and says
which of them are safe to remove.

[![CI](https://github.com/bete7512/fathom/actions/workflows/ci.yml/badge.svg)](https://github.com/bete7512/fathom/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/bete7512/fathom?include_prereleases)](https://github.com/bete7512/fathom/releases)

It only recommends. It never deletes anything, and it is built so that it *cannot*.

![Overview](docs/screenshots/overview.png)

## Features

- **Fast, bounded walk.** A parallel walker counts real disk usage (`st_blocks × 512` on
  Linux and macOS, so sparse files are right), counts hardlinks once, stays on one filesystem,
  and records what it could not read instead of silently missing it. It scans about 5 million files in under a
  minute in roughly 100–150 MB of memory.
- **df vs. du, explained.** For each filesystem, Fathom shows how much of the space `df`
  reports as used is accounted for by files, Docker, deleted-but-still-open files, and how
  much is left unexplained.
- **Collectors that know what things are:**
  - **Docker** (Engine API `/system/df`): dangling and unused images, stopped containers,
    unused volumes, and build cache split into reclaimable and in use
  - **System:** crash dumps everywhere; on Linux also the APT cache, old kernels, disabled
    snap revisions, unused Flatpak runtimes, the systemd journal and rotated logs; on Windows
    Windows Update downloads, temp folders, `Windows.old` and memory dumps
  - **Dev caches:** Go, Cargo, npm, yarn, pnpm, pip, uv, Maven, Gradle, NuGet, Hugging Face,
    Ollama and more, in each OS's own cache location; on macOS also Homebrew, CocoaPods and
    Xcode (DerivedData, device support, archives, simulators); plus `node_modules`, Rust
    `target/`, Python venvs and `CACHEDIR.TAG` folders found anywhere
  - **User space:** Trash / Recycle Bin, thumbnails, browser caches, VM images, minikube/k3s,
    iPhone backups, large files, old downloads
  - **Hidden space:** swap, page and hibernation files, reserved blocks, ZFS, btrfs,
    Timeshift and Time Machine local snapshots; on Linux also deleted files still held open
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
- **Runs as you.** On Linux, for folders only root can read, "Scan as root…" starts a small
  helper (`fathom-helper`) through pkexec. The helper reads sizes, prints JSON and nothing
  else. The Tauri app itself never runs as root. (Root scans are Linux-only for now.)
- **Writes only its own data:** its database and settings in the OS's app-data folders
  (`~/.local/share/fathom` and `~/.config/fathom` on Linux, `~/Library/Application Support/fathom`
  on macOS, `%APPDATA%\fathom` on Windows), and JSON exports, which are new files in
  Downloads and never overwrite anything.
- **Secrets in the keyring.** API keys live in the OS keyring (Secret Service, macOS
  Keychain or Windows Credential Manager), never in a config file.

## Install

Download the installer for your OS from
[Releases](https://github.com/bete7512/fathom/releases/latest):

| OS | File | Install |
|---|---|---|
| Ubuntu / Debian | `Fathom_<version>_amd64.deb` (or `arm64`) | `sudo apt install ./Fathom_<version>_amd64.deb` |
| Fedora / openSUSE | `Fathom-<version>-1.x86_64.rpm` (or `aarch64`) | `sudo dnf install ./Fathom-<version>-1.x86_64.rpm` |
| Other Linux | `Fathom_<version>_amd64.AppImage` | `chmod +x` it and run it (no root scans) |
| macOS, Apple Silicon | `Fathom_<version>_aarch64.dmg` | open it and drag Fathom to Applications |
| macOS, Intel | `Fathom_<version>_x64.dmg` | open it and drag Fathom to Applications |
| Windows 10/11 | `Fathom_<version>_x64-setup.exe` or `.msi` | run it |

The `.deb` and `.rpm` also install the root helper at `/usr/lib/fathom/fathom-helper` and a
polkit policy, so the password prompt explains what it is for.

The installers are not code-signed yet. On **macOS**, run
`xattr -dr com.apple.quarantine /Applications/Fathom.app` once after installing (or
right-click the app and choose Open). On **Windows**, SmartScreen may warn about an unknown
publisher: choose More info, then Run anyway.

## Build from source

You need Rust stable and Node 20 or later, plus the system libraries for your OS:

- **Ubuntu/Debian:**
  `sudo apt install build-essential curl pkexec libwebkit2gtk-4.1-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev libdbus-1-dev`
- **macOS:** `xcode-select --install`
- **Windows:** the "Desktop development with C++" workload from Visual Studio Build Tools.
  WebView2 is already part of Windows 10 and 11.

```sh
npm install
npx tauri dev                      # run in development
npx tauri build                    # installers for this OS, in target/release/bundle/
cargo test --workspace             # tests
```

[BUILDING.md](BUILDING.md) maps every part of the design to the code.

## Releasing

Releases are built by GitHub Actions for every OS when a version tag is pushed:

```sh
node scripts/bump-version.mjs 0.2.0     # sets the version in Cargo, npm and Tauri
# add a "## [0.2.0]" section to CHANGELOG.md
git commit -am "Release v0.2.0"
git tag v0.2.0
git push origin main v0.2.0
```

[`release.yml`](.github/workflows/release.yml) checks that the tag matches the app version,
builds `.deb`, `.rpm` and AppImage (x64 and arm64), `.dmg` (Apple Silicon and Intel) and
`.msi`/`.exe` (Windows), attaches them with `SHA256SUMS.txt`, and publishes the release with
the CHANGELOG section as its notes. A tag with a suffix such as `v0.2.0-beta.1` is published
as a pre-release.

## Scheduled scans

- **While the app is open:** Settings → Background scan (every 6 hours, daily or weekly).
- **When the app is closed:** `fathom --scan-headless` runs one scan and saves it. Settings
  shows a ready-made systemd timer (Linux), launchd agent (macOS) or Task Scheduler command
  (Windows) for you to install yourself; Fathom does not install it.

## Project layout

```
crates/fathom-core     walker, probes, rules, SQLite store, LLM summary (no GUI deps, tested)
crates/fathom-helper   the read-only root helper, run through pkexec (Linux)
src-tauri              Tauri v2 app: commands, events, settings, keyring
src                    Svelte 5 UI
scripts                version bump, release notes, helper build
.github/workflows      CI on Linux, macOS and Windows; release builds on tags
docs/REQUIREMENTS.md   the original design and requirements
```

## Status

The MVP (filesystem scan, Docker probe, hidden-space checks, treemap, rule-based findings),
v2 (the remaining probes, history and diff) and v3 (LLM analysis, scheduled scans) from
[the requirements](docs/REQUIREMENTS.md) are all implemented. Ubuntu 24.04 is the most tested
platform; macOS and Windows builds are checked by CI on every change.

Known differences on other platforms:

- **Windows:** disk usage is the file size rounded up to 4 KiB (reading the real allocation
  would need a handle per file), so compressed and sparse files are over-counted, and
  hardlinks are counted once per link.
- **macOS:** Full Disk Access is needed to measure some folders under `~/Library`; without it
  they are listed as unreadable. "/" and the Data volume are measured together, as one
  filesystem.
- **Root scans** are Linux-only.

See [CHANGELOG.md](CHANGELOG.md) for what changed in each release.
