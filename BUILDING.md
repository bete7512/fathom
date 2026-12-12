# Fathom: build and run

The requirements live in [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md). This file covers building it.

## Prerequisites

Rust (stable, via rustup) and Node 20+ (`.tool-versions` pins Node 26 for asdf), plus:

* **Ubuntu/Debian:**
  ```sh
  sudo apt install build-essential curl pkexec \
    libwebkit2gtk-4.1-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev \
    libayatana-appindicator3-dev librsvg2-dev libssl-dev libdbus-1-dev
  ```
* **macOS:** `xcode-select --install`
* **Windows:** Visual Studio Build Tools with "Desktop development with C++".

## Develop

```sh
npm install
cargo build -p fathom-helper    # the root helper; dev builds find it in target/
npx tauri dev
```

## Package

```sh
npx tauri build                 # this OS's installers, in target/release/bundle/
```

On Linux this builds `.deb`, `.rpm` and AppImage (`src-tauri/tauri.linux.conf.json`) and
also builds `fathom-helper` in release mode (`scripts/build-helper.mjs`). The `.deb` and
`.rpm` install the app, the helper at `/usr/lib/fathom/fathom-helper`, and a polkit policy
(`io.github.fathom.helper`), so the password prompt explains what it is for. The Linux packages are named
`fathom-disk`, because Debian and Ubuntu already have an unrelated `fathom` package. On macOS it
builds a `.app` and `.dmg`; on Windows an NSIS `.exe` and an `.msi`.

## Release

```sh
node scripts/bump-version.mjs 0.2.0   # Cargo.toml, package.json, tauri.conf.json, lockfiles
# add "## [0.2.0]" to CHANGELOG.md
git commit -am "Release v0.2.0" && git tag v0.2.0 && git push origin main v0.2.0
```

`.github/workflows/release.yml` runs on `v*` tags: `scripts/check-version.mjs` fails the
release if the tag and the app version differ; it then builds on Linux (x64, arm64), macOS
(Apple Silicon, Intel) and Windows, uploads the installers and `SHA256SUMS.txt` to a draft
release, publishes it with notes from `scripts/release-notes.mjs`, and updates the Homebrew
cask (`Casks/fathom-disk.rb`) on `main`. A tag with a suffix such as `v0.2.0-beta.1` becomes a
pre-release and leaves the cask alone. A failed build leaves the release as a draft. To rebuild an existing tag, run the workflow by hand with
the tag as input.

## Install scripts

`install.sh` (Linux and macOS, curl or wget) and `install.ps1` (Windows) download the
latest release asset for the machine, check it against `SHA256SUMS.txt` and install it.
They depend on the asset names the release produces; change both together.

## Project layout

```
crates/fathom-core     walker, probes, rules, SQLite store, LLM summary (no GUI deps, tested)
crates/fathom-helper   the read-only root helper, run through pkexec (Linux)
src-tauri              Tauri v2 app: commands, events, settings, keyring
src                    Svelte 5 UI
scripts                version bump, version check, release notes, helper build, cask update
Casks/fathom-disk.rb   Homebrew cask, updated by the release workflow
install.sh, install.ps1  one-line installers
.github/workflows      CI on Linux, macOS and Windows; release builds on tags
docs/REQUIREMENTS.md   the original design and requirements
```

## Tests

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p fathom-core --example scan_smoke      # walks your home folder, read-only
cargo run -p fathom-core --example perf_smoke      # live readings in the terminal
cargo run -p fathom-core --example security_smoke  # the security check in the terminal
npm run check
```

## Layout

| Part (README) | Where |
|---|---|
| Filesystem walk | `crates/fathom-core/src/walk.rs`: parallel rayon walker, `st_blocks*512`, hardlinks once by `(dev, inode)`, one filesystem per walk, skips pseudo filesystems and the Docker root, counts permission-denied, keeps dir totals ≥ N MB and the top K files |
| OS differences | `platform.rs` (file metadata, filesystem ids, host name, skipped paths) and `mounts.rs` (`/proc/self/mountinfo` on Linux, `getmntinfo` with APFS containers on macOS, fixed drives on Windows). Paths use `/` on every OS (`C:/Users/...`) |
| Docker probe | `probes/docker.rs`: bollard `/system/df`, covering dangling/unused images, stopped containers, unused volumes, and build cache split into reclaimable and in use |
| System probes | `probes/system.rs`: APT cache, old kernels, disabled snap revisions, unused Flatpak runtimes, journald, rotated logs (Linux), crash dumps (each OS); `probes/windows.rs`: Windows Update downloads, temp folders, Windows.old. `probes/mod.rs::run_sync` picks the probes for the OS |
| Dev caches | `probes/dev.rs`: Go, Cargo, npm/yarn/pnpm, pip/uv, Maven/Gradle and more, plus `node_modules`, Rust `target/`, venvs and CACHEDIR.TAG folders found by the walk |
| User space | `probes/user.rs`: Trash, thumbnails, browser caches, VM images, minikube/k3s, large files, old downloads |
| Unused files | `probes/unused.rs`: stale large files, git projects, duplicates (size, then both ends, then SHA-256), installers, apps. Group "Unused" and rules `unused.*` are left out of the AI summary |
| Live monitor | `perf/`: `mod.rs` takes readings (sysinfo, `/proc`), `apps.rs` groups processes into apps, `net.rs` finds connections and traffic per process (`ss`, `nettop`, `lsof`, `netstat`), `advice.rs` turns readings into advice. It runs only while the page is open or history is on |
| Security check | `security/`: `processes.rs`, `startup.rs`, `files.rs`, `protection.rs` and `clamav.rs`. Passwords in command lines are masked before they are shown or stored |
| Script export | `script.rs`: every line is a comment |
| Hidden space | `probes/hidden.rs`: deleted-but-open files (`/proc/*/fd`), reserved blocks, swap files, ZFS/btrfs/Timeshift snapshots; `scan.rs` reconciles df against the walk per mount |
| Snapshot store | `store.rs`: SQLite, one row set per scan, directory diff between scans, JSON export |
| Rule engine | `rules.rs`: a deterministic table from probe item to finding, with safety level, explanation and suggested command (text only) |
| LLM analyzer | `llm.rs`: builds a summary JSON from the saved snapshot (top N per category, totals, ages), with optional path redaction; providers are Anthropic, Ollama, and OpenAI-format APIs (OpenAI, Gemini, OpenRouter, Groq, Mistral, DeepSeek, xAI, custom), with names and suggested models in `src/lib/providers.ts`; no tools |
| Root helper | `crates/fathom-helper`: `scan` and `facts` subcommands, JSON out, and stdin EOF cancels a scan |
| App | `src-tauri/`: Tauri v2 commands and events; `capabilities/default.json` grants only `core:default` |
| UI | `src/`: Svelte 5 views for Overview (df vs. found), Explore (treemap and table), Findings, History (diff), Performance, Security, AI analysis and Settings |

## Read-only guarantees

* No shell, fs or dialog plugin is installed, and the capability file grants only core IPC.
* No command accepts a path to write or a program to run. The app writes only its own
  database (`~/.local/share/fathom/fathom.db`), its settings (`~/.config/fathom/settings.json`),
  and exports (JSON or a commented-out script), which are new files created in Downloads and never overwrite anything.
* The notification plugin is called from Rust only; the page has no permission for it.
* The helper runs under pkexec, rejects anything but real mount points, and prints JSON.
* API keys are stored in the OS keyring (`keyring` crate: Secret Service, Keychain or
  Credential Manager), not in settings.

## Scheduled scans

* While the app is open: Settings → Background scan.
* With the app closed: `fathom --scan-headless` runs one scan and saves it. Settings shows a
  systemd timer, launchd agent or Task Scheduler command for the OS; the app never installs it.
