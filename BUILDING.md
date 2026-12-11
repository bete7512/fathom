# Fathom: build and run

The requirements live in [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md). This file covers building it.

## Prerequisites (Ubuntu 24.04)

```sh
sudo apt install build-essential curl pkexec \
  libwebkit2gtk-4.1-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev \
  libayatana-appindicator3-dev librsvg2-dev libssl-dev libdbus-1-dev
```

You also need Rust (stable, via rustup) and Node 20+ (`.tool-versions` pins Node 26 for asdf).

## Develop

```sh
npm install
cargo build -p fathom-helper    # the root helper; dev builds find it in target/
npx tauri dev
```

## Package

```sh
npx tauri build --bundles deb   # also builds fathom-helper in release mode
sudo apt install ./target/release/bundle/deb/Fathom_0.1.0_amd64.deb
```

The .deb installs the app, the helper at `/usr/lib/fathom/fathom-helper`, and a polkit
policy (`io.github.fathom.helper`), so the password prompt explains what it is for.

## Tests

```sh
cargo test -p fathom-core
npm run check
```

## Layout

| Part (README) | Where |
|---|---|
| Filesystem walk | `crates/fathom-core/src/walk.rs`: parallel rayon walker, `st_blocks*512`, hardlinks once by `(dev, inode)`, one filesystem per walk, skips `/proc /sys /dev /run` and the Docker root, counts permission-denied, keeps dir totals ≥ N MB and the top K files |
| Docker probe | `probes/docker.rs`: bollard `/system/df`, covering dangling/unused images, stopped containers, unused volumes, and build cache split into reclaimable and in use |
| System probes | `probes/system.rs`: APT cache, old kernels, disabled snap revisions, unused Flatpak runtimes, journald, rotated logs, crash dumps |
| Dev caches | `probes/dev.rs`: Go, Cargo, npm/yarn/pnpm, pip/uv, Maven/Gradle and more, plus `node_modules`, Rust `target/`, venvs and CACHEDIR.TAG folders found by the walk |
| User space | `probes/user.rs`: Trash, thumbnails, browser caches, VM images, minikube/k3s, large files, old downloads |
| Hidden space | `probes/hidden.rs`: deleted-but-open files (`/proc/*/fd`), reserved blocks, swap files, ZFS/btrfs/Timeshift snapshots; `scan.rs` reconciles df against the walk per mount |
| Snapshot store | `store.rs`: SQLite, one row set per scan, directory diff between scans, JSON export |
| Rule engine | `rules.rs`: a deterministic table from probe item to finding, with safety level, explanation and suggested command (text only) |
| LLM analyzer | `llm.rs`: builds a summary JSON from the saved snapshot (top N per category, totals, ages), with optional path redaction; providers are Anthropic, any OpenAI-compatible API, or Ollama; no tools |
| Root helper | `crates/fathom-helper`: `scan` and `facts` subcommands, JSON out, and stdin EOF cancels a scan |
| App | `src-tauri/`: Tauri v2 commands and events; `capabilities/default.json` grants only `core:default` |
| UI | `src/`: Svelte 5 views for Overview (df vs. found), Explore (treemap and table), Findings, History (diff), AI analysis and Settings |

## Read-only guarantees

* No shell, fs or dialog plugin is installed, and the capability file grants only core IPC.
* No command accepts a path to write or a program to run. The app writes only its own
  database (`~/.local/share/fathom/fathom.db`), its settings (`~/.config/fathom/settings.json`),
  and JSON exports, which are new files created in Downloads and never overwrite anything.
* The helper runs under pkexec, rejects anything but real mount points, and prints JSON.
* API keys are stored in the Secret Service keyring (`keyring` crate), not in settings.

## Scheduled scans

* While the app is open: Settings → Background scan.
* With the app closed: `fathom --scan-headless` runs one scan and saves it. Settings shows a
  systemd user timer you can install yourself; the app never installs it.
