# Fathom

**Where did the disk space go, and what can be safely reclaimed?**

[![CI](https://github.com/bete7512/fathom/actions/workflows/ci.yml/badge.svg)](https://github.com/bete7512/fathom/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/bete7512/fathom)](https://github.com/bete7512/fathom/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Fathom is a disk usage analyzer for Linux, macOS and Windows. Tools like ncdu and Baobab
show what is big. Fathom also knows *what* the big things are (Docker build cache, old
kernels, Xcode DerivedData, Windows Update downloads, stale `node_modules`, Rust `target/`
folders and more) and tells you which ones are safe to remove.

It also shows, live, which programs are using your processor, memory, disk and network, and
checks for things that look suspicious.

It only recommends. It never deletes anything, and it is built so that it can't.

![Overview](docs/screenshots/overview.png)

## Install

**macOS (Homebrew)**

```sh
brew tap bete7512/fathom https://github.com/bete7512/fathom
brew trust --cask bete7512/fathom/fathom-disk
brew install --cask bete7512/fathom/fathom-disk
```

Use the full name as shown: Homebrew's own `fathom` is a different app.

**Linux and macOS**

```sh
curl -fsSL https://raw.githubusercontent.com/bete7512/fathom/main/install.sh | sh
```

Or with wget:

```sh
wget -qO- https://raw.githubusercontent.com/bete7512/fathom/main/install.sh | sh
```

The script picks the right package for your system (`.deb`, `.rpm`, AppImage or `.dmg`) and
verifies its checksum. You can also [download `install.sh`](install.sh), read it, and run
`sh install.sh`.

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/bete7512/fathom/main/install.ps1 | iex
```

Installs for your user only. No administrator rights needed.

**Manual download**

Get the installer for your system from the
[latest release](https://github.com/bete7512/fathom/releases/latest):

| System | File |
|---|---|
| Ubuntu, Debian | `.deb` (amd64 or arm64) |
| Fedora, openSUSE | `.rpm` (x86_64 or aarch64) |
| Other Linux | `.AppImage` |
| macOS | `.dmg` (Apple Silicon: `aarch64`, Intel: `x64`) |
| Windows 10/11 | `-setup.exe` or `.msi` |

> **First launch:** the installers are not code-signed yet. On macOS, if the app won't
> open, run `xattr -dr com.apple.quarantine /Applications/Fathom.app` (Homebrew and
> `install.sh` do this for you). On Windows, if SmartScreen warns you, choose
> **More info → Run anyway**.

## Features

- **Knows what things are.** Fathom asks Docker, package managers and developer tools what
  they keep, instead of only showing folder sizes:
  - **Docker:** dangling and unused images, stopped containers, unused volumes, build cache
  - **Developer caches:** Go, Cargo, npm, Yarn, pnpm, pip, uv, Maven, Gradle, NuGet,
    Hugging Face, Ollama, Homebrew, CocoaPods, Xcode and more, plus `node_modules`,
    `target/` and virtualenv folders anywhere on disk
  - **System:** crash dumps; on Linux the APT cache, old kernels, old snap revisions,
    unused Flatpak runtimes, the systemd journal and rotated logs; on Windows Windows Update
    downloads, temp folders and `Windows.old`
  - **Your files:** Trash or Recycle Bin, browser caches, VM images, iPhone backups, large
    files and old downloads
  - **Hidden space:** swap and hibernation files, reserved blocks, snapshots (ZFS, btrfs,
    Timeshift, Time Machine), and deleted files still held open
- **Safety levels.** Every finding is marked **safe**, **review** or **risky**, with a
  one-line explanation and the command you would run to clean it up yourself.
- **Finds what you no longer use.** Large files and projects untouched for a year, apps you
  haven't opened, installers of programs you already have and, if you turn it on, duplicate
  files. Projects without a remote copy are marked risky.
- **Explains the gap.** Shows how much of the used space it can account for on each disk,
  and what it couldn't read.
- **History.** Every scan is saved, so you can see what grew since last week. Scans can be
  exported as JSON, and suggestions as a script in which every command is commented out.
- **Fast.** Scans about 5 million files in under a minute, using around 150 MB of memory.
- **Optional AI summary.** Off by default. When turned on, it sends a summary of a scan
  (sizes and paths, never file contents) to the model you pick: Claude, GPT, Gemini, Grok,
  Mistral, DeepSeek, Groq, OpenRouter, any OpenAI-compatible API, or a local Ollama model. You can preview exactly what is sent and hide your home folder paths.

### Live performance

![Performance](docs/screenshots/performance.png)

- **What is being used:** processor, memory, disk and network, updated every second or two.
- **Who is using it:** programs, not hundreds of processes. A browser's 40 processes are one
  row, and containers and virtual machines appear by name. Open a row to see the details.
- **Whether it matters:** full memory is usually healthy, so Fathom tells you when something
  is really slowing the computer down, which program causes it and what you can do.
- **Who is connected:** open connections, and which programs accept them from your network.
- **History:** optional, kept for a week on your computer only.

### Security check

![Security](docs/screenshots/security.png)

- **Suspicious things:** programs running from temporary folders or posing as part of the
  system, startup entries that download and run something, and known attack scripts. Each
  comes with the reason, the evidence and the likely innocent explanation.
- **Everything that starts by itself,** and what is new since your last check.
- **Open ports** that other computers on your network can reach.
- **Built-in protection:** whether the firewall, updates and disk encryption are on.

It is a second look, not an antivirus. If you have ClamAV installed, Fathom can run it on your
downloads for you.

### More screenshots

| Explore | Findings |
|---|---|
| ![Explore](docs/screenshots/explore.png) | ![Findings](docs/screenshots/findings.png) |

| History | AI summary |
|---|---|
| ![History](docs/screenshots/history.png) | ![AI summary](docs/screenshots/ai.png) |

## Read-only by design

- **Nothing is deleted, stopped or blocked.** Suggested commands are shown as text for you to copy. Fathom never
  runs them, and the app has no permission to run programs or write your files.
- **Runs as you.** On Linux, **Scan as root…** measures folders only root can read, using a
  small helper that reads sizes and nothing else. The app itself never runs as root.
- **Writes only its own data:** its history and settings, plus exports you ask for, saved as
  new files in Downloads.
- **Stays on your computer.** Nothing is sent anywhere unless you turn on the AI summary, which
  never includes what you opened and when, your running programs or the security check.
- **Keys stay in your keychain.** API keys for the AI summary are stored in the system
  keychain, never in a config file.

## Scheduled scans

Turn on **Settings → Background scan** to rescan every 6 hours, daily or weekly while the
app is open. To scan while it's closed, Settings shows a ready-made systemd timer (Linux),
launchd agent (macOS) or Task Scheduler entry (Windows) that runs `fathom --scan-headless`.

## Platform notes

- **Linux:** root scans need the `.deb` or `.rpm` package; the AppImage scans as your user
  only. Network use per program covers the TCP connections of your own programs.
- **macOS:** give Fathom Full Disk Access (System Settings → Privacy & Security) to measure
  everything under `~/Library`.
- **Windows:** sizes are estimated from file lengths, so compressed and sparse files may
  show slightly larger than they really are. Windows doesn't say which program uses the
  network or when apps were last opened, so those are not shown.

## Building from source

See [BUILDING.md](BUILDING.md) for prerequisites, development and packaging.

## License

[MIT](LICENSE)
