# Changelog

All notable changes to Fathom are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-12

### Added

- **Performance page:** live processor, memory, disk and network use, and which
  programs, containers and virtual machines are behind it. It explains real
  problems in plain words, lists open connections, and can keep a week of
  history (off by default).
- **Security page:** a read-only check for suspicious programs, startup entries
  and files, open ports, and whether the system's own protection is on. It can
  run ClamAV if you have it, and notify you about new alerts (off by default).
- **Unused files:** scans now find large files and projects untouched for a year,
  apps not opened for a long time, leftover installers and, if turned on,
  duplicate files. None of this is included in the AI analysis.
- Findings can be saved as a script with every command commented out.
- AI analysis: OpenAI, Google Gemini, OpenRouter, Groq, Mistral, DeepSeek and xAI
  can be picked directly, next to Anthropic, Ollama and custom servers.
- AI analysis: the model is now a dropdown. **Load models** fetches the current
  list from the provider, and any other model name can still be typed in.

### Changed

- Build folders count as stale only when their project has not been worked on
  either.

### Fixed

- System tools that print a lot of text can no longer make a scan wait.
- Switching the AI provider no longer keeps the previous provider's base URL.
- Claude models that don't support every request option, such as Haiku, now work.

## [0.1.1] - 2026-12-12

### Fixed

- Linux packages are now named `fathom-disk`. Ubuntu and Debian already ship an
  unrelated `fathom` package (a chess tablebase tool) with a higher version, so
  automatic updates replaced Fathom 0.1.0 with it. The app is still called
  Fathom and still starts with `fathom`.
- The Homebrew cask is now `bete7512/fathom/fathom-disk`, because Homebrew's own
  `fathom` cask is an unrelated app that was installed instead. The install
  steps now include `brew trust`, which Homebrew 6 needs for third-party taps.
- The app menu entry can be found by searching for "disk", "space" or "storage".

## [0.1.0] - 2026-12-12

First release.

### Added

- Parallel, bounded-memory filesystem walk that counts real disk usage, counts
  hardlinks once and stays on one filesystem.
- df vs. du reconciliation per filesystem.
- Collectors for Docker, developer caches and build folders, Trash, browser
  caches, VM images, local Kubernetes, device backups, large files, old
  downloads and hidden space (swap, reserved blocks, snapshots).
- Linux: APT, old kernels, disabled snaps, unused Flatpak runtimes, journald,
  rotated logs, crash dumps, deleted-but-open files, and root scans through a
  read-only pkexec helper.
- macOS: Xcode DerivedData, device support files, archives and simulators,
  Homebrew and CocoaPods caches, Time Machine local snapshots, the APFS Data
  volume counted with "/".
- Windows: Windows Update downloads, temp folders, Windows.old, memory dumps,
  page and hibernation files, Recycle Bin on each drive.
- Deterministic findings with a safety level (safe, review, risky), an
  explanation and a suggested command that is shown, never run.
- Scan history in SQLite with a diff between any two scans, and JSON export.
- Optional AI analysis of a scan summary (Anthropic, OpenAI-compatible or
  Ollama), with home-path redaction; API keys stored in the OS keyring.
- Background scans while the app is open, and `fathom --scan-headless` for
  systemd, launchd or Task Scheduler.

[Unreleased]: https://github.com/bete7512/fathom/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/bete7512/fathom/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/bete7512/fathom/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/bete7512/fathom/releases/tag/v0.1.0
