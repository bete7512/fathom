//! Developer caches and build/dependency folders.

use super::{item, report, Ctx};
use crate::model::*;
use crate::util::path_str;

pub struct CacheDir {
    pub kind: &'static str,
    pub label: &'static str,
    /// Relative to $HOME.
    pub rel: &'static str,
}

const fn c(kind: &'static str, label: &'static str, rel: &'static str) -> CacheDir {
    CacheDir { kind, label, rel }
}

/// Caches at the same place on every OS.
const COMMON: &[CacheDir] = &[
    c("dev.go.mod", "Go module cache", "go/pkg/mod"),
    c("dev.cargo.registry", "Cargo registry", ".cargo/registry"),
    c("dev.cargo.git", "Cargo git checkouts", ".cargo/git"),
    c("dev.rustup.toolchains", "Rust toolchains", ".rustup/toolchains"),
    c("dev.huggingface", "Hugging Face cache", ".cache/huggingface"),
    c("dev.ollama", "Ollama models", ".ollama/models"),
    c("dev.maven", "Maven repository", ".m2/repository"),
    c("dev.gradle", "Gradle caches", ".gradle/caches"),
    c("dev.gradle.wrapper", "Gradle wrapper distributions", ".gradle/wrapper/dists"),
    c("dev.nuget", "NuGet packages", ".nuget/packages"),
];

#[cfg(target_os = "linux")]
const OS_DIRS: &[CacheDir] = &[
    c("dev.go.build", "Go build cache", ".cache/go-build"),
    c("dev.npm", "npm cache", ".npm"),
    c("dev.yarn", "Yarn cache", ".cache/yarn"),
    c("dev.pnpm", "pnpm store", ".local/share/pnpm/store"),
    c("dev.pip", "pip cache", ".cache/pip"),
    c("dev.uv", "uv cache", ".cache/uv"),
    c("dev.jetbrains", "JetBrains caches", ".cache/JetBrains"),
    c("dev.playwright", "Playwright browsers", ".cache/ms-playwright"),
    c("dev.cypress", "Cypress binaries", ".cache/Cypress"),
    c("dev.bazel", "Bazel cache", ".cache/bazel"),
    c("dev.node_gyp", "node-gyp headers", ".cache/node-gyp"),
    c("dev.electron", "Electron downloads", ".cache/electron"),
    c("dev.nvm", "nvm Node versions", ".nvm/versions"),
    c("dev.asdf", "asdf installs", ".asdf/installs"),
    c("dev.vscode", "VS Code cache", ".config/Code/Cache"),
    c("dev.vscode.cached_data", "VS Code cached data", ".config/Code/CachedData"),
];

#[cfg(target_os = "macos")]
const OS_DIRS: &[CacheDir] = &[
    c("dev.go.build", "Go build cache", "Library/Caches/go-build"),
    c("dev.npm", "npm cache", ".npm"),
    c("dev.yarn", "Yarn cache", "Library/Caches/Yarn"),
    c("dev.pnpm", "pnpm store", "Library/pnpm/store"),
    c("dev.pip", "pip cache", "Library/Caches/pip"),
    c("dev.uv", "uv cache", ".cache/uv"),
    c("dev.jetbrains", "JetBrains caches", "Library/Caches/JetBrains"),
    c("dev.playwright", "Playwright browsers", "Library/Caches/ms-playwright"),
    c("dev.cypress", "Cypress binaries", "Library/Caches/Cypress"),
    c("dev.bazel", "Bazel cache", "Library/Caches/bazel"),
    c("dev.node_gyp", "node-gyp headers", "Library/Caches/node-gyp"),
    c("dev.electron", "Electron downloads", "Library/Caches/electron"),
    c("dev.nvm", "nvm Node versions", ".nvm/versions"),
    c("dev.asdf", "asdf installs", ".asdf/installs"),
    c("dev.vscode", "VS Code cache", "Library/Application Support/Code/Cache"),
    c("dev.vscode.cached_data", "VS Code cached data", "Library/Application Support/Code/CachedData"),
    c("dev.homebrew", "Homebrew downloads", "Library/Caches/Homebrew"),
    c("dev.cocoapods", "CocoaPods cache", "Library/Caches/CocoaPods"),
    c("dev.xcode.derived", "Xcode DerivedData", "Library/Developer/Xcode/DerivedData"),
    c("dev.xcode.device_support", "Xcode device support files", "Library/Developer/Xcode/iOS DeviceSupport"),
    c("dev.xcode.archives", "Xcode archives", "Library/Developer/Xcode/Archives"),
    c("dev.simulators", "iOS simulators", "Library/Developer/CoreSimulator/Devices"),
];

#[cfg(windows)]
const OS_DIRS: &[CacheDir] = &[
    c("dev.go.build", "Go build cache", "AppData/Local/go-build"),
    c("dev.npm", "npm cache", "AppData/Local/npm-cache"),
    c("dev.yarn", "Yarn cache", "AppData/Local/Yarn/Cache"),
    c("dev.pnpm", "pnpm store", "AppData/Local/pnpm/store"),
    c("dev.pip", "pip cache", "AppData/Local/pip/Cache"),
    c("dev.uv", "uv cache", "AppData/Local/uv/cache"),
    c("dev.jetbrains", "JetBrains caches", "AppData/Local/JetBrains"),
    c("dev.playwright", "Playwright browsers", "AppData/Local/ms-playwright"),
    c("dev.cypress", "Cypress binaries", "AppData/Local/Cypress/Cache"),
    c("dev.node_gyp", "node-gyp headers", "AppData/Local/node-gyp/Cache"),
    c("dev.electron", "Electron downloads", "AppData/Local/electron/Cache"),
    c("dev.nvm", "nvm Node versions", "AppData/Roaming/nvm"),
    c("dev.vscode", "VS Code cache", "AppData/Roaming/Code/Cache"),
    c("dev.vscode.cached_data", "VS Code cached data", "AppData/Roaming/Code/CachedData"),
];

/// Developer caches for this OS, relative to the home folder.
pub fn cache_dirs() -> impl Iterator<Item = &'static CacheDir> {
    COMMON.iter().chain(OS_DIRS.iter())
}

/// The per-user cache folder: generic CACHEDIR.TAG folders inside it are not news.
const USER_CACHE: &str = if cfg!(target_os = "macos") {
    "Library/Caches"
} else if cfg!(windows) {
    "AppData/Local"
} else {
    ".cache"
};

pub fn caches(ctx: &Ctx) -> ProbeReport {
    report("dev_caches", "Developer caches", "Dev", || {
        let mut v = Vec::new();
        for c in cache_dirs() {
            let p = ctx.h(c.rel);
            if !p.exists() {
                continue;
            }
            let Some(s) = ctx.size(&p) else { continue };
            if s.size == 0 {
                continue;
            }
            let mut i = item(c.kind, c.label, Some(path_str(&p)), s.size);
            i.mtime = Some(s.mtime_max).filter(|t| *t > 0);
            i.meta.insert("files".into(), s.files.into());
            v.push(i);
        }
        v.sort_by_key(|x| std::cmp::Reverse(x.size));
        Ok(v)
    })
}

/// node_modules, Rust target/, Python venvs and CACHEDIR.TAG folders found by the walk.
pub fn artifacts(ctx: &Ctx) -> ProbeReport {
    report("dev_artifacts", "Build and dependency folders", "Dev", || {
        let known: Vec<String> = cache_dirs().map(|c| path_str(&ctx.h(c.rel))).collect();
        let user_cache = path_str(&ctx.h(USER_CACHE));
        let projects: Vec<&String> = ctx.walks.iter().flat_map(|w| &w.projects).collect();
        let mut active = std::collections::HashMap::new();
        let mut v = Vec::new();
        for w in ctx.walks {
            for a in &w.artifacts {
                if a.size < 1 << 20 {
                    continue;
                }
                // Already reported by the cache list, or a generic cache under ~/.cache.
                if known.iter().any(|k| a.path.starts_with(k.as_str()))
                    || (a.kind == ArtifactKind::CacheDirTag && a.path.starts_with(&user_cache))
                {
                    continue;
                }
                let (kind, label) = match a.kind {
                    ArtifactKind::NodeModules => ("dev.node_modules", "node_modules"),
                    ArtifactKind::RustTarget => ("dev.rust_target", "Rust target/"),
                    ArtifactKind::PythonVenv => ("dev.venv", "Python virtualenv"),
                    ArtifactKind::CacheDirTag => ("dev.cachedir", "Cache folder (CACHEDIR.TAG)"),
                };
                let mut i = item(kind, label, Some(a.path.clone()), a.size);
                i.mtime = Some(a.mtime_max);
                // Dependencies sit untouched while a project is in daily use, so the
                // project's own activity says whether they are stale.
                let project = projects.iter().filter(|p| crate::util::is_under(&a.path, p)).max_by_key(|p| p.len());
                let last = project.and_then(|p| *active.entry(*p).or_insert_with(|| super::unused::project_activity(std::path::Path::new(p))));
                if let Some(t) = last {
                    i.meta.insert("project_active".into(), t.into());
                }
                i.meta.insert("files".into(), a.files.into());
                v.push(i);
            }
        }
        v.sort_by_key(|x| std::cmp::Reverse(x.size));
        Ok(v)
    })
}
