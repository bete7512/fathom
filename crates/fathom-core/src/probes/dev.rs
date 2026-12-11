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

pub const CACHE_DIRS: &[CacheDir] = &[
    CacheDir { kind: "dev.go.build", label: "Go build cache", rel: ".cache/go-build" },
    CacheDir { kind: "dev.go.mod", label: "Go module cache", rel: "go/pkg/mod" },
    CacheDir { kind: "dev.cargo.registry", label: "Cargo registry", rel: ".cargo/registry" },
    CacheDir { kind: "dev.cargo.git", label: "Cargo git checkouts", rel: ".cargo/git" },
    CacheDir { kind: "dev.rustup.toolchains", label: "Rust toolchains", rel: ".rustup/toolchains" },
    CacheDir { kind: "dev.npm", label: "npm cache", rel: ".npm" },
    CacheDir { kind: "dev.yarn", label: "Yarn cache", rel: ".cache/yarn" },
    CacheDir { kind: "dev.pnpm", label: "pnpm store", rel: ".local/share/pnpm/store" },
    CacheDir { kind: "dev.pip", label: "pip cache", rel: ".cache/pip" },
    CacheDir { kind: "dev.uv", label: "uv cache", rel: ".cache/uv" },
    CacheDir { kind: "dev.huggingface", label: "Hugging Face cache", rel: ".cache/huggingface" },
    CacheDir { kind: "dev.ollama", label: "Ollama models", rel: ".ollama/models" },
    CacheDir { kind: "dev.maven", label: "Maven repository", rel: ".m2/repository" },
    CacheDir { kind: "dev.gradle", label: "Gradle caches", rel: ".gradle/caches" },
    CacheDir { kind: "dev.gradle.wrapper", label: "Gradle wrapper distributions", rel: ".gradle/wrapper/dists" },
    CacheDir { kind: "dev.jetbrains", label: "JetBrains caches", rel: ".cache/JetBrains" },
    CacheDir { kind: "dev.playwright", label: "Playwright browsers", rel: ".cache/ms-playwright" },
    CacheDir { kind: "dev.cypress", label: "Cypress binaries", rel: ".cache/Cypress" },
    CacheDir { kind: "dev.bazel", label: "Bazel cache", rel: ".cache/bazel" },
    CacheDir { kind: "dev.node_gyp", label: "node-gyp headers", rel: ".cache/node-gyp" },
    CacheDir { kind: "dev.electron", label: "Electron downloads", rel: ".cache/electron" },
    CacheDir { kind: "dev.nvm", label: "nvm Node versions", rel: ".nvm/versions" },
    CacheDir { kind: "dev.asdf", label: "asdf installs", rel: ".asdf/installs" },
    CacheDir { kind: "dev.vscode", label: "VS Code cache", rel: ".config/Code/Cache" },
    CacheDir { kind: "dev.vscode.cached_data", label: "VS Code cached data", rel: ".config/Code/CachedData" },
];

pub fn caches(ctx: &Ctx) -> ProbeReport {
    report("dev_caches", "Developer caches", "Dev", || {
        let mut v = Vec::new();
        for c in CACHE_DIRS {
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
        v.sort_by(|a, b| b.size.cmp(&a.size));
        Ok(v)
    })
}

/// node_modules, Rust target/, Python venvs and CACHEDIR.TAG folders found by the walk.
pub fn artifacts(ctx: &Ctx) -> ProbeReport {
    report("dev_artifacts", "Build and dependency folders", "Dev", || {
        let known: Vec<String> = CACHE_DIRS.iter().map(|c| path_str(&ctx.h(c.rel))).collect();
        let user_cache = path_str(&ctx.h(".cache"));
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
                i.meta.insert("files".into(), a.files.into());
                v.push(i);
            }
        }
        v.sort_by(|a, b| b.size.cmp(&a.size));
        Ok(v)
    })
}
