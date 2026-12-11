//! Optional LLM analysis.
//!
//! The model gets a summary JSON built from a saved snapshot: top items per
//! category, totals and ages. It never sees file contents, never touches the
//! filesystem and has no tools: it reads the summary and replies with text.

use crate::model::*;
use crate::util::now_unix;
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    #[default]
    Anthropic,
    /// Any server speaking the OpenAI chat-completions format.
    OpenAiCompatible,
    Ollama,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Redaction {
    /// Paths are sent as they are.
    Off,
    /// The home directory becomes `~` and the user name `<user>`.
    #[default]
    Home,
    /// Like `Home`, and every folder or file name under `~` is replaced by a short hash,
    /// except well-known tool folders (.cache, node_modules, target...).
    Strict,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmConfig {
    pub provider: Provider,
    pub model: String,
    pub base_url: String,
    pub redaction: Redaction,
    pub top_n: usize,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            provider: Provider::Anthropic,
            model: "claude-opus-5-5".into(),
            base_url: String::new(),
            redaction: Redaction::Home,
            top_n: 15,
        }
    }
}

impl LlmConfig {
    pub fn endpoint(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        match self.provider {
            Provider::Anthropic => format!("{}/v1/messages", if base.is_empty() { "https://api.anthropic.com" } else { base }),
            Provider::OpenAiCompatible => format!("{}/chat/completions", if base.is_empty() { "https://api.openai.com/v1" } else { base }),
            Provider::Ollama => format!("{}/api/chat", if base.is_empty() { "http://localhost:11434" } else { base }),
        }
    }
    pub fn needs_key(&self) -> bool {
        self.provider != Provider::Ollama
    }
}

const KEEP_NAMES: &[&str] = &[
    ".cache", ".local", "share", ".config", "Trash", ".npm", ".cargo", "registry", "git", ".rustup", "toolchains",
    "go", "pkg", "mod", "go-build", ".m2", "repository", ".gradle", "caches", "node_modules", "target", ".venv",
    "venv", "Downloads", "Documents", "Pictures", "Videos", "Music", "Desktop", "snap", ".var", "thumbnails",
    "mozilla", "google-chrome", "chromium", "pip", "yarn", "pnpm", "store", "JetBrains", ".minikube", ".kube",
    ".docker", ".ollama", "models", "huggingface", "VirtualBox VMs", "libvirt", "images", ".vagrant.d", ".nvm",
    "versions", ".asdf", "installs", "Code", "Cache", "CachedData", "files", "info", "debug", "release",
];

pub struct Redactor {
    home: String,
    user: String,
    mode: Redaction,
}

impl Redactor {
    pub fn new(home: &str, mode: Redaction) -> Self {
        let user = std::path::Path::new(home)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        Redactor { home: home.trim_end_matches('/').to_string(), user, mode }
    }

    fn hash(s: &str) -> String {
        let d = Sha256::digest(s.as_bytes());
        format!("<{}>", &hex::encode(d)[..6])
    }

    pub fn path(&self, p: &str) -> String {
        if self.mode == Redaction::Off || self.home.is_empty() || self.home == "/" {
            return p.to_string();
        }
        let mut out = if p == self.home {
            "~".to_string()
        } else if let Some(rest) = p.strip_prefix(&format!("{}/", self.home)) {
            if self.mode == Redaction::Strict {
                let parts: Vec<String> = rest
                    .split('/')
                    .map(|c| if KEEP_NAMES.contains(&c) { c.to_string() } else { Self::hash(c) })
                    .collect();
                format!("~/{}", parts.join("/"))
            } else {
                format!("~/{rest}")
            }
        } else {
            p.to_string()
        };
        if !self.user.is_empty() && self.user.len() > 2 {
            out = out.replace(&self.user, "<user>");
        }
        out
    }
}

/// The summary the model receives. Built only from the saved snapshot.
pub fn build_summary(snap: &Snapshot, dirs: &[DirRecord], cfg: &LlmConfig) -> Value {
    let r = Redactor::new(&snap.home, cfg.redaction);
    let now = now_unix();
    let age = |t: Option<i64>| t.filter(|t| *t > 0).map(|t| (now - t) / 86_400);
    let n = cfg.top_n.max(1);

    let mounts: Vec<Value> = snap
        .mounts
        .iter()
        .map(|m| json!({"mount": m.mount_point, "fstype": m.fstype, "total": m.total, "used": m.used, "avail": m.avail, "reserved": m.reserved}))
        .collect();

    let mut categories: Vec<Value> = Vec::new();
    for p in &snap.probes {
        let mut items: Vec<&ProbeItem> = p.items.iter().collect();
        items.sort_by_key(|x| std::cmp::Reverse(x.size));
        let total: u64 = p.items.iter().filter(|i| i.kind != "docker.total").map(|i| i.size).sum();
        categories.push(json!({
            "probe": p.name,
            "group": p.group,
            "status": match &p.status { ProbeStatus::Ok => "ok".to_string(), ProbeStatus::Skipped(s) => format!("skipped: {s}"), ProbeStatus::Error(e) => format!("error: {e}") },
            "total_bytes": total,
            "items": items.iter().take(n).map(|i| json!({
                "kind": i.kind,
                "label": r.path(&i.label),
                "path": i.path.as_deref().map(|p| r.path(p)),
                "bytes": i.size,
                "reclaimable_bytes": i.reclaimable,
                "age_days": age(i.mtime),
            })).collect::<Vec<_>>(),
        }));
    }

    let findings: Vec<Value> = snap
        .findings
        .iter()
        .take(n * 3)
        .map(|f| json!({
            "category": f.category,
            "rule": f.rule,
            "path": r.path(&f.path),
            "bytes": f.size,
            "reclaimable_bytes": f.reclaimable,
            "age_days": age(f.last_modified),
            "safety": f.safety,
            "rule_explanation": f.explanation,
        }))
        .collect();

    let mut top_dirs: Vec<&DirRecord> = dirs.iter().filter(|d| d.depth >= 1 && d.depth <= 4).collect();
    top_dirs.sort_by_key(|x| std::cmp::Reverse(x.size));
    let top_dirs: Vec<Value> = top_dirs
        .iter()
        .take(n * 2)
        .map(|d| json!({"path": r.path(&d.path), "bytes": d.size, "files": d.files, "age_days": age(Some(d.mtime_max))}))
        .collect();

    let walks: Vec<Value> = snap
        .walks
        .iter()
        .map(|w| json!({
            "root": w.root, "bytes": w.bytes, "files": w.files, "dirs": w.dirs,
            "permission_denied": w.permission_denied, "elevated": w.elevated,
            "excluded": w.excluded, "hardlink_bytes_deduped": w.hardlink_bytes_deduped,
            "largest_files": w.top_files.iter().take(n).map(|f| json!({"path": r.path(&f.path), "bytes": f.size, "age_days": age(Some(f.mtime))})).collect::<Vec<_>>(),
        }))
        .collect();

    json!({
        "scan_age_days": (now - snap.finished_at) / 86_400,
        "scan_cancelled": snap.cancelled,
        "filesystems": mounts,
        "df_vs_walk": snap.reconciliation,
        "walks": walks,
        "largest_directories": top_dirs,
        "categories": categories,
        "rule_findings": findings,
    })
}

pub const SYSTEM_PROMPT: &str = "You are a disk-space analyst for an Ubuntu desktop. You receive a JSON summary of one disk scan: \
filesystems with df numbers, how much of the used space the scan explains, the largest directories and files, per-category \
totals (Docker, APT, kernels, snaps, logs, developer caches, build folders, trash, VM images, hidden space) and the findings \
of a deterministic rule engine with safety levels. Sizes are bytes; convert them to GB/MB in your answer. Paths may be \
redacted (~ is the home folder, <abc123> is a hashed name).\n\n\
You cannot see file contents, run commands or change anything. Answer in Markdown, under 450 words, with these sections:\n\
1. **Where the space went**: the two to four biggest explanations, with sizes.\n\
2. **Reclaim plan**: ordered steps, safest and largest first. Reuse the rule engine's commands where they fit, and mark \
anything that can lose data as such.\n\
3. **Worth a closer look**: anomalies, such as a large gap between df and the walk, unusually big logs, growth patterns or \
duplicates.\n\
Do not invent paths or numbers that are not in the summary. If something is uncertain, say so.";

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder().timeout(Duration::from_secs(300)).build()?)
}

/// Send the summary and return the model's text.
pub async fn analyze(cfg: &LlmConfig, api_key: Option<&str>, summary: &Value) -> Result<String> {
    let user = format!(
        "Here is the disk scan summary as JSON:\n\n```json\n{}\n```",
        serde_json::to_string_pretty(summary)?
    );
    let http = client()?;
    match cfg.provider {
        Provider::Anthropic => {
            let key = api_key.filter(|k| !k.is_empty()).ok_or_else(|| anyhow!("No Anthropic API key is stored"))?;
            let body = json!({
                "model": cfg.model,
                "max_tokens": 16000,
                "system": SYSTEM_PROMPT,
                "messages": [{"role": "user", "content": user}],
                "output_config": {"effort": "medium"},
                "fallbacks": "default",
            });
            let resp = http
                .post(cfg.endpoint())
                .header("x-api-key", key)
                .header("anthropic-version", "2026-10-21")
                .header("anthropic-beta", "server-side-fallback-2026-07-01")
                .json(&body)
                .send()
                .await?;
            let status = resp.status();
            let v: Value = resp.json().await?;
            if !status.is_success() {
                let msg = v["error"]["message"].as_str().unwrap_or("unknown error");
                bail!("Anthropic API error {status}: {msg}");
            }
            if v["stop_reason"] == "refusal" {
                bail!("The model declined to answer this request.");
            }
            let text: Vec<&str> = v["content"]
                .as_array()
                .map(|blocks| blocks.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect())
                .unwrap_or_default();
            if text.is_empty() {
                bail!("The response contained no text");
            }
            Ok(text.join("\n\n"))
        }
        Provider::OpenAiCompatible => {
            let body = json!({
                "model": cfg.model,
                "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user}],
            });
            let mut req = http.post(cfg.endpoint()).json(&body);
            if let Some(k) = api_key.filter(|k| !k.is_empty()) {
                req = req.bearer_auth(k);
            }
            let resp = req.send().await?;
            let status = resp.status();
            let v: Value = resp.json().await?;
            if !status.is_success() {
                bail!("API error {status}: {}", v["error"]["message"].as_str().unwrap_or("unknown error"));
            }
            v["choices"][0]["message"]["content"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| anyhow!("The response contained no text"))
        }
        Provider::Ollama => {
            let body = json!({
                "model": cfg.model,
                "stream": false,
                "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user}],
            });
            let resp = http.post(cfg.endpoint()).json(&body).send().await.map_err(|e| {
                anyhow!("Could not reach Ollama at {} ({e}). Is `ollama serve` running?", cfg.endpoint())
            })?;
            let status = resp.status();
            let v: Value = resp.json().await?;
            if !status.is_success() {
                bail!("Ollama error {status}: {}", v["error"].as_str().unwrap_or("unknown error"));
            }
            v["message"]["content"].as_str().map(str::to_string).ok_or_else(|| anyhow!("The response contained no text"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts() {
        let r = Redactor::new("/home/alice", Redaction::Home);
        assert_eq!(r.path("/home/alice/projects/x"), "~/projects/x");
        assert_eq!(r.path("/home/alice"), "~");
        assert_eq!(r.path("/var/lib/docker"), "/var/lib/docker");
        assert_eq!(r.path("/mnt/alice/data"), "/mnt/<user>/data");
        let s = Redactor::new("/home/alice", Redaction::Strict);
        let out = s.path("/home/alice/secret-project/node_modules");
        assert!(out.starts_with("~/<") && out.ends_with("/node_modules"), "{out}");
        assert!(!out.contains("secret"));
        let o = Redactor::new("/home/alice", Redaction::Off);
        assert_eq!(o.path("/home/alice/x"), "/home/alice/x");
    }
}

#[cfg(test)]
mod summary_tests {
    use super::*;

    #[test]
    fn summary_has_no_raw_home_paths() {
        let snap = Snapshot {
            id: Some(1),
            started_at: 0,
            finished_at: now_unix(),
            hostname: "box".into(),
            home: "/home/alice".into(),
            mounts: vec![],
            walks: vec![WalkResult {
                root: "/".into(),
                top_files: vec![FileRecord { path: "/home/alice/secret/movie.mkv".into(), size: 5 << 30, apparent: 5 << 30, mtime: 0, atime: 0 }],
                ..Default::default()
            }],
            probes: vec![],
            findings: vec![Finding {
                rule: "dev.node_modules".into(),
                category: "Build folders".into(),
                path: "/home/alice/work/app/node_modules".into(),
                size: 1 << 30,
                reclaimable: 1 << 30,
                last_modified: None,
                last_accessed: None,
                safety: Safety::Safe,
                explanation: "x".into(),
                command: Some("rm -rf /home/alice/work/app/node_modules".into()),
            }],
            reconciliation: vec![],
            cancelled: false,
        };
        let dirs = vec![DirRecord { path: "/home/alice/work".into(), depth: 3, size: 2 << 30, own_bytes: 0, files: 9, dirs: 1, mtime_max: 0 }];
        let mut cfg = LlmConfig::default();
        let text = build_summary(&snap, &dirs, &cfg).to_string();
        assert!(!text.contains("/home/alice"), "{text}");
        assert!(!text.contains("rm -rf"), "commands are not sent");
        assert!(!text.contains("box"), "hostname is not sent");
        cfg.redaction = Redaction::Strict;
        let strict = build_summary(&snap, &dirs, &cfg).to_string();
        assert!(!strict.contains("secret") && !strict.contains("movie") && strict.contains("node_modules"));
    }
}
