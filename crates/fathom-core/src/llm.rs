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
    OpenAi,
    Gemini,
    OpenRouter,
    Groq,
    Mistral,
    DeepSeek,
    Xai,
    Ollama,
    /// Any other server speaking the OpenAI chat-completions format.
    OpenAiCompatible,
}

impl Provider {
    /// Stable id: the keyring account name, and the provider saved with each analysis.
    pub fn id(self) -> &'static str {
        match self {
            Provider::Anthropic => "anthropic",
            Provider::OpenAi => "openai",
            Provider::Gemini => "gemini",
            Provider::OpenRouter => "openrouter",
            Provider::Groq => "groq",
            Provider::Mistral => "mistral",
            Provider::DeepSeek => "deepseek",
            Provider::Xai => "xai",
            Provider::Ollama => "ollama",
            Provider::OpenAiCompatible => "openai-compatible",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Provider::Anthropic => "Anthropic",
            Provider::OpenAi => "OpenAI",
            Provider::Gemini => "Google Gemini",
            Provider::OpenRouter => "OpenRouter",
            Provider::Groq => "Groq",
            Provider::Mistral => "Mistral",
            Provider::DeepSeek => "DeepSeek",
            Provider::Xai => "xAI",
            Provider::Ollama => "Ollama",
            Provider::OpenAiCompatible => "The API",
        }
    }

    fn default_base(self) -> &'static str {
        match self {
            Provider::Anthropic => "https://api.anthropic.com",
            Provider::OpenAi | Provider::OpenAiCompatible => "https://api.openai.com/v1",
            Provider::Gemini => "https://generativelanguage.googleapis.com/v1beta/openai",
            Provider::OpenRouter => "https://openrouter.ai/api/v1",
            Provider::Groq => "https://api.groq.com/openai/v1",
            Provider::Mistral => "https://api.mistral.ai/v1",
            Provider::DeepSeek => "https://api.deepseek.com",
            Provider::Xai => "https://api.x.ai/v1",
            Provider::Ollama => "http://localhost:11434",
        }
    }

    pub fn uses_key(self) -> bool {
        self != Provider::Ollama
    }

    /// A custom server may work without a key; the named services never do.
    pub fn requires_key(self) -> bool {
        !matches!(self, Provider::Ollama | Provider::OpenAiCompatible)
    }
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
    fn base(&self) -> &str {
        let base = self.base_url.trim().trim_end_matches('/');
        if base.is_empty() { self.provider.default_base() } else { base }
    }
    pub fn endpoint(&self) -> String {
        match self.provider {
            Provider::Anthropic => format!("{}/v1/messages", self.base()),
            Provider::Ollama => format!("{}/api/chat", self.base()),
            _ => format!("{}/chat/completions", self.base()),
        }
    }
    pub fn models_endpoint(&self) -> String {
        match self.provider {
            Provider::Anthropic => format!("{}/v1/models?limit=1000", self.base()),
            Provider::Ollama => format!("{}/api/tags", self.base()),
            _ => format!("{}/models", self.base()),
        }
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
    // Unused files and apps show what a person opened and when: never sent.
    for p in snap.probes.iter().filter(|p| p.group != "Unused") {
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
        .filter(|f| !f.rule.starts_with("unused."))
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

fn client(timeout_secs: u64) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder().timeout(Duration::from_secs(timeout_secs)).build()?)
}

/// The message inside an error body. Gemini wraps its error object in an array.
fn error_message(v: &Value) -> &str {
    let v = v.get(0).unwrap_or(v);
    v["error"]["message"]
        .as_str()
        .or_else(|| v["error"].as_str())
        .or_else(|| v["message"].as_str())
        .or_else(|| v["detail"].as_str())
        .unwrap_or("unknown error")
}

/// Send the request and return the JSON body, or a readable error.
async fn send(cfg: &LlmConfig, req: reqwest::RequestBuilder) -> Result<Value> {
    let name = cfg.provider.label();
    let resp = req.send().await.map_err(|e| {
        if cfg.provider == Provider::Ollama {
            anyhow!("Could not reach Ollama at {} ({e}). Is `ollama serve` running?", cfg.base())
        } else {
            anyhow!("Could not reach {name} at {} ({e})", cfg.base())
        }
    })?;
    let status = resp.status();
    let body = resp.text().await.map_err(|_| anyhow!("{name}'s reply was cut off or took too long. Try again."))?;
    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    if !status.is_success() {
        bail!("{name} error {status}: {}", error_message(&v));
    }
    if v.is_null() {
        bail!("{name} did not reply with JSON. Check the base URL.");
    }
    Ok(v)
}

fn with_key(cfg: &LlmConfig, api_key: Option<&str>, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    match (cfg.provider, api_key.filter(|k| !k.is_empty())) {
        (Provider::Anthropic, k) => {
            let req = req.header("anthropic-version", "2026-10-21");
            if let Some(k) = k { req.header("x-api-key", k) } else { req }
        }
        (Provider::Ollama, _) | (_, None) => req,
        (_, Some(k)) => req.bearer_auth(k),
    }
}

/// Models that cannot answer a text question, by the names providers give them.
const NOT_CHAT: &[&str] = &[
    "embed", "whisper", "tts", "dall-e", "image", "moderation", "audio", "realtime", "transcribe", "speech", "voice",
    "sora", "veo", "imagen", "lyria", "nano-banana", "guard", "ocr", "rerank", "voxtral", "orpheus", "-live", ":batch",
    "babbage", "davinci", "video", "robotics", "computer-use",
];

fn parse_models(provider: Provider, v: &Value) -> Vec<String> {
    let (list, field) = if provider == Provider::Ollama { (&v["models"], "name") } else { (&v["data"], "id") };
    let mut ids: Vec<String> = list
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m[field].as_str())
        .map(|id| id.strip_prefix("models/").unwrap_or(id).to_string())
        .filter(|id| {
            let id = id.to_lowercase();
            !NOT_CHAT.iter().any(|w| id.contains(w))
        })
        .collect();
    // Anthropic lists the newest first; the others have no useful order.
    if provider != Provider::Anthropic {
        ids.sort();
    }
    let mut seen = std::collections::HashSet::new();
    ids.retain(|id| seen.insert(id.clone()));
    ids
}

/// Ask the provider which models it offers. Nothing about the scan is sent.
pub async fn list_models(cfg: &LlmConfig, api_key: Option<&str>) -> Result<Vec<String>> {
    let req = client(60)?.get(cfg.models_endpoint());
    let v = send(cfg, with_key(cfg, api_key, req)).await?;
    Ok(parse_models(cfg.provider, &v))
}

/// Options only some Claude models accept; the others reject them.
fn anthropic_body(model: &str, user: &str) -> (Value, bool) {
    let mut body = json!({
        "model": model,
        "max_tokens": 16000,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": user}],
    });
    if !["claude-haiku-4", "claude-sonnet-4-5"].iter().any(|m| model.starts_with(m)) {
        body["output_config"] = json!({"effort": "medium"});
    }
    let fallback = ["claude-opus-5", "claude-fable-5", "claude-sonnet-5-5"].iter().any(|m| model.starts_with(m));
    if fallback {
        body["fallbacks"] = json!("default");
    }
    (body, fallback)
}

/// Send the summary and return the model's text.
pub async fn analyze(cfg: &LlmConfig, api_key: Option<&str>, summary: &Value) -> Result<String> {
    if cfg.model.trim().is_empty() {
        bail!("No model is selected. Choose one in Settings.");
    }
    let user = format!(
        "Here is the disk scan summary as JSON:\n\n```json\n{}\n```",
        serde_json::to_string_pretty(summary)?
    );
    let req = with_key(cfg, api_key, client(300)?.post(cfg.endpoint()));
    let text = match cfg.provider {
        Provider::Anthropic => {
            let (body, fallback) = anthropic_body(&cfg.model, &user);
            let req = if fallback { req.header("anthropic-beta", "server-side-fallback-2026-07-01") } else { req };
            let v = send(cfg, req.json(&body)).await?;
            if v["stop_reason"] == "refusal" {
                bail!("The model declined to answer this request.");
            }
            let blocks = v["content"].as_array().map(Vec::as_slice).unwrap_or_default();
            let text: Vec<&str> = blocks.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect();
            text.join("\n\n")
        }
        provider => {
            let body = json!({
                "model": cfg.model,
                "stream": false,
                "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user}],
            });
            let v = send(cfg, req.json(&body)).await?;
            let message = if provider == Provider::Ollama { &v["message"] } else { &v["choices"][0]["message"] };
            let content = &message["content"];
            // Some models (Mistral's reasoning ones) reply with a list of typed parts.
            match content.as_array() {
                Some(parts) => parts.iter().filter_map(|p| p["text"].as_str()).collect::<Vec<_>>().join(""),
                None => content.as_str().unwrap_or_default().to_string(),
            }
        }
    };
    if text.trim().is_empty() {
        bail!("The response contained no text");
    }
    Ok(text)
}

#[cfg(test)]
mod provider_tests {
    use super::*;

    #[test]
    fn saved_settings_names() {
        // These names are in users' settings.json and in src/lib/providers.ts.
        for (p, name) in [
            (Provider::Anthropic, "anthropic"),
            (Provider::OpenAi, "open_ai"),
            (Provider::Gemini, "gemini"),
            (Provider::OpenRouter, "open_router"),
            (Provider::Groq, "groq"),
            (Provider::Mistral, "mistral"),
            (Provider::DeepSeek, "deep_seek"),
            (Provider::Xai, "xai"),
            (Provider::Ollama, "ollama"),
            (Provider::OpenAiCompatible, "open_ai_compatible"),
        ] {
            assert_eq!(serde_json::to_value(p).unwrap(), name);
        }
    }

    #[test]
    fn endpoints() {
        let mut cfg = LlmConfig { provider: Provider::Gemini, ..Default::default() };
        assert_eq!(cfg.endpoint(), "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions");
        cfg.provider = Provider::OpenAiCompatible;
        cfg.base_url = "http://localhost:1234/v1/".into();
        assert_eq!(cfg.endpoint(), "http://localhost:1234/v1/chat/completions");
        assert_eq!(cfg.models_endpoint(), "http://localhost:1234/v1/models");
    }

    #[test]
    fn model_lists() {
        let v = json!({"data": [{"id": "models/gemini-4-hydrogen"}, {"id": "models/gemini-embedding-001"}, {"id": "models/gemini-4-carbon"}]});
        assert_eq!(parse_models(Provider::Gemini, &v), ["gemini-4-carbon", "gemini-4-hydrogen"]);
        let v = json!({"models": [{"name": "llama3.1:latest"}]});
        assert_eq!(parse_models(Provider::Ollama, &v), ["llama3.1:latest"]);
        assert!(parse_models(Provider::OpenAi, &json!({})).is_empty());
    }

    #[test]
    fn error_shapes() {
        assert_eq!(error_message(&json!([{"error": {"message": "bad key"}}])), "bad key");
        assert_eq!(error_message(&json!({"error": {"message": "bad key"}})), "bad key");
        assert_eq!(error_message(&json!({"error": "no model"})), "no model");
        assert_eq!(error_message(&Value::Null), "unknown error");
    }

    #[test]
    fn claude_options_per_model() {
        let (opus, fb) = anthropic_body("claude-opus-5-5", "x");
        assert!(fb && opus["fallbacks"] == "default" && opus["output_config"]["effort"] == "medium");
        let (haiku, fb) = anthropic_body("claude-haiku-5-5", "x");
        assert!(!fb && haiku.get("fallbacks").is_none() && haiku.get("output_config").is_some());
        assert!(anthropic_body("claude-haiku-4-5", "x").0.get("output_config").is_none());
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
