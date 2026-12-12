//! Non-secret settings, stored as JSON in ~/.config/fathom/settings.json.
//! API keys never go here: they live in the OS keyring (Secret Service).

use fathom_core::llm::LlmConfig;
use fathom_core::scan::ScanOptions;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct LlmSettings {
    /// Off unless the user opts in.
    pub enabled: bool,
    #[serde(flatten)]
    pub config: LlmConfig,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Mount points to scan; empty = all real filesystems.
    pub roots: Vec<String>,
    pub min_dir_mb: u64,
    pub large_file_gb: f64,
    pub old_days: u32,
    pub stale_days: i64,
    pub keep_scans: usize,
    /// Files, projects and apps not used for this long are listed as unused.
    pub unused_months: u32,
    /// Compare the content of big files to find copies; makes scans slower.
    pub find_duplicates: bool,
    /// Keep a week of processor, memory, disk and network use.
    pub perf_history: bool,
    /// Look for new security alerts now and then while the app is open.
    pub security_watch: bool,
    /// Background scans while the app is open; 0 = off.
    pub schedule_hours: u32,
    pub llm: LlmSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            min_dir_mb: 4,
            large_file_gb: 2.0,
            old_days: 90,
            stale_days: 90,
            keep_scans: 30,
            unused_months: 12,
            find_duplicates: false,
            perf_history: false,
            security_watch: false,
            schedule_hours: 0,
            llm: LlmSettings::default(),
        }
    }
}

impl Settings {
    pub fn path() -> PathBuf {
        dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("fathom").join("settings.json")
    }

    pub fn load() -> Self {
        std::fs::read_to_string(Self::path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> anyhow::Result<()> {
        let p = Self::path();
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        std::fs::rename(tmp, p)?;
        Ok(())
    }

    pub fn scan_options(&self) -> ScanOptions {
        ScanOptions {
            roots: self.roots.clone(),
            min_dir_bytes: self.min_dir_mb.max(1) << 20,
            top_files: 500,
            large_file_bytes: (self.large_file_gb.max(0.1) * (1u64 << 30) as f64) as u64,
            old_days: self.old_days.max(1),
            stale_days: self.stale_days.max(1),
            unused_days: i64::from(self.unused_months.max(1)) * 365 / 12,
            find_duplicates: self.find_duplicates,
        }
    }
}

pub fn db_path() -> PathBuf {
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("fathom").join("fathom.db")
}

pub fn export_dir() -> PathBuf {
    dirs::download_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
}
