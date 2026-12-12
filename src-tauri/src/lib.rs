//! Fathom desktop app: Tauri commands over fathom-core.
//!
//! Read-only by design. No command takes a path to write or a command to run:
//! the only files written are the app's own database, its settings, and
//! exports created (never overwritten) in the Downloads folder.

mod elevated;
mod settings;

use fathom_core::llm::{self, LlmConfig, Provider};
use fathom_core::model::*;
use fathom_core::mounts::real_mounts;
use fathom_core::perf::{Connection, Monitor, Point, Sample};
use fathom_core::scan::{run_scan, select_roots, Elevated};
use fathom_core::security::{self, Alert, Report};
use fathom_core::store::{Analysis, Diff, PerfMinute, ScanSummary, Store};
use serde::Serialize;
use settings::Settings;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::process::ChildStdin;

type CmdResult<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

struct ScanHandle {
    cancel: Arc<AtomicBool>,
}

pub struct AppState {
    store: Mutex<Store>,
    settings: Mutex<Settings>,
    scan: Mutex<Option<ScanHandle>>,
    helper_stdin: Arc<Mutex<Option<ChildStdin>>>,
    monitor: Mutex<Option<Monitor>>,
    /// When container names were last read.
    names_at: Mutex<Option<Instant>>,
    /// When performance history was last saved (Unix milliseconds).
    recorded: Mutex<i64>,
    /// Set while a security check runs; true asks it to stop.
    check: Mutex<Option<Arc<AtomicBool>>>,
}

#[derive(Serialize, Clone)]
struct ScanStarted {
    elevated: bool,
    trigger: String,
}

#[derive(Serialize, Clone)]
struct ScanDone {
    id: i64,
    cancelled: bool,
}

#[derive(Serialize, Clone)]
struct ScanError {
    message: String,
}

// ---------------------------------------------------------------- scanning

fn spawn_scan(app: AppHandle, elevated_scan: bool, trigger: &str) -> CmdResult<()> {
    let state = app.state::<AppState>();
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut slot = state.scan.lock().unwrap();
        if slot.is_some() {
            return Err("A scan is already running.".into());
        }
        *slot = Some(ScanHandle { cancel: cancel.clone() });
    }
    let opts = state.settings.lock().unwrap().scan_options();
    let keep = state.settings.lock().unwrap().keep_scans;
    let _ = app.emit("scan://started", ScanStarted { elevated: elevated_scan, trigger: trigger.into() });

    tauri::async_runtime::spawn(async move {
        let a = app.clone();
        let progress: Arc<dyn Fn(Progress) + Send + Sync> = Arc::new(move |p: Progress| {
            let _ = a.emit("scan://progress", &p);
        });
        let result: anyhow::Result<(i64, bool)> = async {
            let mut elevated_data: Option<Elevated> = None;
            if elevated_scan {
                let docker_root = fathom_core::probes::docker::info().await.root_dir;
                let roots = select_roots(&opts, &real_mounts());
                let p = progress.clone();
                let stdin = app.state::<AppState>().helper_stdin.clone();
                progress(Progress::Message { text: "Waiting for authorization (pkexec)".into() });
                elevated_data = Some(
                    elevated::run(&roots, opts.min_dir_bytes, docker_root, move |x| p(x), &stdin).await?,
                );
            }
            let snap = run_scan(opts, elevated_data, cancel.clone(), progress.clone()).await?;
            let st = app.state::<AppState>();
            let mut store = st.store.lock().unwrap();
            let id = store.save(&snap)?;
            store.prune(keep.max(2))?;
            Ok((id, snap.cancelled))
        }
        .await;

        app.state::<AppState>().scan.lock().unwrap().take();
        match result {
            Ok((id, cancelled)) => {
                let _ = app.emit("scan://done", ScanDone { id, cancelled });
            }
            Err(e) => {
                let _ = app.emit("scan://error", ScanError { message: format!("{e:#}") });
            }
        }
    });
    Ok(())
}

#[tauri::command]
async fn start_scan(app: AppHandle, elevated: bool) -> CmdResult<()> {
    if elevated && !cfg!(target_os = "linux") {
        return Err("Root scans are available on Linux only.".into());
    }
    spawn_scan(app, elevated, "manual")
}

#[tauri::command]
async fn cancel_scan(state: State<'_, AppState>) -> CmdResult<()> {
    if let Some(h) = state.scan.lock().unwrap().as_ref() {
        h.cancel.store(true, Ordering::Relaxed);
    }
    // Closing the helper's stdin tells a root scan to stop.
    state.helper_stdin.lock().unwrap().take();
    Ok(())
}

#[tauri::command]
async fn scan_running(state: State<'_, AppState>) -> CmdResult<bool> {
    Ok(state.scan.lock().unwrap().is_some())
}

// ---------------------------------------------------------------- reading

#[derive(Serialize)]
struct MountView {
    #[serde(flatten)]
    mount: MountInfo,
    selected: bool,
}

#[tauri::command]
async fn get_mounts(state: State<'_, AppState>) -> CmdResult<Vec<MountView>> {
    let roots = state.settings.lock().unwrap().roots.clone();
    Ok(real_mounts()
        .into_iter()
        .map(|m| MountView { selected: roots.is_empty() || roots.contains(&m.mount_point), mount: m })
        .collect())
}

#[tauri::command]
async fn list_scans(state: State<'_, AppState>) -> CmdResult<Vec<ScanSummary>> {
    state.store.lock().unwrap().list().map_err(err)
}

#[tauri::command]
async fn get_snapshot(state: State<'_, AppState>, id: Option<i64>) -> CmdResult<Option<Snapshot>> {
    let store = state.store.lock().unwrap();
    let id = match id {
        Some(i) => i,
        None => match store.latest_id().map_err(err)? {
            Some(i) => i,
            None => return Ok(None),
        },
    };
    store.load(id).map(Some).map_err(err)
}

#[derive(Serialize)]
struct TreeNode {
    path: String,
    name: String,
    size: u64,
    own_bytes: u64,
    files: u64,
    dirs: u64,
    mtime_max: i64,
    /// Space in this directory not covered by the children listed (small dirs and files).
    other: u64,
    children: Vec<TreeNode>,
}

fn node(store: &Store, id: i64, d: DirRecord, depth: u32) -> anyhow::Result<TreeNode> {
    let kids = if depth > 0 { store.children(id, &d.path)? } else { Vec::new() };
    let listed: u64 = kids.iter().map(|k| k.size).sum();
    let children = kids
        .into_iter()
        .take(200)
        .map(|k| node(store, id, k, depth - 1))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let name = std::path::Path::new(&d.path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| d.path.clone());
    Ok(TreeNode {
        other: d.size.saturating_sub(listed),
        path: d.path,
        name,
        size: d.size,
        own_bytes: d.own_bytes,
        files: d.files,
        dirs: d.dirs,
        mtime_max: d.mtime_max,
        children,
    })
}

#[tauri::command]
async fn get_tree(state: State<'_, AppState>, id: i64, path: String, depth: Option<u32>) -> CmdResult<Option<TreeNode>> {
    let store = state.store.lock().unwrap();
    let Some(d) = store.dir(id, &path).map_err(err)? else { return Ok(None) };
    node(&store, id, d, depth.unwrap_or(2).min(3)).map(Some).map_err(err)
}

#[tauri::command]
async fn diff_scans(state: State<'_, AppState>, old_id: i64, new_id: i64) -> CmdResult<Diff> {
    state.store.lock().unwrap().diff(old_id, new_id, 50).map_err(err)
}

#[tauri::command]
async fn delete_scan(state: State<'_, AppState>, id: i64) -> CmdResult<()> {
    state.store.lock().unwrap().delete(id).map_err(err)
}

/// Write a new file in the Downloads folder. Never overwrites.
fn export(stem: &str, ext: &str, content: &str) -> CmdResult<String> {
    use std::io::Write;
    let dir = settings::export_dir();
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    for n in 0..100 {
        let name = if n == 0 { format!("{stem}-{stamp}.{ext}") } else { format!("{stem}-{stamp}-{n}.{ext}") };
        let path = dir.join(name);
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                f.write_all(content.as_bytes()).map_err(err)?;
                return Ok(path.to_string_lossy().into_owned());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(err(e)),
        }
    }
    Err("Could not pick a file name for the export.".into())
}

/// The full snapshot as JSON.
#[tauri::command]
async fn export_scan(state: State<'_, AppState>, id: i64) -> CmdResult<String> {
    let json = state.store.lock().unwrap().export_json(id).map_err(err)?;
    export(&format!("fathom-scan-{id}"), "json", &json)
}

/// The suggested commands as a script in which every line is commented out.
/// The file is not made executable.
#[tauri::command]
async fn export_script(state: State<'_, AppState>, id: i64) -> CmdResult<String> {
    let snap = state.store.lock().unwrap().load(id).map_err(err)?;
    export(&format!("fathom-cleanup-{id}"), if cfg!(windows) { "ps1" } else { "sh" }, &fathom_core::script::script(&snap))
}

// ------------------------------------------------------------- performance

/// A reading from the one monitor, which is created on first use.
fn take_sample(app: &AppHandle, expand: &[String], watch_net: bool) -> CmdResult<Sample> {
    let state = app.state::<AppState>();
    let mut slot = state.monitor.lock().unwrap();
    if slot.is_none() {
        *slot = Some(Monitor::new().map_err(err)?);
    }
    Ok(slot.as_mut().expect("just set").sample(expand, watch_net))
}

#[tauri::command]
async fn perf_sample(app: AppHandle, expand: Vec<String>, watch_net: bool) -> CmdResult<Sample> {
    let state = app.state::<AppState>();
    let due = {
        let mut at = state.names_at.lock().unwrap();
        let due = at.is_none_or(|t| t.elapsed() > Duration::from_secs(30));
        if due {
            *at = Some(Instant::now());
        }
        due
    };
    if due {
        // Asking Docker can be slow, so the reading does not wait for it.
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            let names = fathom_core::probes::docker::names().await;
            if let Some(m) = app.state::<AppState>().monitor.lock().unwrap().as_mut() {
                m.set_containers(names);
            }
        });
    }
    tokio::task::spawn_blocking(move || take_sample(&app, &expand, watch_net)).await.map_err(err)?
}

#[tauri::command]
async fn perf_connections(app: AppHandle) -> CmdResult<Vec<Connection>> {
    tokio::task::spawn_blocking(move || Ok(app.state::<AppState>().monitor.lock().unwrap().as_ref().map(Monitor::connections).unwrap_or_default())).await.map_err(err)?
}

#[tauri::command]
async fn perf_history(state: State<'_, AppState>, hours: u32) -> CmdResult<Vec<PerfMinute>> {
    let since = fathom_core::util::now_unix() - i64::from(hours.clamp(1, 168)) * 3600;
    state.store.lock().unwrap().perf_since(since).map_err(err)
}

#[tauri::command]
async fn clear_perf_history(state: State<'_, AppState>) -> CmdResult<()> {
    state.store.lock().unwrap().clear_perf().map_err(err)
}

/// Performance history, only if turned on: two readings a minute, saved as one row.
fn start_recorder(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            if !app.state::<AppState>().settings.lock().unwrap().perf_history {
                continue;
            }
            let a = app.clone();
            let _ = tokio::task::spawn_blocking(move || record(&a)).await;
        }
    });
}

fn record(app: &AppHandle) {
    let Ok(s) = take_sample(app, &[], false) else { return };
    let state = app.state::<AppState>();
    let mut last = state.recorded.lock().unwrap();
    if s.t - *last < 55_000 {
        return;
    }
    let minute: Vec<&Point> = s.history.iter().filter(|p| p.t > s.t - 60_000).collect();
    let n = minute.len().max(1) as f64;
    let avg = |f: fn(&Point) -> f64| minute.iter().map(|p| f(p)).sum::<f64>() / n;
    let point = Point {
        t: s.t,
        cpu: avg(|p| f64::from(p.cpu)) as f32,
        memory: avg(|p| p.memory as f64) as u64,
        swap: avg(|p| p.swap as f64) as u64,
        disk_read: avg(|p| p.disk_read),
        disk_write: avg(|p| p.disk_write),
        rx: avg(|p| p.rx),
        tx: avg(|p| p.tx),
    };
    // The biggest by processor and by memory.
    let mut by_cpu: Vec<&fathom_core::perf::App> = s.apps.iter().collect();
    by_cpu.sort_by(|a, b| b.cpu.total_cmp(&a.cpu));
    let mut by_mem = by_cpu.clone();
    by_mem.sort_by_key(|a| std::cmp::Reverse(a.memory));
    let mut apps: Vec<(String, f32, u64)> = Vec::new();
    for a in by_cpu.into_iter().take(5).chain(by_mem.into_iter().take(8)) {
        if !apps.iter().any(|x| x.0 == a.name) {
            apps.push((a.name.clone(), a.cpu, a.memory));
        }
    }
    if state.store.lock().unwrap().save_perf(&PerfMinute { point, apps }).is_ok() {
        *last = s.t;
    }
}

// ---------------------------------------------------------------- security

/// Lets one check run at a time, and lets it be stopped.
fn start_check(state: &AppState) -> CmdResult<Arc<AtomicBool>> {
    let mut slot = state.check.lock().unwrap();
    if slot.is_some() {
        return Err("A check is already running.".into());
    }
    let cancel = Arc::new(AtomicBool::new(false));
    *slot = Some(cancel.clone());
    Ok(cancel)
}

#[tauri::command]
async fn security_check(app: AppHandle) -> CmdResult<Report> {
    let cancel = start_check(&app.state::<AppState>())?;
    let a = app.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut r = security::check(&cancel, &mut |s| {
            let _ = a.emit("security://step", s);
        })?;
        a.state::<AppState>().store.lock().unwrap().save_security(&mut r)?;
        anyhow::Ok(r)
    })
    .await;
    app.state::<AppState>().check.lock().unwrap().take();
    res.map_err(err)?.map_err(|e| format!("{e:#}"))
}

/// Only if ClamAV is installed, and only when asked.
#[tauri::command]
async fn clamav_scan(app: AppHandle) -> CmdResult<Vec<Alert>> {
    let cancel = start_check(&app.state::<AppState>())?;
    let res = tokio::task::spawn_blocking(move || security::clamav::scan(&security::clamav::folders(), &cancel)).await;
    app.state::<AppState>().check.lock().unwrap().take();
    res.map_err(err)?.map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn security_cancel(state: State<'_, AppState>) -> CmdResult<()> {
    if let Some(c) = state.check.lock().unwrap().as_ref() {
        c.store(true, Ordering::Relaxed);
    }
    Ok(())
}

#[tauri::command]
async fn security_report(state: State<'_, AppState>) -> CmdResult<Option<Report>> {
    state.store.lock().unwrap().security().map_err(err)
}

#[tauri::command]
async fn security_trust(state: State<'_, AppState>, id: String, on: bool) -> CmdResult<()> {
    state.store.lock().unwrap().trust(&id, on).map_err(err)
}

/// The startup list was read: nothing in it is new any more.
#[tauri::command]
async fn security_startup_seen(state: State<'_, AppState>) -> CmdResult<()> {
    let store = state.store.lock().unwrap();
    match store.security().map_err(err)? {
        Some(r) => store.startup_seen(&r.startup).map_err(err),
        None => Ok(()),
    }
}

/// Security watch, only if turned on: a quick look every 15 minutes, and a
/// desktop notification for each new thing. It stops nothing by itself.
fn start_watch(app: AppHandle) {
    use tauri_plugin_notification::NotificationExt;
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(900)).await;
            if !app.state::<AppState>().settings.lock().unwrap().security_watch {
                continue;
            }
            let a = app.clone();
            let news = tokio::task::spawn_blocking(move || {
                let (alerts, startup) = security::quick()?;
                a.state::<AppState>().store.lock().unwrap().unannounced(alerts, startup)
            })
            .await;
            let Ok(Ok((alerts, startup))) = news else { continue };
            let mut lines: Vec<String> = alerts.iter().map(|a| a.title.clone()).collect();
            lines.extend(startup.iter().map(|s| format!("New: \"{}\" now starts by itself", s.name)));
            if !lines.is_empty() {
                let more = lines.len().saturating_sub(3);
                lines.truncate(3);
                if more > 0 {
                    lines.push(format!("and {more} more"));
                }
                let _ = app.notification().builder().title("Fathom: worth a look").body(lines.join("\n")).show();
                let _ = app.emit("security://news", ());
            }
        }
    });
}

// ---------------------------------------------------------------- settings

#[tauri::command]
async fn get_settings(state: State<'_, AppState>) -> CmdResult<Settings> {
    Ok(state.settings.lock().unwrap().clone())
}

#[tauri::command]
async fn save_settings(state: State<'_, AppState>, settings: Settings) -> CmdResult<()> {
    settings.save().map_err(err)?;
    *state.settings.lock().unwrap() = settings;
    Ok(())
}

#[derive(Serialize)]
struct Environment {
    /// "linux", "macos" or "windows".
    os: String,
    /// Root scans need pkexec and the helper: Linux only.
    can_elevate: bool,
    helper: Option<String>,
    helper_installed: bool,
    db_path: String,
    settings_path: String,
    export_dir: String,
    /// How to scan on a schedule while the app is closed, for this OS.
    schedule_label: String,
    schedule_hint: String,
}

fn schedule_hint(exe: &str) -> (&'static str, String) {
    if cfg!(target_os = "macos") {
        (
            "launchd",
            format!(
                "<!-- ~/Library/LaunchAgents/io.github.fathom.scan.plist -->\n\
                 <?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                 <plist version=\"1.0\"><dict>\n\
                 \x20 <key>Label</key><string>io.github.fathom.scan</string>\n\
                 \x20 <key>ProgramArguments</key><array><string>{exe}</string><string>--scan-headless</string></array>\n\
                 \x20 <key>StartCalendarInterval</key><dict><key>Weekday</key><integer>1</integer><key>Hour</key><integer>10</integer></dict>\n\
                 \x20 <key>LowPriorityIO</key><true/><key>Nice</key><integer>10</integer>\n\
                 </dict></plist>\n\n\
                 <!-- then: launchctl load ~/Library/LaunchAgents/io.github.fathom.scan.plist -->"
            ),
        )
    } else if cfg!(windows) {
        (
            "Task Scheduler",
            format!(
                "# In PowerShell:\n\
                 schtasks /Create /SC WEEKLY /D MON /ST 10:00 /TN \"Fathom scan\" /TR \"\\\"{exe}\\\" --scan-headless\""
            ),
        )
    } else {
        (
            "systemd",
            format!(
                "# ~/.config/systemd/user/fathom-scan.service\n\
                 [Unit]\nDescription=Fathom disk usage scan (read-only)\n\n\
                 [Service]\nType=oneshot\nNice=10\nIOSchedulingClass=idle\nExecStart={exe} --scan-headless\n\n\
                 # ~/.config/systemd/user/fathom-scan.timer\n\
                 [Unit]\nDescription=Weekly Fathom disk usage scan\n\n\
                 [Timer]\nOnCalendar=weekly\nPersistent=true\nRandomizedDelaySec=1h\n\n\
                 [Install]\nWantedBy=timers.target\n\n\
                 # then: systemctl --user daemon-reload && systemctl --user enable --now fathom-scan.timer"
            ),
        )
    }
}

#[tauri::command]
async fn get_environment() -> CmdResult<Environment> {
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| "fathom".into());
    let (label, hint) = schedule_hint(&exe);
    let helper = elevated::helper_path();
    Ok(Environment {
        os: std::env::consts::OS.into(),
        can_elevate: cfg!(target_os = "linux"),
        helper_installed: helper.as_deref() == Some(std::path::Path::new(elevated::INSTALLED_HELPER)),
        helper: helper.map(|p| p.to_string_lossy().into_owned()),
        db_path: settings::db_path().to_string_lossy().into_owned(),
        settings_path: Settings::path().to_string_lossy().into_owned(),
        export_dir: settings::export_dir().to_string_lossy().into_owned(),
        schedule_label: label.into(),
        schedule_hint: hint,
    })
}

// ---------------------------------------------------------------- LLM

const KEYRING_SERVICE: &str = "io.github.fathom";

#[tauri::command]
async fn set_api_key(provider: Provider, key: String) -> CmdResult<()> {
    tokio::task::spawn_blocking(move || {
        let e = keyring::Entry::new(KEYRING_SERVICE, provider.id()).map_err(err)?;
        e.set_password(key.trim()).map_err(err)
    })
    .await
    .map_err(err)?
}

#[tauri::command]
async fn delete_api_key(provider: Provider) -> CmdResult<()> {
    tokio::task::spawn_blocking(move || {
        let e = keyring::Entry::new(KEYRING_SERVICE, provider.id()).map_err(err)?;
        match e.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(x) => Err(err(x)),
        }
    })
    .await
    .map_err(err)?
}

fn read_key(provider: Provider) -> CmdResult<Option<String>> {
    let e = keyring::Entry::new(KEYRING_SERVICE, provider.id()).map_err(err)?;
    match e.get_password() {
        Ok(k) => Ok(Some(k)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(x) => Err(format!("Could not read the OS keyring: {x}")),
    }
}

#[tauri::command]
async fn api_key_status(provider: Provider) -> CmdResult<bool> {
    tokio::task::spawn_blocking(move || read_key(provider).map(|k| k.is_some())).await.map_err(err)?
}

/// The stored key, or an error if this provider cannot work without one.
async fn key_for(provider: Provider) -> CmdResult<Option<String>> {
    if !provider.uses_key() {
        return Ok(None);
    }
    let key = tokio::task::spawn_blocking(move || read_key(provider)).await.map_err(err)??;
    if key.is_none() && provider.requires_key() {
        return Err(format!("No API key is stored for {}. Add one in Settings.", provider.label()));
    }
    Ok(key)
}

/// Model ids for the dropdown in Settings. Sends the key, and nothing about the disk.
#[tauri::command]
async fn list_models(provider: Provider, base_url: String) -> CmdResult<Vec<String>> {
    let key = key_for(provider).await?;
    let cfg = LlmConfig { provider, base_url, ..Default::default() };
    llm::list_models(&cfg, key.as_deref()).await.map_err(|e| format!("{e:#}"))
}

fn summary_for(state: &AppState, id: i64) -> CmdResult<(serde_json::Value, settings::LlmSettings)> {
    let llm_settings = state.settings.lock().unwrap().llm.clone();
    let store = state.store.lock().unwrap();
    let snap = store.load(id).map_err(err)?;
    let dirs = store.all_dirs(id).map_err(err)?;
    Ok((llm::build_summary(&snap, &dirs, &llm_settings.config), llm_settings))
}

/// Exactly what would be sent to the model, so the user can check it first.
#[tauri::command]
async fn llm_preview(state: State<'_, AppState>, id: i64) -> CmdResult<String> {
    let (summary, _) = summary_for(&state, id)?;
    serde_json::to_string_pretty(&summary).map_err(err)
}

#[tauri::command]
async fn llm_analyze(state: State<'_, AppState>, id: i64) -> CmdResult<Analysis> {
    let (summary, s) = summary_for(&state, id)?;
    if !s.enabled {
        return Err("LLM analysis is turned off. Enable it in Settings first.".into());
    }
    let provider = s.config.provider;
    let key = key_for(provider).await?;
    let text = llm::analyze(&s.config, key.as_deref(), &summary).await.map_err(|e| format!("{e:#}"))?;
    state
        .store
        .lock()
        .unwrap()
        .save_analysis(id, provider.id(), &s.config.model, &text)
        .map_err(err)
}

#[tauri::command]
async fn list_analyses(state: State<'_, AppState>, id: i64) -> CmdResult<Vec<Analysis>> {
    state.store.lock().unwrap().analyses(id).map_err(err)
}

// ---------------------------------------------------------------- app

/// Background scans while the app is open (Settings → schedule).
fn start_scheduler(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(300)).await;
            let state = app.state::<AppState>();
            let hours = state.settings.lock().unwrap().schedule_hours;
            if hours == 0 || state.scan.lock().unwrap().is_some() {
                continue;
            }
            let last = state.store.lock().unwrap().list().ok().and_then(|l| l.first().map(|s| s.finished_at)).unwrap_or(0);
            if fathom_core::util::now_unix() - last >= i64::from(hours) * 3600 {
                let _ = spawn_scan(app.clone(), false, "schedule");
            }
        }
    });
}

/// `fathom --scan-headless`: one scan, saved to the database, for systemd timers,
/// launchd agents or Task Scheduler.
pub fn headless_scan() -> i32 {
    let settings = Settings::load();
    let rt = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("fathom: {e}");
            return 1;
        }
    };
    let progress: Arc<dyn Fn(Progress) + Send + Sync> = Arc::new(|p| {
        if let Progress::Message { text } = p {
            eprintln!("{text}");
        }
    });
    let res = rt.block_on(run_scan(settings.scan_options(), None, Arc::new(AtomicBool::new(false)), progress));
    match res.and_then(|snap| {
        let mut store = Store::open(&settings::db_path())?;
        let id = store.save(&snap)?;
        store.prune(settings.keep_scans.max(2))?;
        Ok((id, snap))
    }) {
        Ok((id, snap)) => {
            let safe: u64 = snap.findings.iter().filter(|f| f.safety == Safety::Safe).map(|f| f.reclaimable).sum();
            println!(
                "fathom: saved scan {id}: {} findings, {} safely reclaimable",
                snap.findings.len(),
                fathom_core::util::human(safe)
            );
            0
        }
        Err(e) => {
            eprintln!("fathom: scan failed: {e:#}");
            1
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let store = Store::open(&settings::db_path()).expect("could not open the Fathom database");
    let state = AppState {
        store: Mutex::new(store),
        settings: Mutex::new(Settings::load()),
        scan: Mutex::new(None),
        helper_stdin: Arc::new(Mutex::new(None)),
        monitor: Mutex::new(None),
        names_at: Mutex::new(None),
        recorded: Mutex::new(0),
        check: Mutex::new(None),
    };
    tauri::Builder::default()
        .manage(state)
        // Used from Rust only: the page has no permission to call it.
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            start_scheduler(app.handle().clone());
            start_recorder(app.handle().clone());
            start_watch(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            start_scan,
            cancel_scan,
            scan_running,
            get_mounts,
            list_scans,
            get_snapshot,
            get_tree,
            diff_scans,
            delete_scan,
            export_scan,
            export_script,
            perf_sample,
            perf_connections,
            perf_history,
            clear_perf_history,
            security_check,
            clamav_scan,
            security_cancel,
            security_report,
            security_trust,
            security_startup_seen,
            get_settings,
            save_settings,
            get_environment,
            set_api_key,
            delete_api_key,
            api_key_status,
            list_models,
            llm_preview,
            llm_analyze,
            list_analyses,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Fathom");
}
