//! Snapshot store: one row set per scan in SQLite, so history can answer
//! "what grew 20 GB since last week?".

use crate::model::*;
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use crate::perf::Point;
use crate::security::{Alert, Confidence, Report, StartupItem};
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub struct Store {
    conn: Connection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub id: i64,
    pub started_at: i64,
    pub finished_at: i64,
    pub used: u64,
    pub walked: u64,
    pub reclaimable_safe: u64,
    pub reclaimable_total: u64,
    pub findings: u64,
    pub cancelled: bool,
    pub roots: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Analysis {
    pub id: i64,
    pub scan_id: i64,
    pub created_at: i64,
    pub provider: String,
    pub model: String,
    pub text: String,
}

/// One minute of computer use, kept only if the person turned history on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerfMinute {
    pub point: Point,
    /// The apps using most then: (name, percent of the machine, memory).
    pub apps: Vec<(String, f32, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirDelta {
    pub path: String,
    pub old_size: u64,
    pub new_size: u64,
    pub delta: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryDelta {
    pub category: String,
    pub old_size: u64,
    pub new_size: u64,
    pub delta: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Diff {
    pub old: ScanSummary,
    pub new: ScanSummary,
    pub used_delta: i64,
    pub grew: Vec<DirDelta>,
    pub shrank: Vec<DirDelta>,
    pub categories: Vec<CategoryDelta>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS scans(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at INTEGER NOT NULL,
                finished_at INTEGER NOT NULL,
                used INTEGER NOT NULL,
                walked INTEGER NOT NULL,
                reclaimable_safe INTEGER NOT NULL,
                reclaimable_total INTEGER NOT NULL,
                findings INTEGER NOT NULL,
                cancelled INTEGER NOT NULL,
                roots TEXT NOT NULL,
                snapshot TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS dirs(
                scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                path TEXT NOT NULL,
                parent TEXT,
                depth INTEGER NOT NULL,
                size INTEGER NOT NULL,
                own_bytes INTEGER NOT NULL,
                files INTEGER NOT NULL,
                dirs INTEGER NOT NULL,
                mtime_max INTEGER NOT NULL,
                PRIMARY KEY(scan_id, path)
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS dirs_parent ON dirs(scan_id, parent);
             CREATE TABLE IF NOT EXISTS analyses(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                created_at INTEGER NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                text TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS perf(
                t INTEGER PRIMARY KEY,
                point TEXT NOT NULL,
                apps TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS security(
                kind TEXT NOT NULL,
                id TEXT NOT NULL,
                at INTEGER NOT NULL,
                data TEXT NOT NULL DEFAULT '',
                PRIMARY KEY(kind, id)
             ) WITHOUT ROWID;",
        )?;
        Ok(Store { conn })
    }

    /// Save a snapshot; directory rows go to their own table, the rest as JSON.
    pub fn save(&mut self, snap: &Snapshot) -> Result<i64> {
        let mut lean = snap.clone();
        let mut dirs = Vec::new();
        for w in &mut lean.walks {
            dirs.append(&mut w.dirs_kept);
        }
        let used: u64 = snap
            .walks
            .iter()
            .filter_map(|w| crate::mounts::mount_of(&snap.mounts, &w.root))
            .map(|m| m.used)
            .sum();
        let walked: u64 = snap.walks.iter().map(|w| w.bytes).sum();
        let safe: u64 = snap.findings.iter().filter(|f| f.safety == Safety::Safe).map(|f| f.reclaimable).sum();
        let total: u64 = snap.findings.iter().map(|f| f.reclaimable).sum();
        let roots: Vec<&str> = snap.walks.iter().map(|w| w.root.as_str()).collect();

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO scans(started_at, finished_at, used, walked, reclaimable_safe, reclaimable_total, findings, cancelled, roots, snapshot)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                snap.started_at,
                snap.finished_at,
                used as i64,
                walked as i64,
                safe as i64,
                total as i64,
                snap.findings.len() as i64,
                snap.cancelled,
                serde_json::to_string(&roots)?,
                serde_json::to_string(&lean)?,
            ],
        )?;
        let id = tx.last_insert_rowid();
        {
            let mut st = tx.prepare(
                "INSERT OR REPLACE INTO dirs(scan_id, path, parent, depth, size, own_bytes, files, dirs, mtime_max)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            for d in &dirs {
                let parent = if d.depth == 0 {
                    None
                } else {
                    Path::new(&d.path).parent().map(|p| p.to_string_lossy().into_owned())
                };
                st.execute(params![
                    id,
                    d.path,
                    parent,
                    d.depth,
                    d.size as i64,
                    d.own_bytes as i64,
                    d.files as i64,
                    d.dirs as i64,
                    d.mtime_max
                ])?;
            }
        }
        tx.commit()?;
        Ok(id)
    }

    fn summary_row(r: &rusqlite::Row) -> rusqlite::Result<ScanSummary> {
        let roots: String = r.get(9)?;
        Ok(ScanSummary {
            id: r.get(0)?,
            started_at: r.get(1)?,
            finished_at: r.get(2)?,
            used: r.get::<_, i64>(3)? as u64,
            walked: r.get::<_, i64>(4)? as u64,
            reclaimable_safe: r.get::<_, i64>(5)? as u64,
            reclaimable_total: r.get::<_, i64>(6)? as u64,
            findings: r.get::<_, i64>(7)? as u64,
            cancelled: r.get(8)?,
            roots: serde_json::from_str(&roots).unwrap_or_default(),
        })
    }

    const SUMMARY_COLS: &'static str =
        "id, started_at, finished_at, used, walked, reclaimable_safe, reclaimable_total, findings, cancelled, roots";

    pub fn list(&self) -> Result<Vec<ScanSummary>> {
        let mut st = self.conn.prepare(&format!("SELECT {} FROM scans ORDER BY id DESC", Self::SUMMARY_COLS))?;
        let rows = st.query_map([], Self::summary_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn summary(&self, id: i64) -> Result<ScanSummary> {
        Ok(self.conn.query_row(
            &format!("SELECT {} FROM scans WHERE id = ?1", Self::SUMMARY_COLS),
            [id],
            Self::summary_row,
        )?)
    }

    pub fn latest_id(&self) -> Result<Option<i64>> {
        Ok(self.conn.query_row("SELECT max(id) FROM scans", [], |r| r.get(0)).optional()?.flatten())
    }

    /// The snapshot without directory rows (use `children`/`dirs` for those).
    pub fn load(&self, id: i64) -> Result<Snapshot> {
        let json: String = self.conn.query_row("SELECT snapshot FROM scans WHERE id = ?1", [id], |r| r.get(0))?;
        let mut s: Snapshot = serde_json::from_str(&json)?;
        s.id = Some(id);
        Ok(s)
    }

    fn dir_row(r: &rusqlite::Row) -> rusqlite::Result<DirRecord> {
        Ok(DirRecord {
            path: r.get(0)?,
            depth: r.get(1)?,
            size: r.get::<_, i64>(2)? as u64,
            own_bytes: r.get::<_, i64>(3)? as u64,
            files: r.get::<_, i64>(4)? as u64,
            dirs: r.get::<_, i64>(5)? as u64,
            mtime_max: r.get(6)?,
        })
    }

    pub fn dir(&self, id: i64, path: &str) -> Result<Option<DirRecord>> {
        Ok(self
            .conn
            .query_row(
                "SELECT path, depth, size, own_bytes, files, dirs, mtime_max FROM dirs WHERE scan_id=?1 AND path=?2",
                params![id, path],
                Self::dir_row,
            )
            .optional()?)
    }

    pub fn children(&self, id: i64, path: &str) -> Result<Vec<DirRecord>> {
        let mut st = self.conn.prepare(
            "SELECT path, depth, size, own_bytes, files, dirs, mtime_max FROM dirs
             WHERE scan_id=?1 AND parent=?2 ORDER BY size DESC",
        )?;
        let rows = st.query_map(params![id, path], Self::dir_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn all_dirs(&self, id: i64) -> Result<Vec<DirRecord>> {
        let mut st = self.conn.prepare(
            "SELECT path, depth, size, own_bytes, files, dirs, mtime_max FROM dirs WHERE scan_id=?1 ORDER BY path",
        )?;
        let rows = st.query_map([id], Self::dir_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Full snapshot, including directory rows, as pretty JSON.
    pub fn export_json(&self, id: i64) -> Result<String> {
        let mut s = self.load(id)?;
        let dirs = self.all_dirs(id)?;
        for w in &mut s.walks {
            let root = w.root.trim_end_matches('/').to_string();
            w.dirs_kept = dirs
                .iter()
                .filter(|d| d.path == w.root || root.is_empty() || d.path.starts_with(&format!("{root}/")))
                .cloned()
                .collect();
        }
        // A root of "/" would claim every path; keep each dir in its deepest root only.
        let roots: Vec<String> = s.walks.iter().map(|w| w.root.clone()).collect();
        for w in &mut s.walks {
            let mine = w.root.clone();
            w.dirs_kept.retain(|d| {
                let best = roots
                    .iter()
                    .filter(|r| d.path == **r || d.path.starts_with(&format!("{}/", r.trim_end_matches('/'))))
                    .max_by_key(|r| r.len());
                best.is_none_or(|b| *b == mine)
            });
        }
        Ok(serde_json::to_string_pretty(&s)?)
    }

    pub fn save_analysis(&self, scan_id: i64, provider: &str, model: &str, text: &str) -> Result<Analysis> {
        let now = crate::util::now_unix();
        self.conn.execute(
            "INSERT INTO analyses(scan_id, created_at, provider, model, text) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![scan_id, now, provider, model, text],
        )?;
        Ok(Analysis { id: self.conn.last_insert_rowid(), scan_id, created_at: now, provider: provider.into(), model: model.into(), text: text.into() })
    }

    pub fn analyses(&self, scan_id: i64) -> Result<Vec<Analysis>> {
        let mut st = self.conn.prepare(
            "SELECT id, scan_id, created_at, provider, model, text FROM analyses WHERE scan_id=?1 ORDER BY id DESC",
        )?;
        let rows = st.query_map([scan_id], |r| {
            Ok(Analysis { id: r.get(0)?, scan_id: r.get(1)?, created_at: r.get(2)?, provider: r.get(3)?, model: r.get(4)?, text: r.get(5)? })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn delete(&self, id: i64) -> Result<()> {
        self.conn.execute("DELETE FROM scans WHERE id = ?1", [id])?;
        Ok(())
    }

    // ------------------------------------------------- performance history

    /// One minute of use. Older than a week is dropped.
    pub fn save_perf(&self, m: &PerfMinute) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO perf(t, point, apps) VALUES (?1, ?2, ?3)",
            params![m.point.t / 1000, serde_json::to_string(&m.point)?, serde_json::to_string(&m.apps)?],
        )?;
        self.conn.execute("DELETE FROM perf WHERE t < ?1", [m.point.t / 1000 - 7 * 86_400])?;
        Ok(())
    }

    pub fn perf_since(&self, t: i64) -> Result<Vec<PerfMinute>> {
        let mut st = self.conn.prepare("SELECT point, apps FROM perf WHERE t >= ?1 ORDER BY t")?;
        let rows = st.query_map([t], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        Ok(rows
            .flatten()
            .filter_map(|(p, a)| Some(PerfMinute { point: serde_json::from_str(&p).ok()?, apps: serde_json::from_str(&a).ok()? }))
            .collect())
    }

    pub fn clear_perf(&self) -> Result<()> {
        self.conn.execute("DELETE FROM perf", [])?;
        Ok(())
    }

    // ----------------------------------------------------------- security

    fn ids(&self, kind: &str) -> Result<HashSet<String>> {
        let mut st = self.conn.prepare("SELECT id FROM security WHERE kind=?1")?;
        let rows = st.query_map([kind], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn mark<'a>(&self, kind: &str, ids: impl Iterator<Item = &'a str>) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        for id in ids {
            tx.execute("INSERT OR IGNORE INTO security(kind, id, at) VALUES (?1, ?2, ?3)", params![kind, id, crate::util::now_unix()])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Say what is new and what the person trusts, and remember the report.
    pub fn save_security(&self, r: &mut Report) -> Result<()> {
        // The first check has nothing to compare with, so nothing is "new" in it.
        if self.ids("startup")?.is_empty() {
            self.mark("startup", r.startup.iter().map(|s| s.id.as_str()))?;
        }
        self.mark("alert", r.alerts.iter().map(|a| a.id.as_str()))?;
        self.conn.execute(
            "INSERT OR REPLACE INTO security(kind, id, at, data) VALUES ('report', 'last', ?1, ?2)",
            params![r.checked_at, serde_json::to_string(r)?],
        )?;
        self.annotate(r)
    }

    fn annotate(&self, r: &mut Report) -> Result<()> {
        let (trusted, known) = (self.ids("trust")?, self.ids("startup")?);
        for a in &mut r.alerts {
            a.trusted = trusted.contains(&a.id);
        }
        for s in &mut r.startup {
            s.new = !known.contains(&s.id);
        }
        Ok(())
    }

    /// The last security check, with today's trust decisions.
    pub fn security(&self) -> Result<Option<Report>> {
        let s: Option<String> = self.conn.query_row("SELECT data FROM security WHERE kind='report' AND id='last'", [], |r| r.get(0)).optional()?;
        let Some(mut r) = s.and_then(|s| serde_json::from_str::<Report>(&s).ok()) else { return Ok(None) };
        self.annotate(&mut r)?;
        Ok(Some(r))
    }

    pub fn trust(&self, id: &str, on: bool) -> Result<()> {
        if on {
            return self.mark("trust", std::iter::once(id));
        }
        self.conn.execute("DELETE FROM security WHERE kind='trust' AND id=?1", [id])?;
        Ok(())
    }

    /// The person has looked at the startup list: nothing in it is new any more.
    pub fn startup_seen(&self, items: &[StartupItem]) -> Result<()> {
        self.mark("startup", items.iter().map(|s| s.id.as_str()))
    }

    /// What the background watch has not told the person yet. Each is told once.
    pub fn unannounced(&self, alerts: Vec<Alert>, startup: Vec<StartupItem>) -> Result<(Vec<Alert>, Vec<StartupItem>)> {
        if self.ids("startup")?.is_empty() {
            self.startup_seen(&startup)?;
        }
        let (told, trusted, known) = (self.ids("alert")?, self.ids("trust")?, self.ids("startup")?);
        let alerts: Vec<Alert> = alerts.into_iter().filter(|a| a.confidence != Confidence::Low && !told.contains(&a.id) && !trusted.contains(&a.id)).collect();
        let told_startup = self.ids("startup_told")?;
        let startup: Vec<StartupItem> = startup.into_iter().filter(|s| !s.packaged && !known.contains(&s.id) && !told_startup.contains(&s.id)).collect();
        self.mark("alert", alerts.iter().map(|a| a.id.as_str()))?;
        self.mark("startup_told", startup.iter().map(|s| s.id.as_str()))?;
        Ok((alerts, startup))
    }

    /// Keep only the newest `keep` scans.
    pub fn prune(&self, keep: usize) -> Result<usize> {
        let n = self.conn.execute(
            "DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT ?1)",
            [keep as i64],
        )?;
        Ok(n)
    }

    /// What changed between two scans.
    pub fn diff(&self, old_id: i64, new_id: i64, limit: usize) -> Result<Diff> {
        let old = self.all_dirs(old_id)?;
        let new = self.all_dirs(new_id)?;
        let old_map: HashMap<&str, &DirRecord> = old.iter().map(|d| (d.path.as_str(), d)).collect();
        let new_map: HashMap<&str, &DirRecord> = new.iter().map(|d| (d.path.as_str(), d)).collect();

        let mut deltas: HashMap<String, DirDelta> = HashMap::new();
        for d in &new {
            let o = old_map.get(d.path.as_str()).map_or(0, |o| o.size);
            deltas.insert(d.path.clone(), DirDelta { path: d.path.clone(), old_size: o, new_size: d.size, delta: d.size as i64 - o as i64 });
        }
        for d in &old {
            if !new_map.contains_key(d.path.as_str()) {
                deltas.insert(d.path.clone(), DirDelta { path: d.path.clone(), old_size: d.size, new_size: 0, delta: -(d.size as i64) });
            }
        }
        // Report the deepest directory that explains a change: drop a parent when one
        // child accounts for at least 80% of its delta.
        let mut best_child: HashMap<String, i64> = HashMap::new();
        for d in deltas.values() {
            if let Some(parent) = Path::new(&d.path).parent() {
                let e = best_child.entry(parent.to_string_lossy().into_owned()).or_insert(0);
                if d.delta.abs() > e.abs() {
                    *e = d.delta;
                }
            }
        }
        let explained: Vec<DirDelta> = deltas
            .into_values()
            .filter(|d| d.delta != 0)
            .filter(|d| {
                let c = best_child.get(&d.path).copied().unwrap_or(0);
                !(c.signum() == d.delta.signum() && c.abs() * 10 >= d.delta.abs() * 8)
            })
            .collect();
        // Biggest changes first; skip any folder nested in (or containing) one already listed,
        // so each change is reported once.
        let pick = |mut v: Vec<DirDelta>| -> Vec<DirDelta> {
            v.sort_by(|a, b| b.delta.abs().cmp(&a.delta.abs()).then(a.path.cmp(&b.path)));
            let mut out: Vec<DirDelta> = Vec::new();
            let related = |a: &str, b: &str| {
                let under = |x: &str, y: &str| y == "/" || x.starts_with(&format!("{}/", y.trim_end_matches('/')));
                a == b || under(a, b) || under(b, a)
            };
            for d in v {
                if out.len() >= limit {
                    break;
                }
                if !out.iter().any(|o| related(&o.path, &d.path)) {
                    out.push(d);
                }
            }
            out
        };
        let grew = pick(explained.iter().filter(|d| d.delta > 0).cloned().collect());
        let shrank = pick(explained.iter().filter(|d| d.delta < 0).cloned().collect());

        // Category totals from probe items.
        let cat_totals = |s: &Snapshot| -> HashMap<String, u64> {
            let mut m = HashMap::new();
            for p in &s.probes {
                for i in &p.items {
                    if i.kind == "docker.total" {
                        continue;
                    }
                    *m.entry(format!("{} / {}", p.group, p.name)).or_insert(0) += i.size;
                }
            }
            m
        };
        let (so, sn) = (self.load(old_id)?, self.load(new_id)?);
        let (co, cn) = (cat_totals(&so), cat_totals(&sn));
        let mut cats: Vec<CategoryDelta> = co
            .keys()
            .chain(cn.keys())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .map(|k| {
                let o = co.get(k).copied().unwrap_or(0);
                let n = cn.get(k).copied().unwrap_or(0);
                CategoryDelta { category: k.clone(), old_size: o, new_size: n, delta: n as i64 - o as i64 }
            })
            .filter(|c| c.delta != 0)
            .collect();
        cats.sort_by_key(|x| std::cmp::Reverse(x.delta.abs()));

        let (old_s, new_s) = (self.summary(old_id)?, self.summary(new_id)?);
        Ok(Diff {
            used_delta: new_s.used as i64 - old_s.used as i64,
            old: old_s,
            new: new_s,
            grew,
            shrank,
            categories: cats,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn perf_history_is_pruned() {
        let st = Store::open_in_memory().unwrap();
        let now = 2_000_000_000_000i64;
        for t in [now - 8 * 86_400_000, now - 60_000, now] {
            st.save_perf(&PerfMinute { point: Point { t, cpu: 5.0, ..Default::default() }, apps: vec![("Chrome".into(), 3.0, 9)] }).unwrap();
        }
        let v = st.perf_since(0).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].apps[0].0, "Chrome");
    }

    #[test]
    fn security_baseline_and_trust() {
        let st = Store::open_in_memory().unwrap();
        let item = |id: &str| StartupItem { id: id.into(), ..Default::default() };
        let alert = |id: &str| crate::security::alert(id.into(), Confidence::High, "t", "w");
        let mut r = Report { checked_at: 1, duration_ms: 0, alerts: vec![alert("a")], startup: vec![item("s1")], listeners: vec![], protection: vec![], limits: vec![], processes: 1, clamav: false };
        st.save_security(&mut r).unwrap();
        assert!(!r.startup[0].new, "the first check is the baseline");
        r.startup.push(item("s2"));
        st.save_security(&mut r).unwrap();
        assert!(r.startup[1].new);
        st.startup_seen(&r.startup).unwrap();
        st.trust("a", true).unwrap();
        let back = st.security().unwrap().unwrap();
        assert!(!back.startup[1].new && back.alerts[0].trusted);
        st.trust("a", false).unwrap();
        assert!(!st.security().unwrap().unwrap().alerts[0].trusted);

        // The watch tells about each new thing once.
        let (a, s) = st.unannounced(vec![alert("a"), alert("b")], vec![item("s1"), item("s3")]).unwrap();
        assert_eq!((a.len(), s.len()), (1, 1));
        let (a, s) = st.unannounced(vec![alert("b")], vec![item("s3")]).unwrap();
        assert!(a.is_empty() && s.is_empty());
        // ...but it still counts as new on the page until the person looks.
        r.startup.push(item("s3"));
        st.save_security(&mut r).unwrap();
        assert!(r.startup[2].new);
    }

    fn snap(sizes: &[(&str, u32, u64)]) -> Snapshot {
        Snapshot {
            id: None,
            started_at: 1,
            finished_at: 2,
            hostname: "h".into(),
            home: "/home/u".into(),
            mounts: vec![],
            walks: vec![WalkResult {
                root: "/".into(),
                bytes: sizes[0].2,
                dirs_kept: sizes
                    .iter()
                    .map(|(p, d, s)| DirRecord { path: p.to_string(), depth: *d, size: *s, own_bytes: 0, files: 0, dirs: 0, mtime_max: 0 })
                    .collect(),
                ..Default::default()
            }],
            probes: vec![],
            findings: vec![],
            reconciliation: vec![],
            cancelled: false,
        }
    }

    #[test]
    fn save_load_children_diff() {
        let mut st = Store::open_in_memory().unwrap();
        let a = st.save(&snap(&[("/", 0, 100), ("/home", 1, 60), ("/home/u", 2, 50), ("/home/u/big", 3, 10), ("/var", 1, 40)])).unwrap();
        let b = st.save(&snap(&[("/", 0, 130), ("/home", 1, 90), ("/home/u", 2, 80), ("/home/u/big", 3, 40), ("/var", 1, 40)])).unwrap();
        let kids = st.children(b, "/").unwrap();
        assert_eq!(kids[0].path, "/home");
        assert_eq!(st.load(a).unwrap().walks[0].dirs_kept.len(), 0);
        let d = st.diff(a, b, 10).unwrap();
        assert_eq!(d.grew.len(), 1, "{:?}", d.grew);
        assert_eq!(d.grew[0].path, "/home/u/big");
        assert_eq!(d.grew[0].delta, 30);
        let json = st.export_json(b).unwrap();
        assert!(json.contains("/home/u/big"));
        assert_eq!(st.list().unwrap().len(), 2);
        st.prune(1).unwrap();
        assert_eq!(st.list().unwrap().len(), 1);
        assert!(st.children(a, "/").unwrap().is_empty());
    }
}
