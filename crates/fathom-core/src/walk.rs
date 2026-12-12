//! Parallel filesystem walker with bounded memory.
//!
//! * Counts disk usage (`st_blocks * 512`), not file length, so sparse files are right.
//! * Counts each hardlinked inode once, keyed on `(dev, inode)`.
//! * Stays on the root's filesystem; skips pseudo filesystems and configured exclusions.
//! * Counts "permission denied" instead of silently missing data.
//! * Keeps per-directory totals only above a size threshold plus the top K files.
//!
//! Directories are visited bottom-up with rayon work stealing: each directory's
//! subdirectories are walked in parallel and their totals summed on return. Only
//! the directories currently being listed are held in memory, so millions of
//! entries fit in a few tens of MB.

use crate::model::*;
use crate::util::{now_unix, path_str};
use rayon::prelude::*;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashSet};
use std::fs::FileType;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub use crate::platform::pseudo_paths;

#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub root: PathBuf,
    /// Absolute paths not to descend into (e.g. the Docker data root).
    pub exclude: Vec<PathBuf>,
    /// Keep a directory's totals if it is at least this big...
    pub min_dir_bytes: u64,
    /// ...or no deeper than this below the root.
    pub keep_depth: u32,
    pub top_files: usize,
    /// Directories whose totals should always be reported (cache dirs, Trash...).
    pub watch: Vec<PathBuf>,
    /// Count files in this directory older than `old_days`.
    pub old_files_dir: Option<PathBuf>,
    pub old_days: u32,
    pub progress_every: Duration,
    pub threads: usize,
    /// Build/cache folders smaller than this are not reported.
    pub min_artifact_bytes: u64,
    /// Other filesystems to treat as part of the root's (APFS volumes that
    /// share a container on macOS).
    pub same_fs: Vec<u64>,
}

impl WalkOptions {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            exclude: Vec::new(),
            min_dir_bytes: 4 * 1024 * 1024,
            keep_depth: 2,
            top_files: 500,
            watch: Vec::new(),
            old_files_dir: None,
            old_days: 90,
            progress_every: Duration::from_millis(150),
            threads: 0,
            min_artifact_bytes: 1 << 20,
            same_fs: Vec::new(),
        }
    }
}

use crate::platform::Stat;

fn stat_of(meta: &std::fs::Metadata) -> Stat {
    crate::platform::stat(meta)
}

/// Keeps the K largest items.
struct TopK<T> {
    k: usize,
    heap: BinaryHeap<Reverse<(u64, u64)>>,
    items: std::collections::HashMap<u64, T>,
    seq: u64,
}

impl<T> TopK<T> {
    fn new(k: usize) -> Self {
        Self { k, heap: BinaryHeap::new(), items: Default::default(), seq: 0 }
    }
    /// Smallest size that would still be accepted.
    fn threshold(&self) -> u64 {
        if self.heap.len() < self.k {
            0
        } else {
            self.heap.peek().map_or(0, |r| r.0 .0 + 1)
        }
    }
    fn push(&mut self, size: u64, item: T) {
        if self.k == 0 || size < self.threshold() {
            return;
        }
        if self.heap.len() == self.k {
            if let Some(Reverse((_, id))) = self.heap.pop() {
                self.items.remove(&id);
            }
        }
        self.seq += 1;
        self.items.insert(self.seq, item);
        self.heap.push(Reverse((size, self.seq)));
    }
    fn into_sorted(self) -> Vec<T> {
        let mut pairs: Vec<(u64, u64)> = self.heap.into_iter().map(|r| r.0).collect();
        pairs.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let mut items = self.items;
        pairs.into_iter().filter_map(|(_, i)| items.remove(&i)).collect()
    }
}

#[derive(Default, Clone, Copy)]
struct Agg {
    size: u64,
    apparent: u64,
    files: u64,
    dirs: u64,
    mtime_max: i64,
}

impl Agg {
    fn add(mut self, o: Agg) -> Agg {
        self.size += o.size;
        self.apparent += o.apparent;
        self.files += o.files;
        self.dirs += o.dirs;
        self.mtime_max = self.mtime_max.max(o.mtime_max);
        self
    }
}

const SHARDS: usize = 32;

struct Shared<'a> {
    o: &'a WalkOptions,
    root_dev: u64,
    exclude: HashSet<PathBuf>,
    watch: HashSet<PathBuf>,
    old_cutoff: i64,
    cancel: &'a AtomicBool,
    cancelled: AtomicBool,
    files: AtomicU64,
    dirs: AtomicU64,
    bytes: AtomicU64,
    denied: AtomicU64,
    errors: AtomicU64,
    hardlink_dedup: AtomicU64,
    inodes: Vec<Mutex<HashSet<(u64, u64)>>>,
    top_min: AtomicU64,
    top: Mutex<TopK<FileRecord>>,
    old_min: AtomicU64,
    old: Mutex<(u64, u64, TopK<FileRecord>)>,
    kept: Mutex<Vec<DirRecord>>,
    artifacts: Mutex<Vec<ArtifactDir>>,
    projects: Mutex<Vec<String>>,
    watched: Mutex<BTreeMap<String, DirStat>>,
    excluded: Mutex<Vec<String>>,
    skipped: Mutex<Vec<String>>,
    denied_samples: Mutex<Vec<String>>,
    current: Mutex<String>,
    last_current: AtomicU64,
    started: Instant,
}

fn is_denied(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied
}

impl Shared<'_> {
    fn count_error(&self, e: &std::io::Error, path: &Path) {
        if is_denied(e) {
            self.denied.fetch_add(1, Relaxed);
            let mut s = self.denied_samples.lock().unwrap();
            if s.len() < 200 {
                s.push(path_str(path));
            }
        } else if e.kind() != std::io::ErrorKind::NotFound {
            self.errors.fetch_add(1, Relaxed);
        }
    }

    /// True the first time an inode is seen (or when it has a single link).
    fn first_link(&self, s: &Stat) -> bool {
        if s.nlink <= 1 {
            return true;
        }
        let shard = (s.ino as usize ^ s.dev as usize) % SHARDS;
        self.inodes[shard].lock().unwrap().insert((s.dev, s.ino))
    }

    fn note_current(&self, p: &Path) {
        let ms = self.started.elapsed().as_millis() as u64;
        if ms.saturating_sub(self.last_current.load(Relaxed)) >= 100 {
            self.last_current.store(ms, Relaxed);
            if let Ok(mut c) = self.current.try_lock() {
                *c = path_str(p);
            }
        }
    }

    fn file(&self, path: &Path, s: &Stat, ft: FileType, in_old: bool, agg: &mut Agg, own: &mut u64) {
        self.files.fetch_add(1, Relaxed);
        agg.files += 1;
        agg.mtime_max = agg.mtime_max.max(s.mtime);
        if !self.first_link(s) {
            self.hardlink_dedup.fetch_add(s.disk, Relaxed);
            return;
        }
        agg.size += s.disk;
        agg.apparent += s.len;
        *own += s.disk;
        self.bytes.fetch_add(s.disk, Relaxed);
        if !ft.is_file() {
            return;
        }
        let rec = || FileRecord { path: path_str(path), size: s.disk, apparent: s.len, mtime: s.mtime, atime: s.atime };
        if s.disk >= self.top_min.load(Relaxed) && self.o.top_files > 0 {
            let mut t = self.top.lock().unwrap();
            t.push(s.disk, rec());
            self.top_min.store(t.threshold(), Relaxed);
        }
        if in_old && s.mtime < self.old_cutoff {
            let mut o = self.old.lock().unwrap();
            o.0 += 1;
            o.1 += s.disk;
            if s.disk >= self.old_min.load(Relaxed) {
                o.2.push(s.disk, rec());
                self.old_min.store(o.2.threshold(), Relaxed);
            }
        }
    }

    fn visit(&self, path: PathBuf, depth: u32, me: Stat, hint: Option<ArtifactKind>, in_artifact: bool, in_old: bool) -> Agg {
        let mut agg = Agg { size: me.disk, apparent: me.len, files: 0, dirs: 0, mtime_max: me.mtime };
        self.dirs.fetch_add(1, Relaxed);
        if self.cancel.load(Relaxed) {
            self.cancelled.store(true, Relaxed);
            return agg;
        }
        self.note_current(&path);
        let in_old = in_old || self.o.old_files_dir.as_deref() == Some(path.as_path());

        let rd = match std::fs::read_dir(&path) {
            Ok(rd) => rd,
            Err(e) => {
                self.count_error(&e, &path);
                return agg;
            }
        };

        // First pass: list, stat, account files; collect subdirectories.
        let mut subdirs: Vec<(PathBuf, Stat, std::ffi::OsString)> = Vec::new();
        let (mut pyvenv, mut cachedir, mut cargo) = (false, false, false);
        let mut own = 0u64;
        for e in rd {
            let e = match e {
                Ok(e) => e,
                Err(err) => {
                    self.count_error(&err, &path);
                    continue;
                }
            };
            let name = e.file_name();
            match name.to_str() {
                Some("pyvenv.cfg") => pyvenv = true,
                Some("CACHEDIR.TAG") => cachedir = true,
                Some("Cargo.toml") => cargo = true,
                _ => {}
            }
            let child = e.path();
            // DirEntry::metadata does not follow symlinks, and on Windows it comes
            // from the directory listing itself instead of opening each file.
            let meta = match e.metadata() {
                Ok(m) => m,
                Err(err) => {
                    self.count_error(&err, &child);
                    continue;
                }
            };
            let s = stat_of(&meta);
            let ft = meta.file_type();
            if ft.is_dir() {
                if name == ".git" && !in_artifact {
                    self.projects.lock().unwrap().push(path_str(&path));
                }
                if self.exclude.contains(&child) {
                    self.excluded.lock().unwrap().push(path_str(&child));
                } else if s.dev != self.root_dev && !self.o.same_fs.contains(&s.dev) {
                    self.skipped.lock().unwrap().push(path_str(&child));
                } else {
                    subdirs.push((child, s, name));
                }
            } else if crate::platform::is_special(&ft) {
                self.files.fetch_add(1, Relaxed);
                agg.files += 1;
            } else {
                self.file(&child, &s, ft, in_old, &mut agg, &mut own);
            }
        }

        let kind = hint.or(if pyvenv {
            Some(ArtifactKind::PythonVenv)
        } else if cachedir {
            Some(ArtifactKind::CacheDirTag)
        } else {
            None
        });
        let child_in_artifact = in_artifact || kind.is_some();

        // Second pass: recurse in parallel.
        let sub = subdirs
            .into_par_iter()
            .map(|(p, s, name)| {
                let hint = match name.to_str() {
                    Some("node_modules") => Some(ArtifactKind::NodeModules),
                    Some("target") if cargo => Some(ArtifactKind::RustTarget),
                    _ => None,
                };
                let a = self.visit(p, depth + 1, s, hint, child_in_artifact, in_old);
                Agg { dirs: a.dirs + 1, ..a }
            })
            .reduce(Agg::default, Agg::add);
        agg = agg.add(sub);

        // Record what we keep about this directory.
        let ps = || path_str(&path);
        if let Some(kind) = kind {
            if !in_artifact && agg.size > 0 && agg.size >= self.o.min_artifact_bytes {
                self.artifacts.lock().unwrap().push(ArtifactDir {
                    kind,
                    path: ps(),
                    size: agg.size,
                    files: agg.files,
                    mtime_max: agg.mtime_max,
                });
            }
        }
        if self.watch.contains(&path) {
            self.watched
                .lock()
                .unwrap()
                .insert(ps(), DirStat { size: agg.size, files: agg.files, mtime_max: agg.mtime_max });
        }
        if depth <= self.o.keep_depth || agg.size >= self.o.min_dir_bytes {
            self.kept.lock().unwrap().push(DirRecord {
                path: ps(),
                depth,
                size: agg.size,
                own_bytes: own,
                files: agg.files,
                dirs: agg.dirs,
                mtime_max: agg.mtime_max,
            });
        }
        agg
    }
}

/// Walk one mount. `progress` is called on the calling thread every `progress_every`.
pub fn walk(
    opts: &WalkOptions,
    cancel: &AtomicBool,
    mut progress: impl FnMut(Progress),
) -> anyhow::Result<WalkResult> {
    let root = opts.root.clone();
    let root_meta = std::fs::symlink_metadata(&root)?;
    if !root_meta.is_dir() {
        anyhow::bail!("{} is not a directory", root.display());
    }
    let mut exclude: HashSet<PathBuf> = opts.exclude.iter().cloned().collect();
    exclude.extend(pseudo_paths().iter().map(PathBuf::from));
    let sh = Shared {
        o: opts,
        root_dev: stat_of(&root_meta).dev,
        exclude,
        watch: opts.watch.iter().cloned().collect(),
        old_cutoff: now_unix() - i64::from(opts.old_days) * 86_400,
        cancel,
        cancelled: AtomicBool::new(false),
        files: AtomicU64::new(0),
        dirs: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
        denied: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        hardlink_dedup: AtomicU64::new(0),
        inodes: (0..SHARDS).map(|_| Mutex::new(HashSet::new())).collect(),
        top_min: AtomicU64::new(0),
        top: Mutex::new(TopK::new(opts.top_files)),
        old_min: AtomicU64::new(0),
        old: Mutex::new((0, 0, TopK::new(20))),
        kept: Mutex::new(Vec::new()),
        artifacts: Mutex::new(Vec::new()),
        projects: Mutex::new(Vec::new()),
        watched: Mutex::new(BTreeMap::new()),
        excluded: Mutex::new(Vec::new()),
        skipped: Mutex::new(Vec::new()),
        denied_samples: Mutex::new(Vec::new()),
        current: Mutex::new(String::new()),
        last_current: AtomicU64::new(0),
        started: Instant::now(),
    };
    let threads = if opts.threads > 0 {
        opts.threads
    } else {
        // Directory listing is I/O bound: oversubscribe the CPUs a little.
        std::thread::available_parallelism().map_or(8, |n| n.get() * 2).clamp(4, 64)
    };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .stack_size(16 << 20)
        .thread_name(|i| format!("fathom-walk-{i}"))
        .build()?;
    let root_str = path_str(&root);
    let snapshot = |sh: &Shared| Progress::Walk {
        root: root_str.clone(),
        files: sh.files.load(Relaxed),
        dirs: sh.dirs.load(Relaxed),
        bytes: sh.bytes.load(Relaxed),
        denied: sh.denied.load(Relaxed),
        current: sh.current.lock().map(|c| c.clone()).unwrap_or_default(),
    };

    let done = AtomicBool::new(false);
    let total = std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let r = pool.install(|| sh.visit(root.clone(), 0, stat_of(&root_meta), None, false, false));
            done.store(true, Relaxed);
            r
        });
        let mut last = Instant::now();
        while !done.load(Relaxed) {
            std::thread::sleep(Duration::from_millis(20));
            if last.elapsed() >= opts.progress_every {
                last = Instant::now();
                progress(snapshot(&sh));
            }
        }
        worker.join().expect("walker thread panicked")
    });

    let old = sh.old.into_inner().unwrap();
    let mut res = WalkResult {
        root: root_str.clone(),
        bytes: total.size,
        apparent_bytes: total.apparent,
        files: total.files,
        dirs: total.dirs + 1,
        permission_denied: sh.denied.load(Relaxed),
        other_errors: sh.errors.load(Relaxed),
        denied_samples: sh.denied_samples.into_inner().unwrap(),
        skipped_mounts: sh.skipped.into_inner().unwrap(),
        excluded: sh.excluded.into_inner().unwrap(),
        hardlink_bytes_deduped: sh.hardlink_dedup.load(Relaxed),
        dirs_kept: sh.kept.into_inner().unwrap(),
        top_files: sh.top.into_inner().unwrap().into_sorted(),
        artifacts: sh.artifacts.into_inner().unwrap(),
        projects: sh.projects.into_inner().unwrap(),
        watched: sh.watched.into_inner().unwrap(),
        old_files: opts.old_files_dir.as_ref().map(|d| OldFiles {
            dir: path_str(d),
            older_than_days: opts.old_days,
            count: old.0,
            bytes: old.1,
            largest: old.2.into_sorted(),
        }),
        duration_ms: sh.started.elapsed().as_millis() as u64,
        cancelled: sh.cancelled.load(Relaxed),
        elevated: false,
    };
    res.projects.sort();
    res.artifacts.sort_by(|a, b| b.size.cmp(&a.size).then(a.path.cmp(&b.path)));
    res.dirs_kept.sort_by(|a, b| a.path.cmp(&b.path));
    res.excluded.sort();
    res.skipped_mounts.sort();
    progress(Progress::Walk {
        root: root_str,
        files: res.files,
        dirs: res.dirs,
        bytes: res.bytes,
        denied: res.permission_denied,
        current: String::new(),
    });
    Ok(res)
}

/// Disk usage of one directory tree (used by probes for paths outside the walk).
pub fn du(path: &Path) -> Option<DirStat> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_dir() {
        let s = stat_of(&meta);
        return Some(DirStat { size: s.disk, files: 1, mtime_max: s.mtime });
    }
    let mut o = WalkOptions::new(path);
    o.min_dir_bytes = u64::MAX;
    o.keep_depth = 0;
    o.top_files = 0;
    o.threads = 4;
    o.progress_every = Duration::from_secs(3600);
    let cancel = AtomicBool::new(false);
    let r = walk(&o, &cancel, |_| {}).ok()?;
    let mtime = r.dirs_kept.first().map_or(stat_of(&meta).mtime, |d| d.mtime_max);
    Some(DirStat { size: r.bytes, files: r.files, mtime_max: mtime })
}

/// Size of a directory, served from the walk where possible.
pub fn size_of(walks: &[WalkResult], path: &Path) -> Option<DirStat> {
    let key = path_str(path);
    for w in walks {
        if let Some(s) = w.watched.get(&key) {
            return Some(s.clone());
        }
    }
    du(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;

    #[test]
    fn walks_and_aggregates() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::create_dir_all(root.join("proj/node_modules/x/node_modules")).unwrap();
        fs::create_dir_all(root.join("rs/target/debug")).unwrap();
        fs::write(root.join("rs/Cargo.toml"), "[package]").unwrap();
        fs::write(root.join("rs/target/CACHEDIR.TAG"), "Signature: 8a477f597d28d172789f06886806bc55").unwrap();
        fs::create_dir_all(root.join("venv/lib")).unwrap();
        fs::write(root.join("venv/pyvenv.cfg"), "home = /usr").unwrap();
        let mut f = fs::File::create(root.join("a/b/big.bin")).unwrap();
        f.write_all(&vec![1u8; 1 << 20]).unwrap();
        fs::write(root.join("proj/node_modules/x/index.js"), vec![b'a'; 10_000]).unwrap();
        fs::hard_link(root.join("a/b/big.bin"), root.join("a/link.bin")).unwrap();
        // Sparse file: large length, almost no blocks.
        let sp = fs::File::create(root.join("sparse.img")).unwrap();
        sp.set_len(1 << 30).unwrap();

        let mut o = WalkOptions::new(root);
        o.min_dir_bytes = 0;
        o.min_artifact_bytes = 0;
        o.watch = vec![root.join("a")];
        let cancel = AtomicBool::new(false);
        let r = walk(&o, &cancel, |_| {}).unwrap();

        assert!(!r.cancelled);
        assert_eq!(r.files, 7);
        if cfg!(unix) {
            assert!(r.hardlink_bytes_deduped >= 1 << 20, "hardlink counted once");
            assert!(r.bytes < 64 << 20, "sparse file counted by blocks: {}", r.bytes);
        }
        assert!(r.apparent_bytes >= 1 << 30);
        let a = r.watched.get(&path_str(&root.join("a"))).unwrap();
        assert!(a.size >= 1 << 20);
        let kinds: Vec<_> = r.artifacts.iter().map(|a| (a.kind, a.path.clone())).collect();
        assert!(kinds.contains(&(ArtifactKind::NodeModules, path_str(&root.join("proj/node_modules")))));
        assert!(!kinds.iter().any(|(_, p)| p.ends_with("x/node_modules")), "nested node_modules reported");
        assert!(kinds.contains(&(ArtifactKind::RustTarget, path_str(&root.join("rs/target")))));
        assert!(kinds.contains(&(ArtifactKind::PythonVenv, path_str(&root.join("venv")))));
        let rootrec = r.dirs_kept.iter().find(|d| d.depth == 0).unwrap();
        assert_eq!(rootrec.size, r.bytes);
        // On Windows the sparse file counts at its full length (no allocation size),
        // so it is the largest file there.
        let largest = &r.top_files[0].path;
        if cfg!(unix) {
            assert!(largest.ends_with("big.bin") || largest.ends_with("link.bin"), "{largest}");
        } else {
            assert!(largest.ends_with("sparse.img"), "{largest}");
        }
        // Children sum to their parent.
        let kids: u64 = r.dirs_kept.iter().filter(|d| d.depth == 1).map(|d| d.size).sum();
        assert_eq!(kids + rootrec.own_bytes + crate::platform::disk_size(&fs::symlink_metadata(root).unwrap()), rootrec.size);

        let d = du(&root.join("a")).unwrap();
        assert_eq!(d.size, a.size);
    }

    #[test]
    fn excludes_and_cancels() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("skip/me")).unwrap();
        fs::write(root.join("skip/me/f"), vec![0u8; 100_000]).unwrap();
        let mut o = WalkOptions::new(root);
        o.exclude = vec![root.join("skip")];
        let cancel = AtomicBool::new(false);
        let r = walk(&o, &cancel, |_| {}).unwrap();
        assert_eq!(r.files, 0);
        assert_eq!(r.excluded, vec![path_str(&root.join("skip"))]);

        let cancel = AtomicBool::new(true);
        let r = walk(&WalkOptions::new(root), &cancel, |_| {}).unwrap();
        assert!(r.cancelled);
    }

    #[test]
    fn topk_keeps_largest() {
        let mut t = TopK::new(3);
        for (i, s) in [5u64, 1, 9, 3, 7, 8].iter().enumerate() {
            t.push(*s, i);
        }
        assert_eq!(t.into_sorted(), vec![2, 5, 4]);
    }
}
