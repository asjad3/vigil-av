//! The streaming scan engine behind the UI: one scan at a time on a background thread, with
//! live progress (current file, counts, stages), cancel, and a history record when it ends.
//!
//! Stage 1 streams `clamscan` output line by line (or hashes files itself when ClamAV is not
//! installed), stage 2 matches npm lockfiles, stage 3 matches network indicators. A counting
//! thread walks the same tree in parallel to learn `files_total`.
use crate::clamav::{self, Line};
use crate::intel::Intel;
use crate::packages::{self, Skip};
use crate::report::{self, Finding};
use crate::store::{self, Settings, Store};
use crate::{compile, iocs};
use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use serde_json::json;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// How many scanned paths the live log keeps.
const RECENT: usize = 200;

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Serialize)]
struct Stages {
    clamav: &'static str,
    packages: &'static str,
    iocs: &'static str,
}

impl Stages {
    /// A stage still marked running when the scan ends did not finish.
    fn stop_running(&mut self) {
        for s in [&mut self.clamav, &mut self.packages, &mut self.iocs] {
            if *s == "running" {
                *s = "skipped";
            }
        }
    }

    fn set(&mut self, stage: &str, state: &'static str) {
        match stage {
            "clamav" => self.clamav = state,
            "packages" => self.packages = state,
            _ => self.iocs = state,
        }
    }
}

/// Serialised verbatim as the body of `GET /api/scan/progress`.
#[derive(Serialize)]
struct Progress {
    id: Option<String>,
    state: &'static str,
    kind: Option<String>,
    targets: Vec<String>,
    stage: Option<&'static str>,
    stages: Stages,
    current: Option<String>,
    files_scanned: u64,
    files_total: Option<u64>,
    threats: usize,
    started: Option<String>,
    elapsed_ms: u64,
    recent: VecDeque<String>,
    findings: Vec<Finding>,
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

struct Inner {
    p: Progress,
    started: Option<Instant>,
    /// Elapsed time once the scan has ended.
    frozen_ms: Option<u64>,
    /// Files clamscan could not read; they are not part of `files_total`.
    skipped: u64,
}

impl Inner {
    fn idle() -> Self {
        Inner {
            p: Progress {
                id: None,
                state: "idle",
                kind: None,
                targets: Vec::new(),
                stage: None,
                stages: Stages {
                    clamav: "pending",
                    packages: "pending",
                    iocs: "pending",
                },
                current: None,
                files_scanned: 0,
                files_total: None,
                threats: 0,
                started: None,
                elapsed_ms: 0,
                recent: VecDeque::new(),
                findings: Vec::new(),
                warnings: Vec::new(),
                error: None,
            },
            started: None,
            frozen_ms: None,
            skipped: 0,
        }
    }

    fn running(&self) -> bool {
        matches!(self.p.state, "counting" | "scanning")
    }

    fn elapsed_ms(&self) -> u64 {
        self.frozen_ms.unwrap_or_else(|| {
            self.started.map_or(0, |s| {
                u64::try_from(s.elapsed().as_millis()).unwrap_or(u64::MAX)
            })
        })
    }
}

/// Everything a scan needs that does not change while it runs.
pub struct Config {
    pub intel_path: PathBuf,
    /// Where the compiled signatures live (`.vigil`).
    pub db_dir: PathBuf,
    pub store: Arc<Store>,
    /// Exclusions; the engine adds its own cancel flag and progress hook per walk.
    pub skip: Skip,
    /// `false` forces the built-in sha256 matcher even when `clamscan` is installed.
    pub use_clamav: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Busy;

pub struct Engine {
    inner: Mutex<Inner>,
    cancel: Arc<AtomicBool>,
    child: Mutex<Option<Child>>,
}

impl Engine {
    pub fn new() -> Arc<Self> {
        Arc::new(Engine {
            inner: Mutex::new(Inner::idle()),
            cancel: Arc::new(AtomicBool::new(false)),
            child: Mutex::new(None),
        })
    }

    pub fn running(&self) -> bool {
        lock(&self.inner).running()
    }

    /// The body for `GET /api/scan/progress`.
    pub fn snapshot(&self) -> String {
        let mut g = lock(&self.inner);
        g.p.elapsed_ms = g.elapsed_ms();
        serde_json::to_string(&g.p).unwrap_or_else(|_| "{}".to_string())
    }

    /// A finding of the current or most recent scan, by exact path.
    pub fn find_finding(&self, path: &str) -> Option<Finding> {
        lock(&self.inner)
            .p
            .findings
            .iter()
            .find(|f| f.path == path)
            .cloned()
    }

    /// Stop the running scan. Returns whether there was one.
    pub fn cancel(&self) -> bool {
        let running = lock(&self.inner).running();
        if running {
            self.cancel.store(true, Ordering::SeqCst);
            self.kill_child();
        }
        running
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    fn kill_child(&self) {
        if let Some(c) = lock(&self.child).as_mut() {
            let _ = c.kill();
        }
    }

    /// Begin a scan on a background thread and return its id.
    pub fn start(
        self: &Arc<Self>,
        cfg: Config,
        kind: &str,
        targets: Vec<PathBuf>,
    ) -> Result<String, Busy> {
        let id = store::new_id();
        {
            let mut g = lock(&self.inner);
            if g.running() {
                return Err(Busy);
            }
            self.cancel.store(false, Ordering::SeqCst);
            let mut fresh = Inner::idle();
            fresh.p.id = Some(id.clone());
            fresh.p.state = "counting";
            fresh.p.kind = Some(kind.to_string());
            fresh.p.targets = targets.iter().map(|t| t.display().to_string()).collect();
            fresh.p.started = Some(store::now_iso());
            fresh.started = Some(Instant::now());
            *g = fresh;
        }
        let me = Arc::clone(self);
        let run_id = id.clone();
        let kind = kind.to_string();
        std::thread::spawn(move || me.run(&cfg, &run_id, &kind, &targets));
        Ok(id)
    }

    fn run(self: &Arc<Self>, cfg: &Config, id: &str, kind: &str, targets: &[PathBuf]) {
        let outcome = catch_unwind(AssertUnwindSafe(|| self.execute(cfg, targets)))
            .unwrap_or_else(|_| Err(anyhow!("the scan stopped unexpectedly")));
        self.finish(cfg, id, kind, targets, outcome);
    }

    fn execute(self: &Arc<Self>, cfg: &Config, targets: &[PathBuf]) -> Result<()> {
        let intel = match crate::load_intel(&cfg.intel_path)? {
            Ok(i) => i,
            Err(errs) => bail!("threat list is invalid: {}", errs[0]),
        };
        compile::write(&intel, &cfg.db_dir)?;
        let mut skip = cfg.skip.clone();
        skip.cancel = Some(Arc::clone(&self.cancel));

        // Count files in parallel; the total arrives while scanning is already under way.
        let count_stop = Arc::new(AtomicBool::new(false));
        {
            let mut counting = cfg.skip.clone();
            counting.cancel = Some(Arc::clone(&count_stop));
            let me = Arc::clone(self);
            let roots = targets.to_vec();
            std::thread::spawn(move || {
                let mut n = 0u64;
                for root in &roots {
                    n += packages::walk(root, &counting)
                        .filter(|e| e.file_type().is_file())
                        .count() as u64;
                }
                if !counting.cancelled() {
                    me.set_total(n);
                }
            });
        }
        let result = self.stages(cfg, &intel, targets, &skip);
        count_stop.store(true, Ordering::SeqCst);
        result
    }

    fn stages(
        self: &Arc<Self>,
        cfg: &Config,
        intel: &Intel,
        targets: &[PathBuf],
        skip: &Skip,
    ) -> Result<()> {
        // Stage 1: ClamAV, or the sha256 fallback.
        self.begin_stage("clamav");
        let clamscan = if cfg.use_clamav {
            clamav::find_clamscan()
        } else {
            None
        };
        match clamscan {
            Some(bin) => self.clamscan(&bin, cfg, intel, targets, skip)?,
            None => {
                self.warn(if cfg.use_clamav {
                    "clamscan not found: using built-in sha256 matching; YARA rules not applied"
                } else {
                    "ClamAV skipped: using built-in sha256 matching; YARA rules not applied"
                });
                let found = clamav::hash_fallback_with(targets, &intel.hashes, skip, |p| {
                    self.on_file(p.display().to_string());
                });
                self.add_findings(found);
            }
        }
        self.end_stage("clamav");

        // Stages 2 and 3 show the directory they are in as the current path.
        let mut walking = skip.clone();
        let me = Arc::clone(self);
        walking.visit = Some(Arc::new(move |p: &Path| me.set_current(p)));

        if !self.cancelled() {
            self.begin_stage("packages");
            let mut warnings = Vec::new();
            for t in targets {
                let found = packages::scan(t, &intel.packages, &walking, &mut warnings);
                self.add_findings(found);
            }
            for w in warnings {
                self.warn(&w);
            }
            self.end_stage("packages");
        }
        if !self.cancelled() {
            self.begin_stage("iocs");
            for (i, t) in targets.iter().enumerate() {
                // Hosts and shell history are not under any target: read them once.
                let files = if i == 0 {
                    iocs::default_files()
                } else {
                    Vec::new()
                };
                let found = iocs::scan(t, &intel.domains, &files, &walking);
                self.add_findings(found);
            }
            self.end_stage("iocs");
        }
        Ok(())
    }

    /// Run `clamscan` and feed its output into the progress as it arrives.
    fn clamscan(
        self: &Arc<Self>,
        bin: &Path,
        cfg: &Config,
        intel: &Intel,
        targets: &[PathBuf],
        skip: &Skip,
    ) -> Result<()> {
        let db = clamav::default_db(None);
        if db.is_none() {
            self.warn("no ClamAV default database found (run freshclam); using Vigil custom signatures only");
        }
        let exclude = cfg
            .intel_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        let mut cmd = clamav::command(
            bin,
            targets,
            &cfg.db_dir,
            db.as_deref(),
            exclude.as_deref(),
            skip,
            false,
        );
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if self.cancelled() {
            return Ok(());
        }
        let mut child = cmd
            .spawn()
            .with_context(|| format!("running {}", bin.display()))?;
        let stdout = child.stdout.take().context("no clamscan output")?;
        let stderr = child.stderr.take().context("no clamscan output")?;
        *lock(&self.child) = Some(child);
        if self.cancelled() {
            self.kill_child(); // cancel() raced with the spawn
        }
        // Unread stderr would eventually block clamscan; keep the last few lines for errors.
        let errs = std::thread::spawn(move || tail_lines(stderr, 12));

        let mut reader = BufReader::new(stdout);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            match clamav::parse_line(&String::from_utf8_lossy(&buf)) {
                Line::Scanned(path) => self.on_file(path),
                Line::Found(det) => {
                    self.on_file(det.path.clone());
                    self.add_findings(clamav::to_findings(vec![det], intel));
                }
                Line::Error(_) => self.on_unreadable(),
                Line::Other => {}
            }
        }
        let status = lock(&self.child).take().and_then(|mut c| c.wait().ok());
        let tail = errs.join().unwrap_or_default();
        if self.cancelled() {
            return Ok(());
        }
        if !matches!(status.and_then(|s| s.code()), Some(0 | 1)) {
            if lock(&self.inner).p.files_scanned == 0 {
                let why = if tail.is_empty() {
                    status.map_or_else(|| "unknown error".to_string(), |s| s.to_string())
                } else {
                    tail
                };
                bail!("clamscan failed: {why}");
            }
            self.warn("clamscan reported errors for some files");
        }
        let skipped = lock(&self.inner).skipped;
        if skipped > 0 {
            self.warn(&format!(
                "{skipped} files could not be read and were skipped"
            ));
        }
        Ok(())
    }

    fn finish(&self, cfg: &Config, id: &str, kind: &str, targets: &[PathBuf], outcome: Result<()>) {
        let cancelled = self.cancelled();
        let record = {
            let mut g = lock(&self.inner);
            let elapsed = g.elapsed_ms();
            g.frozen_ms = Some(elapsed);
            g.p.elapsed_ms = elapsed;
            let mut findings = std::mem::take(&mut g.p.findings);
            findings = report::normalize(findings);
            g.p.threats = findings.len();
            g.p.findings = findings;
            g.p.stage = None;
            g.p.current = None;
            match &outcome {
                Err(e) => {
                    g.p.state = "error";
                    g.p.error = Some(format!("{e:#}"));
                }
                Ok(()) if cancelled => g.p.state = "cancelled",
                Ok(()) => g.p.state = "done",
            }
            g.p.stages.stop_running();
            json!({
                "id": id,
                "kind": kind,
                "state": g.p.state,
                "started": g.p.started,
                "finished": store::now_iso(),
                "duration_ms": elapsed,
                "files": g.p.files_scanned,
                "threats": g.p.threats,
                "targets": targets.iter().map(|t| t.display().to_string()).collect::<Vec<_>>(),
                "findings": g.p.findings,
                "warnings": g.p.warnings,
                "error": g.p.error,
            })
        };
        let _ = cfg.store.save_record(id, &record);
    }

    // ---- progress updates ----

    fn begin_stage(&self, stage: &'static str) {
        let mut g = lock(&self.inner);
        g.p.stage = Some(stage);
        g.p.stages.set(stage, "running");
    }

    fn end_stage(&self, stage: &'static str) {
        let mut g = lock(&self.inner);
        g.p.stages
            .set(stage, if self.cancelled() { "skipped" } else { "done" });
    }

    fn set_current(&self, p: &Path) {
        lock(&self.inner).p.current = Some(p.display().to_string());
    }

    fn on_file(&self, path: String) {
        let mut g = lock(&self.inner);
        g.p.files_scanned += 1;
        if g.p.state == "counting" {
            g.p.state = "scanning";
        }
        g.p.current = Some(path.clone());
        if g.p.recent.len() == RECENT {
            g.p.recent.pop_front();
        }
        g.p.recent.push_back(path);
    }

    fn on_unreadable(&self) {
        let mut g = lock(&self.inner);
        g.skipped += 1;
        g.p.files_total = g.p.files_total.map(|t| t.saturating_sub(1));
    }

    fn set_total(&self, n: u64) {
        let mut g = lock(&self.inner);
        if g.running() {
            g.p.files_total = Some(n.saturating_sub(g.skipped));
            if g.p.state == "counting" {
                g.p.state = "scanning";
            }
        }
    }

    fn add_findings(&self, found: Vec<Finding>) {
        if found.is_empty() {
            return;
        }
        let mut g = lock(&self.inner);
        g.p.findings.extend(found);
        g.p.threats = g.p.findings.len();
    }

    fn warn(&self, msg: &str) {
        lock(&self.inner).p.warnings.push(msg.to_string());
    }
}

fn tail_lines(r: impl Read, keep: usize) -> String {
    let mut lines: VecDeque<String> = VecDeque::new();
    for line in BufReader::new(r).split(b'\n').map_while(Result::ok) {
        let line = String::from_utf8_lossy(&line).trim().to_string();
        if line.is_empty() {
            continue;
        }
        if lines.len() == keep {
            lines.pop_front();
        }
        lines.push_back(line);
    }
    lines.into_iter().collect::<Vec<_>>().join("\n")
}

// ---- what to scan ----

fn existing(paths: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    paths.into_iter().filter(|p| p.exists()).collect()
}

/// Downloads, Desktop, Documents, Applications and startup items (missing ones are skipped).
pub fn quick_targets(home: Option<&Path>) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    if let Some(h) = home {
        v.extend(["Downloads", "Desktop", "Documents"].map(|d| h.join(d)));
    }
    v.push(PathBuf::from("/Applications"));
    if let Some(h) = home {
        v.push(h.join("Library/LaunchAgents"));
    }
    v.extend(["/Library/LaunchAgents", "/Library/LaunchDaemons"].map(PathBuf::from));
    existing(v)
}

/// The home folder and Applications.
pub fn full_targets(home: Option<&Path>) -> Vec<PathBuf> {
    existing(
        home.map(Path::to_path_buf)
            .into_iter()
            .chain([PathBuf::from("/Applications")]),
    )
}

/// What no scan or real-time batch should look at: Vigil's own database and quarantine, caches,
/// the Trash and `.git` folders, plus the user's exclusions.
pub fn base_skip(home: Option<&Path>, store: &Store, db_dir: &Path, settings: &Settings) -> Skip {
    let mut prefixes = vec![db_dir.to_path_buf(), store.quarantine_dir()];
    if let Some(h) = home {
        prefixes.push(h.join("Library/Caches"));
        prefixes.push(h.join(".Trash"));
    }
    for e in settings.exclusions.iter().filter(|e| !e.trim().is_empty()) {
        let p = store::absolute(&store::expand_tilde(e));
        if let Ok(c) = std::fs::canonicalize(&p) {
            if c != p {
                prefixes.push(c);
            }
        }
        prefixes.push(p);
    }
    let mut seen = Vec::new();
    prefixes.retain(|p| {
        let new = !seen.contains(p);
        seen.push(p.clone());
        new
    });
    Skip {
        prefixes,
        names: vec![".git".into()],
        ..Skip::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::time::Duration;

    fn sha_hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn intel_md(sha: &str) -> String {
        format!(
            "<!-- vigil:schema=1 -->\n## Hashes\n| sha256 | name | source | added | status |\n|---|---|---|---|---|\n\
| {sha} | Test.Bad | https://example.com/t | 2026-12-02 | verified |\n"
        )
    }

    fn wait_until_done(e: &Engine) -> serde_json::Value {
        for _ in 0..200 {
            let v: serde_json::Value = serde_json::from_str(&e.snapshot()).unwrap();
            if !matches!(v["state"].as_str(), Some("counting" | "scanning")) {
                return v;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("scan did not finish");
    }

    #[test]
    fn idle_snapshot_shape() {
        let v: serde_json::Value = serde_json::from_str(&Engine::new().snapshot()).unwrap();
        assert_eq!(v["state"], "idle");
        assert!(v["id"].is_null() && v["current"].is_null() && v["files_total"].is_null());
        assert_eq!(v["files_scanned"], 0);
        assert_eq!(v["stages"]["clamav"], "pending");
        assert_eq!(v["recent"], json!([]));
        assert_eq!(v["findings"], json!([]));
        assert!(v.get("error").is_none());
    }

    #[test]
    fn scan_streams_progress_finds_hash_and_saves_history() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("t");
        fs::create_dir_all(target.join("sub")).unwrap();
        fs::create_dir_all(target.join(".git")).unwrap();
        fs::write(target.join("clean.txt"), b"hello").unwrap();
        fs::write(target.join("sub/bad.bin"), b"definitely bad").unwrap();
        fs::write(target.join(".git/bad.bin"), b"definitely bad").unwrap();
        let intel = tmp.path().join("intel.md");
        fs::write(&intel, intel_md(&sha_hex(b"definitely bad"))).unwrap();

        let store = Arc::new(Store::new(tmp.path().join("state")));
        let cfg = Config {
            intel_path: intel,
            db_dir: tmp.path().join("db"),
            store: Arc::clone(&store),
            skip: base_skip(None, &store, &tmp.path().join("db"), &Settings::default()),
            use_clamav: false,
        };
        let engine = Engine::new();
        let id = engine.start(cfg, "custom", vec![target.clone()]).unwrap();
        let v = wait_until_done(&engine);

        assert_eq!(v["id"], id);
        assert_eq!(v["state"], "done");
        assert_eq!(v["kind"], "custom");
        assert_eq!(v["files_scanned"], 2, ".git is excluded: {v}");
        assert_eq!(v["threats"], 1);
        assert_eq!(v["findings"][0]["kind"], "clamav");
        assert_eq!(v["findings"][0]["severity"], "MALICIOUS");
        assert!(v["findings"][0]["path"]
            .as_str()
            .unwrap()
            .ends_with("sub/bad.bin"));
        assert_eq!(v["recent"].as_array().unwrap().len(), 2);
        assert_eq!(v["stages"]["clamav"], "done");
        assert_eq!(v["stages"]["iocs"], "done");
        assert!(v["warnings"][0].as_str().unwrap().contains("sha256"));
        assert!(v["current"].is_null());

        // The same scan is in history, and its finding is quarantine-eligible.
        let rec = store.record(&id).unwrap();
        assert_eq!(rec["files"], 2);
        assert_eq!(rec["threats"], 1);
        assert_eq!(rec["state"], "done");
        assert!(store
            .find_finding(&target.join("sub/bad.bin").display().to_string())
            .is_some());
        assert!(engine
            .find_finding(&target.join("sub/bad.bin").display().to_string())
            .is_some());
        assert!(engine.find_finding("/etc/passwd").is_none());

        // A second scan may start once the first has ended.
        assert!(!engine.running());
    }

    #[test]
    fn a_second_scan_is_refused_while_one_runs_and_cancel_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let intel = tmp.path().join("intel.md");
        fs::write(&intel, intel_md(&sha_hex(b"x"))).unwrap();
        let big = tmp.path().join("big");
        fs::create_dir_all(&big).unwrap();
        for i in 0..300 {
            fs::write(big.join(format!("f{i}")), vec![7u8; 200_000]).unwrap();
        }
        let store = Arc::new(Store::new(tmp.path().join("state")));
        let mk = || Config {
            intel_path: intel.clone(),
            db_dir: tmp.path().join("db"),
            store: Arc::clone(&store),
            skip: Skip::default(),
            use_clamav: false,
        };
        let engine = Engine::new();
        assert!(!engine.cancel(), "nothing to cancel");
        engine.start(mk(), "custom", vec![big.clone()]).unwrap();
        assert_eq!(engine.start(mk(), "custom", vec![big]), Err(Busy));
        assert!(engine.cancel());
        let v = wait_until_done(&engine);
        // Cancel is a race against a fast disk, but the state is always terminal and recorded.
        assert!(
            matches!(v["state"].as_str(), Some("cancelled" | "done")),
            "{v}"
        );
        assert!(store.record(v["id"].as_str().unwrap()).is_some());
    }

    #[test]
    fn missing_intel_ends_in_error_state() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::new(tmp.path().join("state")));
        let cfg = Config {
            intel_path: tmp.path().join("nope.md"),
            db_dir: tmp.path().join("db"),
            store,
            skip: Skip::default(),
            use_clamav: false,
        };
        let engine = Engine::new();
        engine
            .start(cfg, "quick", vec![tmp.path().to_path_buf()])
            .unwrap();
        let v = wait_until_done(&engine);
        assert_eq!(v["state"], "error");
        assert!(v["error"].as_str().unwrap().contains("nope.md"));
    }

    #[test]
    fn walks_honour_prefixes_names_and_cancel() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for d in ["keep", "skipme/inner", "a/.git", "a/b"] {
            fs::create_dir_all(root.join(d)).unwrap();
            fs::write(root.join(d).join("f.txt"), b"x").unwrap();
        }
        let names = |skip: &Skip| -> Vec<String> {
            let mut v: Vec<String> = packages::walk(root, skip)
                .filter(|e| e.file_type().is_file())
                .map(|e| e.path().strip_prefix(root).unwrap().display().to_string())
                .collect();
            v.sort();
            v
        };
        assert_eq!(names(&Skip::default()).len(), 4);
        let skip = Skip {
            prefixes: vec![root.join("skipme")],
            names: vec![".git".into()],
            ..Skip::default()
        };
        assert_eq!(names(&skip), ["a/b/f.txt", "keep/f.txt"]);
        // Scanning a `.git` folder directly still works: names only apply below the root.
        assert_eq!(packages::walk(&root.join("a/.git"), &skip).count(), 2);
        let stop = Arc::new(AtomicBool::new(true));
        let cancelled = Skip {
            cancel: Some(stop),
            ..Skip::default()
        };
        assert_eq!(packages::walk(root, &cancelled).count(), 0);
    }

    #[test]
    fn clam_args_escape_paths() {
        let skip = Skip {
            prefixes: vec![PathBuf::from("/Users/x/My (Files)/a.b")],
            names: vec![".git".into()],
            ..Skip::default()
        };
        let args = skip.clam_args();
        assert!(args.contains(&r"--exclude-dir=^/Users/x/My \(Files\)/a\.b/?$".to_string()));
        assert!(args.contains(&r"--exclude=^/Users/x/My \(Files\)/a\.b$".to_string()));
        assert!(args.contains(&r"--exclude-dir=(^|/)\.git/?$".to_string()));
    }

    #[test]
    fn target_lists_skip_missing_folders() {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir(home.path().join("Downloads")).unwrap();
        fs::create_dir(home.path().join("Documents")).unwrap();
        let q = quick_targets(Some(home.path()));
        assert!(q.contains(&home.path().join("Downloads")));
        assert!(q.contains(&home.path().join("Documents")));
        assert!(!q.contains(&home.path().join("Desktop")));
        assert_eq!(full_targets(Some(home.path()))[0], home.path());
    }

    #[test]
    fn base_skip_covers_quarantine_caches_and_user_exclusions() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(tmp.path().join("state"));
        let settings = Settings {
            exclusions: vec!["/tmp/nope".into(), " ".into(), "/tmp/nope".into()],
            ..Settings::default()
        };
        let s = base_skip(
            Some(Path::new("/Users/x")),
            &store,
            Path::new("/r/.vigil"),
            &settings,
        );
        for p in [
            store.quarantine_dir(),
            PathBuf::from("/Users/x/Library/Caches"),
            PathBuf::from("/Users/x/.Trash"),
            PathBuf::from("/r/.vigil"),
            PathBuf::from("/tmp/nope"),
        ] {
            assert!(s.prefixes.contains(&p), "{p:?} missing");
        }
        assert_eq!(
            s.prefixes
                .iter()
                .filter(|p| **p == Path::new("/tmp/nope"))
                .count(),
            1
        );
        assert_eq!(s.names, [std::ffi::OsString::from(".git")]);
    }
}
