//! Real-time protection: watch folders with `notify`, wait for the burst of events to settle
//! (debounce), then scan the new and changed files in one batch. A hit is recorded in history
//! as a `realtime` scan and, when enabled, shown as a macOS notification.
use crate::clamav;
use crate::compile;
use crate::engine::lock;
use crate::packages::Skip;
use crate::report::{self, Finding};
use crate::store::{self, Store};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// Longest a batch may wait while files keep changing.
const MAX_WAIT: Duration = Duration::from_secs(30);
/// Files handed to one `clamscan` run.
const CHUNK: usize = 100;
/// Extensions browsers use for downloads that are still in progress.
const PARTIAL: [&str; 5] = ["crdownload", "download", "part", "partial", "tmp"];

pub struct RtConfig {
    pub watched: Vec<PathBuf>,
    pub notifications: bool,
    pub skip: Skip,
    pub intel_path: PathBuf,
    pub db_dir: PathBuf,
    pub store: Arc<Store>,
    pub debounce: Duration,
    pub use_clamav: bool,
}

struct Active {
    /// Dropping the watcher closes the channel, which ends the worker thread.
    _watcher: RecommendedWatcher,
}

#[derive(Default)]
pub struct Realtime {
    active: Mutex<Option<Active>>,
}

impl Realtime {
    pub fn new() -> Self {
        Realtime::default()
    }

    /// True while at least one folder is being watched.
    pub fn active(&self) -> bool {
        lock(&self.active).is_some()
    }

    /// Stop watching, then (when `enabled`) watch `cfg.watched`. Returns how many folders are
    /// watched; folders that do not exist are skipped.
    pub fn configure(&self, enabled: bool, cfg: RtConfig) -> usize {
        // Never hold the lock while touching watched folders: opening ~/Desktop or ~/Downloads can
        // block on a macOS privacy prompt, and status requests read this lock.
        *lock(&self.active) = None;
        if !enabled {
            return 0;
        }
        let (tx, rx) = mpsc::channel::<PathBuf>();
        let handler = move |res: notify::Result<notify::Event>| {
            if let Ok(ev) = res {
                if matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                    for p in ev.paths {
                        let _ = tx.send(p);
                    }
                }
            }
        };
        let Ok(mut watcher) = notify::recommended_watcher(handler) else {
            return 0;
        };
        let watching = cfg
            .watched
            .iter()
            .filter(|w| w.is_dir() && watcher.watch(w, RecursiveMode::Recursive).is_ok())
            .count();
        if watching == 0 {
            return 0;
        }
        std::thread::spawn(move || worker(&rx, &cfg));
        *lock(&self.active) = Some(Active { _watcher: watcher });
        watching
    }
}

fn ignored(p: &Path, cfg: &RtConfig) -> bool {
    p.starts_with(&cfg.db_dir)
        || cfg.skip.prefixes.iter().any(|x| p.starts_with(x))
        || p.components().any(|c| {
            cfg.skip
                .names
                .iter()
                .any(|n| c.as_os_str() == n.as_os_str())
        })
        || p.extension()
            .is_some_and(|e| PARTIAL.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

fn worker(rx: &mpsc::Receiver<PathBuf>, cfg: &RtConfig) {
    let mut pending: BTreeSet<PathBuf> = BTreeSet::new();
    let mut first: Option<Instant> = None;
    let mut seen: HashMap<PathBuf, (SystemTime, u64)> = HashMap::new();
    loop {
        let wait = match first {
            None => Duration::from_secs(3600),
            Some(t) => cfg.debounce.min(MAX_WAIT.saturating_sub(t.elapsed())),
        };
        match rx.recv_timeout(wait) {
            Ok(p) => {
                if !ignored(&p, cfg) {
                    pending.insert(p);
                    first.get_or_insert_with(Instant::now);
                }
                if first.is_some_and(|t| t.elapsed() < MAX_WAIT) {
                    continue; // events keep arriving: let them settle
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if !pending.is_empty() {
            if seen.len() > 5000 {
                seen.clear();
            }
            scan_batch(
                cfg,
                std::mem::take(&mut pending).into_iter().collect(),
                &mut seen,
            );
        }
        first = None;
    }
}

/// Regular files that changed since they were last scanned.
fn fresh(files: Vec<PathBuf>, seen: &mut HashMap<PathBuf, (SystemTime, u64)>) -> Vec<PathBuf> {
    files
        .into_iter()
        .filter(|p| {
            let Ok(md) = std::fs::symlink_metadata(p) else {
                return false;
            };
            if !md.file_type().is_file() {
                return false;
            }
            let stamp = (md.modified().unwrap_or(SystemTime::UNIX_EPOCH), md.len());
            seen.insert(p.clone(), stamp) != Some(stamp)
        })
        .collect()
}

fn scan_batch(cfg: &RtConfig, files: Vec<PathBuf>, seen: &mut HashMap<PathBuf, (SystemTime, u64)>) {
    let files = fresh(files, seen);
    if files.is_empty() {
        return;
    }
    let started = Instant::now();
    let started_iso = store::now_iso();
    let Ok(Ok(intel)) = crate::load_intel(&cfg.intel_path) else {
        return;
    };
    if compile::write(&intel, &cfg.db_dir).is_err() {
        return;
    }
    let mut findings: Vec<Finding> = Vec::new();
    match cfg.use_clamav.then(clamav::find_clamscan).flatten() {
        Some(bin) => {
            let db = clamav::default_db(None);
            let exclude = cfg
                .intel_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned());
            for chunk in files.chunks(CHUNK) {
                if let Ok(dets) = clamav::scan(
                    &bin,
                    chunk,
                    &cfg.db_dir,
                    db.as_deref(),
                    exclude.as_deref(),
                    &cfg.skip,
                ) {
                    findings.extend(clamav::to_findings(dets, &intel));
                }
            }
        }
        None => findings.extend(clamav::hash_fallback_with(
            &files,
            &intel.hashes,
            &Skip::default(),
            |_| {},
        )),
    }
    let findings = report::normalize(findings);
    if findings.is_empty() {
        return;
    }
    let targets: Vec<String> = cfg
        .watched
        .iter()
        .filter(|w| files.iter().any(|f| f.starts_with(w)))
        .map(|w| w.display().to_string())
        .collect();
    let id = store::new_id();
    let record = json!({
        "id": id,
        "kind": "realtime",
        "state": "done",
        "started": started_iso,
        "finished": store::now_iso(),
        "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "files": files.len(),
        "threats": findings.len(),
        "targets": targets,
        "findings": findings,
        "warnings": Vec::<String>::new(),
        "error": null,
    });
    let _ = cfg.store.save_record(&id, &record);
    if cfg.notifications {
        let (title, body) = summary(&findings);
        notify_user(&title, &body);
    }
}

fn file_name(path: &str) -> &str {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
}

fn summary(findings: &[Finding]) -> (String, String) {
    let first = &findings[0];
    if findings.len() == 1 {
        (
            "Threat found".to_string(),
            format!("{} in {}", first.detail, file_name(&first.path)),
        )
    } else {
        (
            format!("{} threats found", findings.len()),
            format!("{} in {}, and more", first.detail, file_name(&first.path)),
        )
    }
}

/// A macOS notification. Text goes in as script arguments, never spliced into the script.
pub fn notify_user(title: &str, body: &str) {
    if !cfg!(target_os = "macos") {
        return;
    }
    let _ = Command::new("osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            r#"display notification (item 2 of argv) with title "Vigil" subtitle (item 1 of argv)"#,
            "-e",
            "end run",
            "--",
            title,
            body,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;

    fn cfg(tmp: &Path, watched: PathBuf, intel: PathBuf) -> RtConfig {
        let store = Arc::new(Store::new(tmp.join("state")));
        RtConfig {
            watched: vec![watched],
            notifications: false,
            skip: Skip {
                prefixes: vec![store.quarantine_dir()],
                names: vec![".git".into()],
                ..Skip::default()
            },
            intel_path: intel,
            db_dir: tmp.join("db"),
            store,
            debounce: Duration::from_millis(150),
            use_clamav: false,
        }
    }

    fn intel_for(tmp: &Path, content: &[u8]) -> PathBuf {
        let sha: String = Sha256::digest(content)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let p = tmp.join("intel.md");
        fs::write(
            &p,
            format!(
                "<!-- vigil:schema=1 -->\n## Hashes\n| sha256 | name | source | added | status |\n|---|---|---|---|---|\n\
| {sha} | Test.Bad | https://example.com/t | 2026-12-02 | verified |\n"
            ),
        )
        .unwrap();
        p
    }

    #[test]
    fn ignores_partial_downloads_git_and_quarantine() {
        let tmp = tempfile::tempdir().unwrap();
        let c = cfg(tmp.path(), tmp.path().join("w"), tmp.path().join("i.md"));
        assert!(ignored(Path::new("/w/a.crdownload"), &c));
        assert!(ignored(Path::new("/w/A.PART"), &c));
        assert!(ignored(Path::new("/w/repo/.git/objects/x"), &c));
        assert!(ignored(&c.store.quarantine_dir().join("id/file"), &c));
        assert!(ignored(&tmp.path().join("db/custom.hsb"), &c));
        assert!(!ignored(Path::new("/w/installer.dmg"), &c));
    }

    #[test]
    fn batch_scan_flags_bad_file_once_and_skips_unchanged_files() {
        let tmp = tempfile::tempdir().unwrap();
        let watched = tmp.path().join("w");
        fs::create_dir_all(&watched).unwrap();
        let bad = watched.join("bad.bin");
        let good = watched.join("good.txt");
        fs::write(&bad, b"payload").unwrap();
        fs::write(&good, b"fine").unwrap();
        let c = cfg(tmp.path(), watched, intel_for(tmp.path(), b"payload"));
        let mut seen = HashMap::new();

        scan_batch(
            &c,
            vec![bad.clone(), good.clone(), tmp.path().join("gone")],
            &mut seen,
        );
        let recs = c.store.records(10);
        assert_eq!(recs.len(), 1, "{recs:?}");
        assert_eq!(recs[0]["kind"], "realtime");
        assert_eq!(recs[0]["threats"], 1);
        assert_eq!(recs[0]["files"], 2);
        assert!(recs[0]["findings"][0]["path"]
            .as_str()
            .unwrap()
            .ends_with("bad.bin"));

        // The same unchanged file is not scanned (or recorded) again.
        scan_batch(&c, vec![bad.clone()], &mut seen);
        assert_eq!(c.store.records(10).len(), 1);
        // A file that changed since is scanned again.
        std::thread::sleep(Duration::from_millis(50));
        fs::write(&bad, b"payload").unwrap();
        scan_batch(&c, vec![bad], &mut seen);
        assert_eq!(c.store.records(10).len(), 2);
    }

    #[test]
    fn watcher_picks_up_a_new_file_after_the_debounce() {
        let tmp = tempfile::tempdir().unwrap();
        let watched = tmp.path().join("w");
        fs::create_dir_all(&watched).unwrap();
        let intel = intel_for(tmp.path(), b"payload");
        let c = cfg(tmp.path(), watched.clone(), intel);
        let store = Arc::clone(&c.store);
        let rt = Realtime::new();
        assert!(!rt.active());
        assert_eq!(rt.configure(true, c), 1);
        assert!(rt.active());
        std::thread::sleep(Duration::from_millis(500)); // let the backend start
        fs::write(watched.join("dropped.bin"), b"payload").unwrap();
        let mut hit = false;
        for _ in 0..100 {
            if !store.records(5).is_empty() {
                hit = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(hit, "no real-time record appeared");
        rt.configure(false, cfg(tmp.path(), watched, tmp.path().join("intel.md")));
        assert!(!rt.active());
    }

    #[test]
    fn missing_folders_are_not_watched() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = Realtime::new();
        let c = cfg(tmp.path(), tmp.path().join("nope"), tmp.path().join("i.md"));
        assert_eq!(rt.configure(true, c), 0);
        assert!(!rt.active());
    }

    #[test]
    fn notification_text_names_the_file() {
        let f = |p: &str| Finding {
            kind: "clamav",
            severity: report::Severity::Malicious,
            path: p.into(),
            detail: "Win.Test.EICAR_HDB-1".into(),
            source: None,
        };
        assert_eq!(
            summary(&[f("/Users/x/Downloads/eicar.com")]),
            (
                "Threat found".to_string(),
                "Win.Test.EICAR_HDB-1 in eicar.com".to_string()
            )
        );
        assert_eq!(summary(&[f("/a/b"), f("/a/c")]).0, "2 threats found");
    }
}
