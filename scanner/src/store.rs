//! On-disk state under one directory: `settings.json`, `history/<id>.json`,
//! `quarantine/<id>/{file,meta.json}`. The directory is injectable so tests use a temp dir.
use anyhow::{anyhow, bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// Current time as ISO 8601 UTC, whole seconds (`2026-12-03T14:00:31Z`).
pub fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// A sortable, unique id: `20261203140031-1a2b3c`.
pub fn new_id() -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = Utc::now().timestamp_subsec_nanos();
    let mix = nanos
        .wrapping_mul(2_654_435_761)
        .wrapping_add(n.wrapping_mul(40_503))
        ^ std::process::id();
    format!(
        "{}-{:06x}",
        Utc::now().format("%Y%m%d%H%M%S"),
        mix & 0xff_ffff
    )
}

/// Ids become file names, so only a conservative alphabet is accepted.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// `~` and `~/x` expand to `$HOME`; everything else is taken literally.
pub fn expand_tilde(p: &str) -> PathBuf {
    let p = p.trim();
    match (p, home()) {
        ("~", Some(h)) => h,
        (_, Some(h)) if p.starts_with("~/") => h.join(&p[2..]),
        _ => PathBuf::from(p),
    }
}

/// Absolute without resolving symlinks, so findings show the path the user knows.
pub fn absolute(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| p.to_path_buf(), |d| d.join(p))
    }
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default = "yes")]
    pub realtime: bool,
    #[serde(default = "default_watched")]
    pub watched: Vec<String>,
    #[serde(default)]
    pub exclusions: Vec<String>,
    #[serde(default = "yes")]
    pub notifications: bool,
}

fn watched_for(home: Option<&Path>) -> Vec<String> {
    home.map_or_else(Vec::new, |h| {
        ["Downloads", "Desktop"]
            .iter()
            .map(|d| h.join(d).display().to_string())
            .collect()
    })
}

fn default_watched() -> Vec<String> {
    watched_for(home().as_deref())
}

impl Settings {
    pub fn defaults_for(home: Option<&Path>) -> Self {
        Settings {
            realtime: true,
            watched: watched_for(home),
            exclusions: Vec::new(),
            notifications: true,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings::defaults_for(home().as_deref())
    }
}

/// Write via a temp file and a rename so readers never see half a file.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("no parent directory"))?;
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
        std::process::id()
    ));
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", path.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
}

/// What `meta.json` holds for a quarantined file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QItem {
    pub id: String,
    pub name: String,
    pub original_path: String,
    pub threat: String,
    pub date: String,
    pub size: u64,
    /// The file's permission bits before quarantine (it is chmod 000 inside).
    #[serde(default)]
    pub mode: Option<u32>,
}

impl QItem {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "original_path": self.original_path,
            "threat": self.threat,
            "date": self.date,
            "size": self.size,
        })
    }
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Store { dir }
    }

    /// `$VIGIL_STATE_DIR`, else `~/Library/Application Support/Vigil` (macOS) or the XDG data dir.
    pub fn default_dir() -> PathBuf {
        if let Some(d) = std::env::var_os("VIGIL_STATE_DIR").filter(|d| !d.is_empty()) {
            return PathBuf::from(d);
        }
        let home = home().unwrap_or_else(|| PathBuf::from("."));
        if cfg!(target_os = "macos") {
            home.join("Library/Application Support/Vigil")
        } else {
            std::env::var_os("XDG_DATA_HOME")
                .filter(|d| !d.is_empty())
                .map_or_else(|| home.join(".local/share"), PathBuf::from)
                .join("vigil")
        }
    }

    #[cfg(test)]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn quarantine_dir(&self) -> PathBuf {
        self.dir.join("quarantine")
    }

    fn history_dir(&self) -> PathBuf {
        self.dir.join("history")
    }

    // ---- settings ----

    /// Saved settings; a missing or unreadable file means the defaults.
    pub fn settings(&self) -> Settings {
        fs::read_to_string(self.dir.join("settings.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save_settings(&self, s: &Settings) -> Result<()> {
        write_atomic(
            &self.dir.join("settings.json"),
            serde_json::to_string_pretty(s)?.as_bytes(),
        )
    }

    // ---- history ----

    pub fn save_record(&self, id: &str, record: &Value) -> Result<()> {
        if !valid_id(id) {
            bail!("invalid id");
        }
        write_atomic(
            &self.history_dir().join(format!("{id}.json")),
            serde_json::to_string(record)?.as_bytes(),
        )
    }

    pub fn record(&self, id: &str) -> Option<Value> {
        if !valid_id(id) {
            return None;
        }
        let text = fs::read_to_string(self.history_dir().join(format!("{id}.json"))).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// History ids, newest first (ids start with a timestamp).
    fn record_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = fs::read_dir(self.history_dir())
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.strip_suffix(".json").map(str::to_string)
            })
            .filter(|id| valid_id(id))
            .collect();
        ids.sort_unstable_by(|a, b| b.cmp(a));
        ids
    }

    /// Full records, newest first, at most `limit`.
    pub fn records(&self, limit: usize) -> Vec<Value> {
        self.record_ids()
            .iter()
            .filter_map(|id| self.record(id))
            .take(limit)
            .collect()
    }

    /// `[{id, kind, state, started, finished, duration_ms, files, threats, targets}]`, newest first.
    pub fn history(&self, limit: usize) -> Vec<Value> {
        self.records(limit)
            .into_iter()
            .map(|r| {
                let get = |k: &str| r.get(k).cloned().unwrap_or(Value::Null);
                json!({
                    "id": get("id"),
                    "kind": get("kind"),
                    "state": get("state"),
                    "started": get("started"),
                    "finished": get("finished"),
                    "duration_ms": get("duration_ms"),
                    "files": get("files"),
                    "threats": get("threats"),
                    "targets": get("targets"),
                })
            })
            .collect()
    }

    /// The finding with exactly this path in the newest records (most recent first).
    pub fn find_finding(&self, path: &str) -> Option<Value> {
        self.records(200).into_iter().find_map(|r| {
            r.get("findings")?
                .as_array()?
                .iter()
                .find(|f| f.get("path").and_then(Value::as_str) == Some(path))
                .cloned()
        })
    }

    /// The newest finished scan that the user ran (not a real-time batch, not cancelled).
    pub fn last_scan(&self) -> Option<Value> {
        self.record_ids()
            .iter()
            .take(100)
            .filter_map(|id| self.record(id))
            .find(|r| {
                r.get("kind").and_then(Value::as_str) != Some("realtime")
                    && r.get("state").and_then(Value::as_str) == Some("done")
            })
    }

    // ---- quarantine ----

    fn item_dir(&self, id: &str) -> Result<PathBuf> {
        if !valid_id(id) {
            bail!("invalid id");
        }
        Ok(self.quarantine_dir().join(id))
    }

    fn read_item(&self, id: &str) -> Result<QItem> {
        let meta = self.item_dir(id)?.join("meta.json");
        let text = fs::read_to_string(&meta).map_err(|_| anyhow!("no such quarantined item"))?;
        serde_json::from_str(&text).map_err(|e| anyhow!("unreadable quarantine record: {e}"))
    }

    /// Move a regular file into quarantine and chmod it 000. The caller has already checked the
    /// path against scan findings; this only refuses anything that is not a plain file.
    pub fn quarantine(&self, path: &Path, threat: &str) -> Result<QItem> {
        let md = fs::symlink_metadata(path)
            .map_err(|e| anyhow!("cannot access {}: {e}", path.display()))?;
        if !md.file_type().is_file() {
            bail!("only regular files can be quarantined");
        }
        let id = new_id();
        let dir = self.item_dir(&id)?;
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let dest = dir.join("file");
        if let Err(e) = move_file(path, &dest) {
            let _ = fs::remove_dir_all(&dir);
            return Err(e);
        }
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            let m = md.permissions().mode() & 0o7777;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o000));
            Some(m)
        };
        #[cfg(not(unix))]
        let mode = None;
        let item = QItem {
            id,
            name: path.file_name().map_or_else(
                || path.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            ),
            original_path: path.display().to_string(),
            threat: threat.to_string(),
            date: now_iso(),
            size: md.len(),
            mode,
        };
        if let Err(e) = write_atomic(
            &dir.join("meta.json"),
            serde_json::to_string(&item)?.as_bytes(),
        ) {
            // Without its record the file could never be restored: put it back.
            let _ = restore_file(&dest, path, mode);
            let _ = fs::remove_dir_all(&dir);
            return Err(e);
        }
        Ok(item)
    }

    pub fn list_quarantine(&self) -> Vec<QItem> {
        let mut items: Vec<QItem> = fs::read_dir(self.quarantine_dir())
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|e| self.read_item(&e.file_name().to_string_lossy()).ok())
            .collect();
        items.sort_by(|a, b| b.date.cmp(&a.date).then_with(|| b.id.cmp(&a.id)));
        items
    }

    /// Put the file back where it came from. Never overwrites an existing file.
    pub fn restore(&self, id: &str) -> Result<QItem> {
        let item = self.read_item(id)?;
        let dir = self.item_dir(id)?;
        let original = PathBuf::from(&item.original_path);
        if fs::symlink_metadata(&original).is_ok() {
            bail!("A file already exists at {}", original.display());
        }
        restore_file(&dir.join("file"), &original, item.mode)?;
        let _ = fs::remove_dir_all(&dir);
        Ok(item)
    }

    pub fn delete(&self, id: &str) -> Result<QItem> {
        let item = self.read_item(id)?;
        fs::remove_dir_all(self.item_dir(id)?).context("deleting the quarantined file")?;
        Ok(item)
    }
}

/// Rename, falling back to copy + remove across volumes. On failure the source is left intact.
fn move_file(from: &Path, to: &Path) -> Result<()> {
    if fs::rename(from, to).is_ok() {
        return Ok(());
    }
    fs::copy(from, to).with_context(|| format!("copying {}", from.display()))?;
    if let Err(e) = fs::remove_file(from) {
        let _ = fs::remove_file(to);
        bail!("could not remove {}: {e}", from.display());
    }
    Ok(())
}

fn restore_file(file: &Path, original: &Path, mode: Option<u32>) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(file, fs::Permissions::from_mode(mode.unwrap_or(0o644)))
            .context("making the quarantined file readable")?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    if let Some(parent) = original.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    move_file(file, original)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let tmp = tempfile::tempdir().unwrap();
        let s = Store::new(tmp.path().join("state"));
        (tmp, s)
    }

    #[test]
    fn settings_defaults() {
        let d = Settings::defaults_for(Some(Path::new("/Users/x")));
        assert!(d.realtime);
        assert!(d.notifications);
        assert!(d.exclusions.is_empty());
        assert_eq!(d.watched, ["/Users/x/Downloads", "/Users/x/Desktop"]);
        assert!(Settings::defaults_for(None).watched.is_empty());
    }

    #[test]
    fn settings_missing_file_partial_file_and_round_trip() {
        let (_t, s) = store();
        assert_eq!(s.settings(), Settings::default());
        fs::create_dir_all(s.dir()).unwrap();
        fs::write(s.dir().join("settings.json"), r#"{"realtime":false}"#).unwrap();
        let loaded = s.settings();
        assert!(!loaded.realtime);
        assert!(loaded.notifications, "unset fields keep their defaults");
        assert_eq!(loaded.watched, default_watched());
        let custom = Settings {
            realtime: true,
            watched: vec!["/tmp/a".into()],
            exclusions: vec!["/tmp/b".into()],
            notifications: false,
        };
        s.save_settings(&custom).unwrap();
        assert_eq!(s.settings(), custom);
        fs::write(s.dir().join("settings.json"), "not json").unwrap();
        assert_eq!(s.settings(), Settings::default());
    }

    #[test]
    fn ids_are_unique_sortable_and_safe() {
        let a = new_id();
        let b = new_id();
        assert_ne!(a, b);
        assert!(valid_id(&a));
        assert!(!valid_id(""));
        assert!(!valid_id("../x"));
        assert!(!valid_id("a/b"));
        assert!(!valid_id(&"a".repeat(65)));
    }

    #[test]
    fn quarantine_round_trip() {
        let (tmp, s) = store();
        let victim = tmp.path().join("dl").join("eicar.com");
        fs::create_dir_all(victim.parent().unwrap()).unwrap();
        fs::write(&victim, b"not really malware").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&victim, fs::Permissions::from_mode(0o640)).unwrap();
        }

        let item = s.quarantine(&victim, "Win.Test.EICAR_HDB-1").unwrap();
        assert!(!victim.exists(), "the file leaves its folder");
        assert_eq!(item.name, "eicar.com");
        assert_eq!(item.size, 18);
        let stored = s.quarantine_dir().join(&item.id).join("file");
        assert!(stored.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&stored).unwrap().permissions().mode() & 0o777,
                0
            );
        }
        let list = s.list_quarantine();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].threat, "Win.Test.EICAR_HDB-1");
        assert_eq!(
            list[0].to_json()["original_path"],
            victim.display().to_string()
        );

        // Restore puts it back with its mode, and empties the quarantine.
        s.restore(&item.id).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"not really malware");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }
        assert!(s.list_quarantine().is_empty());
        assert!(s.restore(&item.id).is_err(), "already restored");

        // Quarantine again, then delete for good.
        let again = s.quarantine(&victim, "Win.Test.EICAR_HDB-1").unwrap();
        assert_ne!(again.id, item.id);
        s.delete(&again.id).unwrap();
        assert!(s.list_quarantine().is_empty());
        assert!(!victim.exists());
        assert!(!s.quarantine_dir().join(&again.id).exists());
    }

    #[test]
    fn restore_never_overwrites_and_rejects_bad_ids() {
        let (tmp, s) = store();
        let f = tmp.path().join("a.bin");
        fs::write(&f, b"one").unwrap();
        let item = s.quarantine(&f, "T").unwrap();
        fs::write(&f, b"two").unwrap();
        let err = s.restore(&item.id).unwrap_err().to_string();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(fs::read(&f).unwrap(), b"two");
        assert_eq!(s.list_quarantine().len(), 1, "still quarantined");
        assert!(s.restore("../../etc").is_err());
        assert!(s.delete("nope").is_err());
    }

    #[test]
    fn only_regular_files_are_quarantined() {
        let (tmp, s) = store();
        assert!(s.quarantine(tmp.path(), "T").is_err(), "a directory");
        assert!(s.quarantine(&tmp.path().join("missing"), "T").is_err());
        #[cfg(unix)]
        {
            let target = tmp.path().join("t");
            fs::write(&target, b"x").unwrap();
            let link = tmp.path().join("l");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(s.quarantine(&link, "T").is_err(), "a symlink");
            assert!(target.exists());
        }
    }

    #[test]
    fn history_lists_newest_first_and_finds_findings() {
        let (_t, s) = store();
        let rec = |id: &str, kind: &str, state: &str, path: &str| {
            json!({"id": id, "kind": kind, "state": state, "started": "s", "finished": "f",
                   "duration_ms": 5, "files": 3, "threats": 1, "targets": ["/t"],
                   "findings": [{"kind": "clamav", "severity": "MALICIOUS", "path": path,
                                 "detail": "Sig", "source": null}]})
        };
        s.save_record(
            "20260101000000-aaaaaa",
            &rec("20260101000000-aaaaaa", "quick", "done", "/a"),
        )
        .unwrap();
        s.save_record(
            "20260102000000-bbbbbb",
            &rec("20260102000000-bbbbbb", "realtime", "done", "/b"),
        )
        .unwrap();
        s.save_record(
            "20260103000000-cccccc",
            &rec("20260103000000-cccccc", "full", "cancelled", "/c"),
        )
        .unwrap();
        let h = s.history(10);
        let ids: Vec<&str> = h.iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(
            ids,
            [
                "20260103000000-cccccc",
                "20260102000000-bbbbbb",
                "20260101000000-aaaaaa"
            ]
        );
        assert!(
            h[0].get("findings").is_none(),
            "the list carries no findings"
        );
        assert_eq!(
            s.record("20260101000000-aaaaaa").unwrap()["findings"][0]["path"],
            "/a"
        );
        assert!(s.record("../history/x").is_none());
        assert_eq!(s.find_finding("/b").unwrap()["detail"], "Sig");
        assert!(s.find_finding("/etc/passwd").is_none());
        // The last scan skips real-time batches and cancelled runs.
        assert_eq!(s.last_scan().unwrap()["id"], "20260101000000-aaaaaa");
    }
}
