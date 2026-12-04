//! `vigil ui` (and the server behind `vigil app`): the embedded web UI plus a JSON API on
//! 127.0.0.1. Binds loopback only; every request must carry our own Host, and every POST our own
//! Origin (or none) and a JSON content type, so other web pages cannot drive it.
use crate::engine::{self, lock, Engine};
use crate::realtime::{Realtime, RtConfig};
use crate::store::{self, Settings, Store};
use crate::{agent, assets, clamav, intel};
use anyhow::{anyhow, Context, Result};
use regex::Regex;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server};

const MAX_BODY: u64 = 64 * 1024;
/// The page is served from this origin only: own scripts and styles, own images, own API. Inline
/// scripts run only if the index page contains them verbatim (their hashes are listed).
fn csp() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| csp_with(&assets::index_script_hashes()))
}

fn csp_with(script_hashes: &[String]) -> String {
    let mut script = "'self'".to_string();
    for h in script_hashes {
        script.push(' ');
        script.push_str(h);
    }
    format!(
        "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src {script}; \
         img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'"
    )
}
const TASK_LIMIT: Duration = Duration::from_secs(15 * 60);

struct Ctx {
    /// Canonical path of the intel file.
    intel: PathBuf,
    /// Repo root: the intel file's parent (where the updater project and `.vigil` live).
    root: PathBuf,
    port: u16,
    home: Option<PathBuf>,
    store: Arc<Store>,
    engine: Arc<Engine>,
    realtime: Realtime,
    /// The long task in progress (`update`, `scout`, `definitions`), if any.
    busy: Mutex<Option<&'static str>>,
    /// Outcome of the last agent job started from the UI.
    agent_last: Mutex<Option<Value>>,
    /// Slow lookups (`clamscan --version`, `git log`) with the time they were made.
    cache: Mutex<HashMap<&'static str, (Instant, Value)>>,
    /// Start real-time protection when the server starts answering.
    autostart: bool,
    /// `false` forces the built-in sha256 matcher (tests).
    use_clamav: bool,
}

impl Ctx {
    fn db_dir(&self) -> PathBuf {
        self.root.join(".vigil")
    }

    fn settings(&self) -> Settings {
        self.store.settings()
    }

    /// (Re)start real-time protection from the saved settings.
    fn apply_realtime(&self) {
        let s = self.settings();
        let cfg = RtConfig {
            watched: s
                .watched
                .iter()
                .map(|w| store::absolute(&store::expand_tilde(w)))
                .collect(),
            notifications: s.notifications,
            skip: engine::base_skip(self.home.as_deref(), &self.store, &self.db_dir(), &s),
            intel_path: self.intel.clone(),
            db_dir: self.db_dir(),
            store: Arc::clone(&self.store),
            debounce: Duration::from_secs(3),
            use_clamav: self.use_clamav,
        };
        self.realtime.configure(s.realtime, cfg);
    }

    fn scan_config(&self) -> engine::Config {
        engine::Config {
            intel_path: self.intel.clone(),
            db_dir: self.db_dir(),
            store: Arc::clone(&self.store),
            skip: engine::base_skip(
                self.home.as_deref(),
                &self.store,
                &self.db_dir(),
                &self.settings(),
            ),
            use_clamav: self.use_clamav,
        }
    }

    /// `f()` at most once per `ttl`.
    fn cached(&self, key: &'static str, ttl: Duration, f: impl FnOnce() -> Value) -> Value {
        if let Some((at, v)) = lock(&self.cache).get(key) {
            if at.elapsed() < ttl {
                return v.clone();
            }
        }
        let v = f();
        lock(&self.cache).insert(key, (Instant::now(), v.clone()));
        v
    }

    fn running_task(&self) -> Option<&'static str> {
        *lock(&self.busy)
    }
}

/// Marks a long task as running until dropped. Scans and tasks exclude each other because they
/// share `.vigil/` and the intel file.
struct Task {
    ctx: Arc<Ctx>,
}

impl Task {
    fn begin(ctx: &Arc<Ctx>, what: &'static str) -> Result<Task, Reply> {
        let mut busy = lock(&ctx.busy);
        if ctx.engine.running() {
            return Err(error(
                409,
                "A scan is running. Wait for it to finish or stop it.",
            ));
        }
        if let Some(b) = *busy {
            return Err(error(409, format!("Another task is running ({b}).")));
        }
        *busy = Some(what);
        Ok(Task {
            ctx: Arc::clone(ctx),
        })
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        *lock(&self.ctx.busy) = None;
    }
}

struct Reply {
    code: u16,
    ctype: &'static str,
    cache: &'static str,
    body: Vec<u8>,
}

fn json_reply(code: u16, v: &Value) -> Reply {
    Reply {
        code,
        ctype: "application/json",
        cache: "no-store",
        body: v.to_string().into_bytes(),
    }
}

fn text_reply(code: u16, body: String) -> Reply {
    Reply {
        code,
        ctype: "application/json",
        cache: "no-store",
        body: body.into_bytes(),
    }
}

fn error(code: u16, msg: impl std::fmt::Display) -> Reply {
    json_reply(code, &json!({ "ok": false, "error": msg.to_string() }))
}

fn ok() -> Reply {
    json_reply(200, &json!({ "ok": true }))
}

fn parse_body<T: DeserializeOwned>(body: &str) -> Result<T, Reply> {
    serde_json::from_str(body).map_err(|e| error(400, format!("bad request: {e}")))
}

/// A UI server that is bound to 127.0.0.1 but not yet answering requests.
pub struct Bound {
    server: Server,
    ctx: Arc<Ctx>,
}

/// Bind 127.0.0.1:`port` (0 picks a free port). The Host/Origin guard uses the port actually bound.
pub fn bind(intel_path: &Path, port: u16) -> Result<Bound> {
    bind_with(intel_path, port, Store::default_dir(), true, true)
}

/// Like `bind`, but tries `preferred` first so the page keeps one origin (and its saved
/// preferences) from launch to launch; falls back to any free port when it is taken.
#[cfg(target_os = "macos")]
pub fn bind_preferring(intel_path: &Path, preferred: u16) -> Result<Bound> {
    bind(intel_path, preferred).or_else(|_| bind(intel_path, 0))
}

fn bind_with(
    intel_path: &Path,
    port: u16,
    state_dir: PathBuf,
    autostart: bool,
    use_clamav: bool,
) -> Result<Bound> {
    let intel = fs::canonicalize(intel_path)
        .with_context(|| format!("reading {}", intel_path.display()))?;
    let root = intel
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let server = Server::http(("127.0.0.1", port))
        .map_err(|e| anyhow!("cannot listen on 127.0.0.1:{port}: {e}"))?;
    let port = server.server_addr().to_ip().map_or(port, |a| a.port());
    let ctx = Arc::new(Ctx {
        intel,
        root,
        port,
        home: store::home(),
        store: Arc::new(Store::new(state_dir)),
        engine: Engine::new(),
        realtime: Realtime::new(),
        busy: Mutex::new(None),
        agent_last: Mutex::new(None),
        cache: Mutex::new(HashMap::new()),
        autostart,
        use_clamav,
    });
    Ok(Bound { server, ctx })
}

impl Bound {
    pub fn port(&self) -> u16 {
        self.ctx.port
    }

    /// Start real-time protection, then answer requests until the process exits.
    pub fn run(self) {
        if self.ctx.autostart {
            // Off the request path: watching folders may wait on a macOS privacy prompt.
            let ctx = Arc::clone(&self.ctx);
            std::thread::spawn(move || ctx.apply_realtime());
        }
        for req in self.server.incoming_requests() {
            let ctx = Arc::clone(&self.ctx);
            std::thread::spawn(move || handle(&ctx, req));
        }
    }
}

pub fn serve(intel_path: &Path, port: u16, open: bool) -> Result<()> {
    let bound = bind(intel_path, port)?;
    let url = format!("http://127.0.0.1:{}", bound.port());
    println!("Vigil is running at {url} (Ctrl-C to stop)");
    if open {
        open_browser(&url);
    }
    bound.run();
    Ok(())
}

fn open_with_system(target: &str) -> std::io::Result<std::process::ExitStatus> {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    Command::new(opener)
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
}

fn open_browser(url: &str) {
    let url = url.to_string();
    std::thread::spawn(move || {
        let _ = open_with_system(&url);
    });
}

fn header(req: &Request, name: &'static str) -> Option<String> {
    req.headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str().to_string())
}

/// DNS-rebinding guard: only our own origin may talk to us.
fn host_ok(host: Option<&str>, port: u16) -> bool {
    host.is_some_and(|h| {
        h.eq_ignore_ascii_case(&format!("127.0.0.1:{port}"))
            || h.eq_ignore_ascii_case(&format!("localhost:{port}"))
    })
}

fn origin_ok(origin: Option<&str>, port: u16) -> bool {
    origin.is_none_or(|o| {
        o.eq_ignore_ascii_case(&format!("http://127.0.0.1:{port}"))
            || o.eq_ignore_ascii_case(&format!("http://localhost:{port}"))
    })
}

fn handle(ctx: &Arc<Ctx>, mut req: Request) {
    let reply = route(ctx, &mut req);
    let mut resp = Response::from_data(reply.body).with_status_code(reply.code);
    for (k, v) in [
        ("Content-Type", reply.ctype),
        ("Cache-Control", reply.cache),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Security-Policy", csp()),
    ] {
        if let Ok(h) = Header::from_bytes(k, v) {
            resp.add_header(h);
        }
    }
    let _ = req.respond(resp);
}

fn route(ctx: &Arc<Ctx>, req: &mut Request) -> Reply {
    if !host_ok(header(req, "Host").as_deref(), ctx.port) {
        return error(403, "forbidden host");
    }
    let method = req.method().clone();
    let url = req.url().to_string();
    let path = url.split('?').next().unwrap_or("").to_string();
    match method {
        Method::Get => route_get(ctx, &path),
        Method::Post => {
            // A cross-site page can send a simple request; it cannot send JSON without a preflight.
            if !origin_ok(header(req, "Origin").as_deref(), ctx.port) {
                return error(403, "forbidden origin");
            }
            let json_body = header(req, "Content-Type")
                .is_some_and(|c| c.to_ascii_lowercase().starts_with("application/json"));
            if !json_body {
                return error(415, "expected application/json");
            }
            let mut body = String::new();
            if let Err(e) = req.as_reader().take(MAX_BODY).read_to_string(&mut body) {
                return error(400, format!("unreadable body: {e}"));
            }
            route_post(ctx, &path, &body)
        }
        _ => error(404, "not found"),
    }
}

fn route_get(ctx: &Arc<Ctx>, path: &str) -> Reply {
    match path {
        "/api/status" => status(ctx),
        "/api/scan/progress" => text_reply(200, ctx.engine.snapshot()),
        "/api/history" => json_reply(200, &Value::Array(ctx.store.history(200))),
        "/api/quarantine" => json_reply(
            200,
            &Value::Array(
                ctx.store
                    .list_quarantine()
                    .iter()
                    .map(store::QItem::to_json)
                    .collect(),
            ),
        ),
        "/api/intel" => intel_json(ctx),
        "/api/agent" => agent_status(ctx),
        "/api/settings" => json_reply(200, &settings_json(ctx, &ctx.settings())),
        _ => {
            if let Some(id) = path.strip_prefix("/api/history/") {
                return match ctx.store.record(id) {
                    Some(r) => json_reply(200, &r),
                    None => error(404, "no such scan"),
                };
            }
            if let Some(commit) = path.strip_prefix("/api/agent/activity/") {
                return agent_commit(ctx, commit);
            }
            if path.starts_with("/api/") {
                return error(404, "not found");
            }
            match assets::get(path) {
                Some(a) => Reply {
                    code: 200,
                    ctype: a.ctype,
                    cache: "no-cache",
                    body: a.body.to_vec(),
                },
                None => error(404, "not found"),
            }
        }
    }
}

fn route_post(ctx: &Arc<Ctx>, path: &str, body: &str) -> Reply {
    match path {
        "/api/scan" => scan_start(ctx, body),
        "/api/scan/cancel" => json_reply(200, &json!({ "ok": ctx.engine.cancel() })),
        "/api/quarantine" => quarantine(ctx, body),
        "/api/quarantine/restore" => quarantine_restore(ctx, body),
        "/api/quarantine/delete" => quarantine_delete(ctx, body),
        "/api/reveal" => reveal(ctx, body),
        "/api/choose" => choose(),
        "/api/open-url" => open_url(body),
        "/api/update" => update(ctx),
        "/api/agent/run" => agent_run(ctx, body),
        "/api/agent/ask" => ask(ctx, body),
        "/api/explain" => explain(ctx, body),
        "/api/settings" => settings_update(ctx, body),
        "/api/definitions/update" => definitions_update(ctx),
        _ => error(404, "not found"),
    }
}

// ---- status ----

/// `ClamAV 1.5.5/28200/Thu Dec  3 11:26:44 2026` into (version, signature date as ISO 8601 UTC).
fn parse_clam_version(s: &str) -> (Option<String>, Option<String>) {
    let mut parts = s
        .trim()
        .strip_prefix("ClamAV ")
        .unwrap_or("")
        .splitn(3, '/');
    let version = parts.next().filter(|v| !v.is_empty()).map(str::to_string);
    let date = parts.nth(1).and_then(|d| {
        chrono::NaiveDateTime::parse_from_str(d.trim(), "%a %b %e %H:%M:%S %Y")
            .ok()
            .map(|n| {
                n.and_utc()
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            })
    });
    (version, date)
}

fn clam_info(ctx: &Ctx) -> Value {
    ctx.cached("clam", Duration::from_secs(60), || {
        let (v, d) = clamav::find_clamscan()
            .and_then(|bin| {
                Command::new(bin)
                    .arg("--version")
                    .stdin(Stdio::null())
                    .output()
                    .ok()
            })
            .map_or((None, None), |o| {
                parse_clam_version(&String::from_utf8_lossy(&o.stdout))
            });
        json!({ "version": v, "sigs_date": d })
    })
}

fn updated_stamp(text: &str) -> Option<String> {
    Regex::new(r"<!--\s*vigil:updated=(\S+?)\s*-->")
        .ok()
        .and_then(|re| re.captures(text).map(|c| c[1].to_string()))
}

fn intel_counts(parsed: &intel::Intel) -> Value {
    json!({
        "hashes": parsed.hashes.len(),
        "packages": parsed.packages.len(),
        "domains": parsed.domains.len(),
        "yara": parsed.yara.iter().map(|b| b.rules.len()).sum::<usize>(),
    })
}

/// The git activity feed, refreshed at most every 30 seconds.
fn activity(ctx: &Ctx) -> Vec<Value> {
    let file = ctx.intel.file_name().map_or_else(
        || "vulnerabilities.md".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let v = ctx.cached("activity", Duration::from_secs(30), || {
        Value::Array(agent::activity(&ctx.root, &file, 50))
    });
    v.as_array().cloned().unwrap_or_default()
}

fn status(ctx: &Arc<Ctx>) -> Reply {
    let text = fs::read_to_string(&ctx.intel).unwrap_or_default();
    let (parsed, errs) = intel::parse(&text);
    let clam = clam_info(ctx);
    let clamscan = clamav::find_clamscan().is_some();
    let clamav_db = clamav::default_db(None).is_some();
    let realtime = ctx.realtime.active();
    let last = ctx.store.last_scan();
    let jobs = agent::read_jobs(ctx.home.as_deref());
    let entries = activity(ctx);
    let next_runs: Vec<Value> = jobs
        .iter()
        .filter_map(|j| Some(json!({ "job": j.role?, "at": j.next_run.as_ref()? })))
        .collect();
    json_reply(
        200,
        &json!({
            "protected": realtime && clamscan && clamav_db,
            "realtime": realtime,
            "clamscan": clamscan,
            "clamav_db": clamav_db,
            "clamav_version": clam["version"],
            "sigs_date": clam["sigs_date"],
            "intel": {
                "counts": intel_counts(&parsed),
                "updated": updated_stamp(&text),
                "error": errs.first().map(ToString::to_string),
                "path": ctx.intel,
            },
            "last_scan": last.as_ref().map(|r| json!({
                "id": r["id"],
                "finished": r["finished"],
                "kind": r["kind"],
                "threats": r["threats"],
                "files": r["files"],
            })),
            "scanning": ctx.engine.running(),
            "quarantine_count": ctx.store.list_quarantine().len(),
            "agent": {
                "running": ctx.running_task().is_some_and(|t| t != "definitions")
                    || jobs.iter().any(|j| j.running),
                "next_runs": next_runs,
                "learned_today": agent::learned_today(&entries),
            },
        }),
    )
}

// ---- scanning ----

#[derive(Deserialize)]
struct ScanReq {
    kind: String,
    path: Option<String>,
}

fn scan_start(ctx: &Arc<Ctx>, body: &str) -> Reply {
    let req: ScanReq = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let targets = match req.kind.as_str() {
        "quick" => engine::quick_targets(ctx.home.as_deref()),
        "full" => engine::full_targets(ctx.home.as_deref()),
        "custom" => {
            let raw = req.path.as_deref().unwrap_or("").trim();
            if raw.is_empty() {
                return error(400, "Choose a folder to scan.");
            }
            let p = store::absolute(&store::expand_tilde(raw));
            if !p.exists() {
                return error(400, format!("{} does not exist.", p.display()));
            }
            vec![p]
        }
        other => return error(400, format!("unknown scan kind `{other}`")),
    };
    if targets.is_empty() {
        return error(400, "There is nothing to scan here.");
    }
    // Hold the task slot while the scan starts so an update cannot slip in between.
    let busy = lock(&ctx.busy);
    if let Some(b) = *busy {
        return error(409, format!("Another task is running ({b})."));
    }
    match ctx.engine.start(ctx.scan_config(), &req.kind, targets) {
        Ok(id) => json_reply(200, &json!({ "id": id })),
        Err(engine::Busy) => error(409, "A scan is already running."),
    }
}

// ---- quarantine, reveal ----

#[derive(Deserialize)]
struct PathReq {
    path: String,
}

#[derive(Deserialize)]
struct IdReq {
    id: String,
}

/// `(kind, detail)` of a finding from the current scan or from history, matched by exact path.
fn known_finding(ctx: &Ctx, path: &str) -> Option<(String, String)> {
    if let Some(f) = ctx.engine.find_finding(path) {
        return Some((f.kind.to_string(), f.detail));
    }
    let f = ctx.store.find_finding(path)?;
    Some((
        f["kind"].as_str()?.to_string(),
        f["detail"].as_str().unwrap_or("").to_string(),
    ))
}

fn store_error(e: &anyhow::Error) -> Reply {
    let msg = format!("{e:#}");
    let code = if msg.contains("no such") {
        404
    } else if msg.contains("already exists") {
        409
    } else if msg.contains("invalid id") {
        400
    } else {
        500
    };
    error(code, msg)
}

/// Move a file that a scan flagged into quarantine. Anything else is refused.
fn quarantine(ctx: &Arc<Ctx>, body: &str) -> Reply {
    let req: PathReq = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let Some((kind, detail)) = known_finding(ctx, &req.path) else {
        return error(403, "That file is not in the scan results.");
    };
    if kind != "clamav" {
        return error(
            400,
            "Only files flagged by the malware scan can be quarantined.",
        );
    }
    let path = Path::new(&req.path);
    if !path.is_absolute() || path.starts_with(ctx.store.quarantine_dir()) {
        return error(400, "That file cannot be quarantined.");
    }
    if fs::symlink_metadata(path).is_err() {
        return error(404, "That file no longer exists.");
    }
    match ctx.store.quarantine(path, &detail) {
        Ok(item) => json_reply(200, &json!({ "id": item.id })),
        Err(e) => store_error(&e),
    }
}

fn quarantine_restore(ctx: &Arc<Ctx>, body: &str) -> Reply {
    let req: IdReq = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    match ctx.store.restore(&req.id) {
        Ok(_) => ok(),
        Err(e) => store_error(&e),
    }
}

fn quarantine_delete(ctx: &Arc<Ctx>, body: &str) -> Reply {
    let req: IdReq = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    match ctx.store.delete(&req.id) {
        Ok(_) => ok(),
        Err(e) => store_error(&e),
    }
}

/// Show a file from a scan in Finder. Anything else is refused.
fn reveal(ctx: &Arc<Ctx>, body: &str) -> Reply {
    let req: PathReq = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if known_finding(ctx, &req.path).is_none() {
        return error(403, "That file is not in the scan results.");
    }
    if fs::symlink_metadata(&req.path).is_err() {
        return error(404, "That file no longer exists.");
    }
    // A leading "./" keeps a relative path from being read as an option.
    let arg = if req.path.starts_with('/') {
        req.path.clone()
    } else {
        format!("./{}", req.path)
    };
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = Command::new("open");
        c.arg("-R").arg(&arg);
        c
    } else {
        let mut c = Command::new("xdg-open");
        c.arg(Path::new(&arg).parent().unwrap_or_else(|| Path::new(".")));
        c
    };
    match cmd.stdin(Stdio::null()).output() {
        Ok(o) if o.status.success() => ok(),
        Ok(_) => error(500, "Could not show the file."),
        Err(e) => error(500, format!("could not open the file manager: {e}")),
    }
}

/// Strip osascript's trailing newline and the directory's trailing slash (but keep a bare `/`).
fn picked_path(raw: &str) -> String {
    let p = raw.trim_end_matches(['\n', '\r']);
    match p.trim_end_matches('/') {
        "" if p.starts_with('/') => "/".to_string(),
        t => t.to_string(),
    }
}

/// Native macOS folder picker. Blocks until the user answers the dialog.
fn choose() -> Reply {
    if !cfg!(target_os = "macos") {
        return error(501, "The folder picker is only available on macOS.");
    }
    let out = Command::new("osascript")
        .args([
            "-e",
            r#"POSIX path of (choose folder with prompt "Choose a folder")"#,
        ])
        .stdin(Stdio::null())
        .output();
    let out = match out {
        Ok(o) => o,
        Err(e) => return error(500, format!("could not run osascript: {e}")),
    };
    if out.status.success() {
        let path = picked_path(&String::from_utf8_lossy(&out.stdout));
        return json_reply(200, &json!({ "path": path }));
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.code() == Some(1) && stderr.contains("-128") {
        return json_reply(200, &json!({ "cancelled": true }));
    }
    error(
        500,
        agent::last_line(&stderr).unwrap_or("The folder picker failed."),
    )
}

#[derive(Deserialize)]
struct UrlReq {
    url: String,
}

/// Only plain http(s) links are handed to the system.
fn web_url(u: &str) -> bool {
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"));
    rest.is_some_and(|r| !r.is_empty() && !u.chars().any(|c| c.is_whitespace() || c.is_control()))
        && u.len() <= 2048
}

fn open_url(body: &str) -> Reply {
    let req: UrlReq = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if !web_url(&req.url) {
        return error(400, "Only http and https links can be opened.");
    }
    match open_with_system(&req.url) {
        Ok(s) if s.success() => ok(),
        _ => error(500, "Could not open the link."),
    }
}

// ---- threat intel and the updater ----

fn status_name(s: Option<intel::Status>) -> Value {
    match s {
        Some(intel::Status::Verified) => json!("verified"),
        Some(intel::Status::Unverified) => json!("unverified"),
        None => Value::Null,
    }
}

fn intel_json(ctx: &Arc<Ctx>) -> Reply {
    let text = match fs::read_to_string(&ctx.intel) {
        Ok(t) => t,
        Err(e) => return error(500, format!("reading {}: {e}", ctx.intel.display())),
    };
    let (parsed, errs) = intel::parse(&text);
    if let Some(e) = errs.first() {
        return error(500, format!("threat list is invalid: {e}"));
    }
    let yara: Vec<Value> = parsed
        .yara
        .iter()
        .flat_map(|b| &b.rules)
        .map(|r| {
            json!({
                "name": r.name,
                "source": r.source,
                "added": r.added,
                "status": status_name(r.status),
            })
        })
        .collect();
    json_reply(
        200,
        &json!({
            "updated": updated_stamp(&text),
            "hashes": parsed.hashes,
            "packages": parsed.packages,
            "domains": parsed.domains,
            "yara": yara,
        }),
    )
}

/// Run the deterministic updater. `Ok` carries its summary line.
fn run_updater(ctx: &Ctx) -> Result<String, String> {
    let mut cmd = Command::new("uv");
    cmd.args([
        "run",
        "--project",
        "updater",
        "python",
        "-m",
        "vigil_updater",
        "run",
        "--intel",
    ])
    .arg(&ctx.intel)
    .current_dir(&ctx.root);
    if let Ok(exe) = std::env::current_exe() {
        cmd.env("VIGIL_BIN", exe); // the updater's validate gate uses this binary
    }
    let out =
        agent::run_capture(&mut cmd, TASK_LIMIT).map_err(|e| format!("could not run uv: {e}"))?;
    if out.timed_out {
        return Err("The update took too long and was stopped.".to_string());
    }
    // The updater prints its summary on stdout and logs (including errors) on stderr.
    let (first, second) = if out.ok {
        (&out.stdout, &out.stderr)
    } else {
        (&out.stderr, &out.stdout)
    };
    let line = agent::last_line(first).or_else(|| agent::last_line(second));
    if out.ok {
        Ok(line.unwrap_or("Done").to_string())
    } else {
        Err(line.unwrap_or("Update failed").to_string())
    }
}

fn update(ctx: &Arc<Ctx>) -> Reply {
    let _task = match Task::begin(ctx, "update") {
        Ok(t) => t,
        Err(r) => return r,
    };
    match run_updater(ctx) {
        Ok(summary) => json_reply(200, &json!({ "ok": true, "summary": summary })),
        Err(msg) => json_reply(500, &json!({ "ok": false, "summary": msg, "error": msg })),
    }
}

fn definitions_update(ctx: &Arc<Ctx>) -> Reply {
    let _task = match Task::begin(ctx, "definitions") {
        Ok(t) => t,
        Err(r) => return r,
    };
    let out = match agent::run_capture(&mut Command::new("freshclam"), TASK_LIMIT) {
        Ok(o) => o,
        Err(e) => {
            let msg = format!("could not run freshclam: {e}");
            return json_reply(200, &json!({ "ok": false, "output": msg, "error": msg }));
        }
    };
    let text = out.output();
    let tail: String = {
        let chars: Vec<char> = text.chars().collect();
        chars[chars.len().saturating_sub(4000)..].iter().collect()
    };
    lock(&ctx.cache).clear(); // the new database changes the version info
    if out.ok {
        json_reply(200, &json!({ "ok": true, "output": tail }))
    } else {
        let why = if out.timed_out {
            "freshclam took too long and was stopped.".to_string()
        } else {
            agent::last_line(&text)
                .unwrap_or("freshclam failed")
                .to_string()
        };
        json_reply(200, &json!({ "ok": false, "output": tail, "error": why }))
    }
}

// ---- the agent ----

fn agent_running(ctx: &Ctx, jobs: &[agent::JobInfo]) -> bool {
    ctx.running_task().is_some_and(|t| t != "definitions") || jobs.iter().any(|j| j.running)
}

fn agent_status(ctx: &Arc<Ctx>) -> Reply {
    let jobs = agent::read_jobs(ctx.home.as_deref());
    json_reply(
        200,
        &json!({
            "model": agent::scout_model(&jobs),
            "provider": agent::scout_provider(&jobs),
            "jobs": jobs.iter().map(agent::JobInfo::to_json).collect::<Vec<_>>(),
            "running": agent_running(ctx, &jobs),
            "activity": activity(ctx),
            "last_result": *lock(&ctx.agent_last),
        }),
    )
}

fn agent_commit(ctx: &Arc<Ctx>, commit: &str) -> Reply {
    if !agent::valid_commit(commit) {
        return error(400, "invalid commit");
    }
    let file = ctx.intel.file_name().map_or_else(
        || "vulnerabilities.md".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    match agent::commit_rows(&ctx.root, &file, commit) {
        Some(rows) => json_reply(200, &json!({ "commit": commit, "rows": rows })),
        None => error(404, "no such commit"),
    }
}

#[derive(Deserialize)]
struct RunReq {
    job: String,
}

fn agent_run(ctx: &Arc<Ctx>, body: &str) -> Reply {
    let req: RunReq = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let job: &'static str = match req.job.as_str() {
        "update" => "update",
        "scout" => "scout",
        other => return error(400, format!("unknown job `{other}`")),
    };
    let task = match Task::begin(ctx, job) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let ctx2 = Arc::clone(ctx);
    std::thread::spawn(move || {
        let _task = task; // released when the job ends
        let result = if job == "update" {
            run_updater(&ctx2)
        } else {
            agent::run_scout(ctx2.home.as_deref()).map_err(|e| format!("{e:#}"))
        };
        let (ok, summary) = match result {
            Ok(s) => (true, s),
            Err(s) => (false, s),
        };
        *lock(&ctx2.agent_last) =
            Some(json!({ "job": job, "ok": ok, "summary": summary, "at": store::now_iso() }));
        lock(&ctx2.cache).remove("activity");
    });
    ok()
}

#[derive(Deserialize)]
struct AskReq {
    question: String,
}

fn assistant(ctx: &Ctx, user: &str) -> Reply {
    let Some(key) = agent::api_key(ctx.home.as_deref()) else {
        return error(
            503,
            "No OpenRouter API key found. Set OPENROUTER_API_KEY or add it to ~/.hermes/.env.",
        );
    };
    let model = agent::scout_model(&agent::read_jobs(ctx.home.as_deref()));
    match agent::chat(&key, &model, agent::SYSTEM_PROMPT, user) {
        Ok(answer) => json_reply(200, &json!({ "answer": answer })),
        Err(e) => error(502, format!("{e:#}")),
    }
}

fn ask(ctx: &Arc<Ctx>, body: &str) -> Reply {
    let req: AskReq = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let q = req.question.trim();
    if q.is_empty() {
        return error(400, "Ask a question first.");
    }
    if q.chars().count() > 2000 {
        return error(400, "That question is too long.");
    }
    let text = fs::read_to_string(&ctx.intel).unwrap_or_default();
    let (parsed, _) = intel::parse(&text);
    let context = agent::context(
        &intel_counts(&parsed),
        updated_stamp(&text).as_deref(),
        ctx.store.last_scan().as_ref(),
    );
    assistant(ctx, &format!("Context:\n{context}\n\nQuestion: {q}"))
}

#[derive(Deserialize)]
struct ExplainReq {
    finding: Value,
}

fn explain(ctx: &Arc<Ctx>, body: &str) -> Reply {
    let req: ExplainReq = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if !req.finding.is_object() || req.finding["detail"].is_null() && req.finding["path"].is_null()
    {
        return error(400, "Send the finding to explain.");
    }
    assistant(ctx, &agent::explain_prompt(&req.finding))
}

// ---- settings ----

fn settings_json(ctx: &Ctx, s: &Settings) -> Value {
    json!({
        "realtime": s.realtime,
        "watched": s.watched,
        "exclusions": s.exclusions,
        "notifications": s.notifications,
        // Read-only: where the threat list lives.
        "intel_path": ctx.intel,
    })
}

#[derive(Deserialize)]
struct SettingsPatch {
    realtime: Option<bool>,
    watched: Option<Vec<String>>,
    exclusions: Option<Vec<String>>,
    notifications: Option<bool>,
}

/// Absolute, de-duplicated paths. `Err` names what is wrong.
fn clean_paths(list: &[String]) -> Result<Vec<String>, String> {
    if list.len() > 200 {
        return Err("Too many folders.".to_string());
    }
    let mut out: Vec<String> = Vec::new();
    for raw in list {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if t.len() > 4096 || t.contains('\0') {
            return Err("That path is not valid.".to_string());
        }
        let p = store::absolute(&store::expand_tilde(t))
            .display()
            .to_string();
        if !out.contains(&p) {
            out.push(p);
        }
    }
    Ok(out)
}

fn settings_update(ctx: &Arc<Ctx>, body: &str) -> Reply {
    let patch: SettingsPatch = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut s = ctx.settings();
    if let Some(v) = patch.realtime {
        s.realtime = v;
    }
    if let Some(v) = patch.notifications {
        s.notifications = v;
    }
    for (list, target) in [
        (patch.watched, &mut s.watched),
        (patch.exclusions, &mut s.exclusions),
    ] {
        if let Some(l) = list {
            match clean_paths(&l) {
                Ok(c) => *target = c,
                Err(e) => return error(400, e),
            }
        }
    }
    if let Err(e) = ctx.store.save_settings(&s) {
        return error(500, format!("could not save settings: {e:#}"));
    }
    ctx.apply_realtime();
    json_reply(200, &settings_json(ctx, &s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    #[test]
    fn host_guard() {
        assert!(host_ok(Some("127.0.0.1:7878"), 7878));
        assert!(host_ok(Some("localhost:7878"), 7878));
        assert!(host_ok(Some("LOCALHOST:7878"), 7878));
        assert!(!host_ok(Some("evil.example:7878"), 7878));
        assert!(!host_ok(Some("127.0.0.1:80"), 7878));
        assert!(!host_ok(Some("127.0.0.1"), 7878));
        assert!(!host_ok(None, 7878));
    }

    #[test]
    fn origin_guard() {
        assert!(origin_ok(None, 7878));
        assert!(origin_ok(Some("http://localhost:7878"), 7878));
        assert!(!origin_ok(Some("https://evil.example"), 7878));
        assert!(!origin_ok(Some("null"), 7878));
    }

    #[test]
    fn picked_path_is_clean() {
        assert_eq!(picked_path("/Users/x/Downloads/\n"), "/Users/x/Downloads");
        assert_eq!(picked_path("/Users/x/My Folder\n"), "/Users/x/My Folder");
        assert_eq!(picked_path("/\n"), "/");
    }

    #[test]
    fn csp_allows_only_own_scripts_plus_listed_hashes() {
        let plain = csp_with(&[]);
        assert!(plain.contains("script-src 'self';"), "{plain}");
        assert!(plain.contains("default-src 'none'") && plain.contains("connect-src 'self'"));
        assert!(!plain.contains("unsafe-eval"));
        let hashed = csp_with(&["'sha256-abc='".to_string()]);
        assert!(
            hashed.contains("script-src 'self' 'sha256-abc=';"),
            "{hashed}"
        );
        assert!(!hashed
            .split("script-src")
            .nth(1)
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .contains("unsafe-inline"));
    }

    #[test]
    fn only_web_urls_are_opened() {
        assert!(web_url("https://osv.dev/vulnerability/MAL-2026-1"));
        assert!(web_url("http://example.com/a?b=c"));
        assert!(!web_url("file:///etc/passwd"));
        assert!(!web_url("javascript:alert(1)"));
        assert!(!web_url("ftp://example.com"));
        assert!(!web_url("https://"));
        assert!(!web_url("https://a.com/ b"));
        assert!(!web_url("-a Calculator"));
        assert!(!web_url(""));
    }

    #[test]
    fn clamav_version_line_parses() {
        let (v, d) = parse_clam_version("ClamAV 1.5.5/28200/Thu Dec  3 11:26:44 2026\n");
        assert_eq!(v.as_deref(), Some("1.5.5"));
        assert_eq!(d.as_deref(), Some("2026-12-03T11:26:44Z"));
        let (v, d) = parse_clam_version("ClamAV 1.4.2");
        assert_eq!((v.as_deref(), d), (Some("1.4.2"), None));
        assert_eq!(parse_clam_version(""), (None, None));
    }

    #[test]
    fn settings_paths_are_cleaned() {
        let home = store::home().unwrap().display().to_string();
        assert_eq!(
            clean_paths(&[
                "~/Downloads".into(),
                " ".into(),
                "~/Downloads".into(),
                "/tmp/x".into()
            ])
            .unwrap(),
            [format!("{home}/Downloads"), "/tmp/x".to_string()]
        );
        assert!(clean_paths(&["a\0b".into()]).is_err());
        assert!(clean_paths(&vec!["/x".to_string(); 201]).is_err());
    }

    // ---- through a real server on a free port ----

    struct Server {
        port: u16,
        ctx: Arc<Ctx>,
        tmp: tempfile::TempDir,
    }

    fn sha_hex(b: &[u8]) -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    }

    fn start() -> Server {
        let tmp = tempfile::tempdir().unwrap();
        let intel = tmp.path().join("vulnerabilities.md");
        fs::write(
            &intel,
            format!(
                "<!-- vigil:schema=1 -->\n<!-- vigil:updated=2026-12-03T14:00:31Z -->\n## Hashes\n\
| sha256 | name | source | added | status |\n|---|---|---|---|---|\n\
| {} | Test.Bad | https://example.com/t | 2026-12-02 | verified |\n",
                sha_hex(b"bad bytes")
            ),
        )
        .unwrap();
        let bound = bind_with(&intel, 0, tmp.path().join("state"), false, false).unwrap();
        let (port, ctx) = (bound.port(), Arc::clone(&bound.ctx));
        std::thread::spawn(move || bound.run());
        Server { port, ctx, tmp }
    }

    /// One HTTP/1.0 request; returns (status, headers, body).
    fn http(
        s: &Server,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut conn = std::net::TcpStream::connect(("127.0.0.1", s.port)).unwrap();
        let mut req = format!("{method} {path} HTTP/1.0\r\nHost: 127.0.0.1:{}\r\n", s.port);
        for (k, v) in extra {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(b) = body {
            req.push_str(&format!("Content-Length: {}\r\n\r\n{b}", b.len()));
        } else {
            req.push_str("\r\n");
        }
        conn.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        conn.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, head.to_string(), body.to_string())
    }

    fn get(s: &Server, path: &str) -> (u16, Value) {
        let (c, _, b) = http(s, "GET", path, &[], None);
        (c, serde_json::from_str(&b).unwrap_or(Value::Null))
    }

    fn post(s: &Server, path: &str, body: &str) -> (u16, Value) {
        let (c, _, b) = http(
            s,
            "POST",
            path,
            &[("Content-Type", "application/json")],
            Some(body),
        );
        (c, serde_json::from_str(&b).unwrap_or(Value::Null))
    }

    #[test]
    fn guards_apply_to_every_route() {
        let s = start();
        let port = s.port;
        let raw = |host: &str| {
            let mut conn = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(conn, "GET /api/status HTTP/1.0\r\nHost: {host}\r\n\r\n").unwrap();
            let mut out = String::new();
            conn.read_to_string(&mut out).unwrap();
            out
        };
        assert!(raw(&format!("127.0.0.1:{port}")).starts_with("HTTP/1.0 200"));
        assert!(raw(&format!("localhost:{port}")).starts_with("HTTP/1.0 200"));
        assert!(raw("127.0.0.1:7878").starts_with("HTTP/1.0 403"));
        // Assets and the page obey the host check too.
        let mut conn = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(conn, "GET /app.js HTTP/1.0\r\nHost: evil.example\r\n\r\n").unwrap();
        let mut out = String::new();
        conn.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.0 403"), "{out}");

        // POSTs need JSON and our own origin.
        let (c, _, _) = http(&s, "POST", "/api/scan/cancel", &[], Some("{}"));
        assert_eq!(c, 415);
        let (c, _, _) = http(
            &s,
            "POST",
            "/api/scan/cancel",
            &[("Content-Type", "text/plain")],
            Some("{}"),
        );
        assert_eq!(c, 415);
        let (c, _, _) = http(
            &s,
            "POST",
            "/api/settings",
            &[
                ("Content-Type", "application/json"),
                ("Origin", "https://evil.example"),
            ],
            Some("{}"),
        );
        assert_eq!(c, 403);
        let own = format!("http://127.0.0.1:{port}");
        let (c, _, _) = http(
            &s,
            "POST",
            "/api/scan/cancel",
            &[
                ("Content-Type", "application/json; charset=utf-8"),
                ("Origin", own.as_str()),
            ],
            Some("{}"),
        );
        assert_eq!(c, 200);
        assert_eq!(post(&s, "/api/nope", "{}").0, 404);
        assert_eq!(get(&s, "/api/nope").0, 404);
    }

    #[test]
    fn serves_embedded_files_with_types_and_csp() {
        let s = start();
        let (c, head, body) = http(&s, "GET", "/", &[], None);
        assert_eq!(c, 200);
        assert!(head
            .to_ascii_lowercase()
            .contains("content-type: text/html"));
        assert!(head.contains("script-src 'self'"));
        assert!(!body.is_empty());
        let (c, head, _) = http(&s, "GET", "/app.css", &[], None);
        assert_eq!(c, 200);
        assert!(head.to_ascii_lowercase().contains("content-type: text/css"));
        let (c, head, body) = http(&s, "GET", "/assets/shield.png", &[], None);
        assert_eq!(c, 200);
        assert!(head
            .to_ascii_lowercase()
            .contains("content-type: image/png"));
        assert!(body.len() > 100);
        assert_eq!(http(&s, "GET", "/assets/../Cargo.toml", &[], None).0, 404);
        assert_eq!(http(&s, "GET", "/Cargo.toml", &[], None).0, 404);
    }

    #[test]
    fn settings_round_trip_and_validation() {
        let s = start();
        let (c, v) = get(&s, "/api/settings");
        assert_eq!(c, 200);
        assert_eq!(v["realtime"], true);
        assert_eq!(v["notifications"], true);
        assert_eq!(v["exclusions"], json!([]));
        assert!(v["intel_path"]
            .as_str()
            .unwrap()
            .ends_with("vulnerabilities.md"));
        let w = s.tmp.path().join("watch").display().to_string();
        let (c, v) = post(
            &s,
            "/api/settings",
            &format!(r#"{{"watched":["{w}","{w}"],"exclusions":["/tmp/skip"],"realtime":false}}"#),
        );
        assert_eq!(c, 200);
        assert_eq!(v["watched"], json!([w]));
        assert_eq!(v["realtime"], false);
        assert_eq!(v["notifications"], true, "unspecified fields are kept");
        let (_, v) = get(&s, "/api/settings");
        assert_eq!(v["exclusions"], json!(["/tmp/skip"]));
        assert_eq!(post(&s, "/api/settings", r#"{"watched":"nope"}"#).0, 400);
        assert_eq!(post(&s, "/api/settings", "not json").0, 400);
    }

    fn wait_for_scan(s: &Server) -> Value {
        for _ in 0..200 {
            let (_, v) = get(s, "/api/scan/progress");
            if !matches!(v["state"].as_str(), Some("counting" | "scanning")) {
                return v;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("scan did not finish");
    }

    #[test]
    fn scan_quarantine_restore_delete_over_http() {
        let s = start();
        let dir = s.tmp.path().join("target");
        fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("bad: name.bin");
        fs::write(&bad, b"bad bytes").unwrap();
        fs::write(dir.join("ok.txt"), b"fine").unwrap();
        let bad_s = bad.display().to_string();
        let target = dir.display().to_string();

        // Request validation.
        assert_eq!(post(&s, "/api/scan", r#"{"kind":"weird"}"#).0, 400);
        assert_eq!(post(&s, "/api/scan", r#"{"kind":"custom"}"#).0, 400);
        assert_eq!(
            post(
                &s,
                "/api/scan",
                r#"{"kind":"custom","path":"/nonexistent/x"}"#
            )
            .0,
            400
        );

        // Nothing is allowed before a scan has found it.
        assert_eq!(
            post(&s, "/api/quarantine", &json!({"path": bad_s}).to_string()).0,
            403
        );
        assert!(bad.exists());

        let (c, v) = post(
            &s,
            "/api/scan",
            &json!({"kind":"custom","path":target}).to_string(),
        );
        assert_eq!(c, 200, "{v}");
        let id = v["id"].as_str().unwrap().to_string();
        let done = wait_for_scan(&s);
        assert_eq!(done["id"], id);
        assert_eq!(done["state"], "done");
        assert_eq!(done["files_scanned"], 2);
        assert_eq!(done["threats"], 1);
        assert_eq!(done["findings"][0]["path"], bad_s);

        // History has it, with findings in the detail record.
        let (_, hist) = get(&s, "/api/history");
        assert_eq!(hist[0]["id"], id);
        assert_eq!(hist[0]["threats"], 1);
        assert_eq!(hist[0]["files"], 2);
        let (c, rec) = get(&s, &format!("/api/history/{id}"));
        assert_eq!(c, 200);
        assert_eq!(rec["findings"][0]["detail"], done["findings"][0]["detail"]);
        assert_eq!(get(&s, "/api/history/..%2F..%2Fsettings").0, 404);

        // Only the flagged path can be quarantined: not a sibling, not a lookalike.
        for other in [
            dir.join("ok.txt").display().to_string(),
            "/etc/hosts".to_string(),
            format!("{bad_s}/"),
        ] {
            assert_eq!(
                post(&s, "/api/quarantine", &json!({"path": other}).to_string()).0,
                403,
                "{other}"
            );
        }
        let (c, v) = post(&s, "/api/quarantine", &json!({"path": bad_s}).to_string());
        assert_eq!(c, 200, "{v}");
        let qid = v["id"].as_str().unwrap().to_string();
        assert!(!bad.exists());
        let (_, list) = get(&s, "/api/quarantine");
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["id"], qid);
        assert_eq!(list[0]["name"], "bad: name.bin");
        assert_eq!(list[0]["original_path"], bad_s);
        assert_eq!(list[0]["size"], 9);
        assert!(list[0]["threat"].as_str().unwrap().contains("Test.Bad"));
        assert_eq!(get(&s, "/api/status").1["quarantine_count"], 1);

        // Restore, quarantine again, delete.
        assert_eq!(
            post(
                &s,
                "/api/quarantine/restore",
                &json!({"id": qid}).to_string()
            )
            .0,
            200
        );
        assert_eq!(fs::read(&bad).unwrap(), b"bad bytes");
        assert_eq!(
            post(
                &s,
                "/api/quarantine/restore",
                &json!({"id": qid}).to_string()
            )
            .0,
            404
        );
        let (c, v) = post(&s, "/api/quarantine", &json!({"path": bad_s}).to_string());
        assert_eq!(c, 200);
        let qid2 = v["id"].as_str().unwrap().to_string();
        assert_eq!(
            post(
                &s,
                "/api/quarantine/delete",
                &json!({"id": qid2}).to_string()
            )
            .0,
            200
        );
        assert!(get(&s, "/api/quarantine").1.as_array().unwrap().is_empty());
        assert_eq!(
            post(&s, "/api/quarantine/delete", r#"{"id":"../x"}"#).0,
            400
        );
        assert_eq!(
            post(&s, "/api/quarantine/delete", r#"{"id":"nope"}"#).0,
            404
        );
        assert!(!bad.exists());

        // A quarantined file whose finding is gone from disk cannot be quarantined again.
        assert_eq!(
            post(&s, "/api/quarantine", &json!({"path": bad_s}).to_string()).0,
            404
        );
    }

    #[test]
    fn reveal_and_quarantine_refuse_paths_that_were_not_found_by_a_scan() {
        let s = start();
        assert_eq!(post(&s, "/api/reveal", r#"{"path":"/etc/passwd"}"#).0, 403);
        assert_eq!(post(&s, "/api/reveal", "{}").0, 400);
        assert_eq!(
            post(&s, "/api/quarantine", r#"{"path":"/etc/passwd"}"#).0,
            403
        );
        // A finding that only exists in history is still known (quarantine works across restarts).
        s.ctx
            .store
            .save_record(
                "20260101000000-abcdef",
                &json!({"id":"20260101000000-abcdef","kind":"quick","state":"done","findings":[
                    {"kind":"package","severity":"MALICIOUS","path":"/tmp/lock.json","detail":"d","source":null},
                    {"kind":"clamav","severity":"MALICIOUS","path":"/tmp/gone.bin","detail":"Sig","source":null}]}),
            )
            .unwrap();
        assert_eq!(
            known_finding(&s.ctx, "/tmp/gone.bin"),
            Some(("clamav".into(), "Sig".into()))
        );
        // Lockfiles and other non-file findings can never be quarantined.
        assert_eq!(
            post(&s, "/api/quarantine", r#"{"path":"/tmp/lock.json"}"#).0,
            400
        );
        assert_eq!(
            post(&s, "/api/quarantine", r#"{"path":"/tmp/gone.bin"}"#).0,
            404
        );
    }

    #[test]
    fn status_intel_and_agent_shapes() {
        let s = start();
        let (c, v) = get(&s, "/api/status");
        assert_eq!(c, 200);
        for k in [
            "protected",
            "realtime",
            "clamscan",
            "clamav_db",
            "intel",
            "quarantine_count",
            "agent",
        ] {
            assert!(v.get(k).is_some(), "status lacks {k}: {v}");
        }
        assert_eq!(v["intel"]["counts"]["hashes"], 1);
        assert_eq!(v["intel"]["updated"], "2026-12-03T14:00:31Z");
        assert!(v["intel"]["path"]
            .as_str()
            .unwrap()
            .ends_with("vulnerabilities.md"));
        assert!(v["last_scan"].is_null());
        assert_eq!(v["realtime"], false, "autostart is off in tests");
        assert_eq!(v["protected"], false);
        assert!(v["agent"]["next_runs"].is_array());

        let (c, v) = get(&s, "/api/intel");
        assert_eq!(c, 200);
        assert_eq!(v["updated"], "2026-12-03T14:00:31Z");
        assert_eq!(v["hashes"][0]["name"], "Test.Bad");
        assert_eq!(v["hashes"][0]["status"], "verified");
        assert_eq!(v["packages"], json!([]));
        assert_eq!(v["yara"], json!([]));

        let (c, v) = get(&s, "/api/agent");
        assert_eq!(c, 200);
        assert!(v["model"].as_str().is_some_and(|m| !m.is_empty()));
        assert!(v["jobs"].is_array() && v["activity"].is_array());
        assert!(v["running"].as_bool().is_some());
        assert_eq!(get(&s, "/api/agent/activity/zzzz").0, 400);
        assert_eq!(get(&s, "/api/agent/activity/--output=x").0, 400);
        assert_eq!(post(&s, "/api/agent/run", r#"{"job":"rm -rf"}"#).0, 400);
        assert_eq!(post(&s, "/api/agent/ask", r#"{"question":"  "}"#).0, 400);
        assert_eq!(post(&s, "/api/explain", r#"{"finding":"x"}"#).0, 400);
        assert_eq!(
            post(&s, "/api/open-url", r#"{"url":"file:///etc/passwd"}"#).0,
            400
        );
    }

    #[test]
    fn tasks_exclude_each_other() {
        let s = start();
        let first = Task::begin(&s.ctx, "update").ok().unwrap();
        let (c, v) = post(&s, "/api/update", "{}");
        assert_eq!(c, 409, "{v}");
        assert_eq!(v["ok"], false);
        assert_eq!(post(&s, "/api/scan", r#"{"kind":"quick"}"#).0, 409);
        assert_eq!(post(&s, "/api/definitions/update", "{}").0, 409);
        drop(first);
        assert!(Task::begin(&s.ctx, "scout").is_ok());
    }
}
