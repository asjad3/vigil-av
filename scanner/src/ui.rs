//! `vigil ui` (and the server behind `vigil app`): a tiny local web UI. Binds 127.0.0.1 only, serves one embedded page and a
//! small JSON API (status, scan, update, choose, reveal) that reuses the scan pipeline in-process.
use crate::{clamav, intel, report, scan};
use anyhow::{anyhow, Context, Result};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use tiny_http::{Header, Method, Request, Response, Server};

const INDEX: &str = include_str!("../ui/index.html");
const MAX_BODY: u64 = 64 * 1024;
/// The page is self-contained: inline CSS/JS, same-origin fetches, nothing else.
const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; \
                   connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

struct Ctx {
    /// Canonical path of the intel file.
    intel: PathBuf,
    /// Repo root: the intel file's parent (where the updater project lives).
    root: PathBuf,
    port: u16,
    /// Scans and updates share `.vigil/` and the intel file, so they run one at a time.
    busy: Mutex<()>,
    /// Paths reported by the most recent scan: the only files `/api/reveal` will open.
    last: Mutex<HashSet<String>>,
}

struct Reply {
    code: u16,
    ctype: &'static str,
    body: String,
}

fn json_reply(code: u16, v: &Value) -> Reply {
    Reply {
        code,
        ctype: "application/json",
        body: v.to_string(),
    }
}

fn error(code: u16, msg: impl std::fmt::Display) -> Reply {
    json_reply(code, &json!({ "error": msg.to_string() }))
}

/// A UI server that is bound to 127.0.0.1 but not yet answering requests.
pub struct Bound {
    server: Server,
    ctx: Arc<Ctx>,
}

/// Bind 127.0.0.1:`port` (0 picks a free port). The Host/Origin guard uses the port actually bound.
pub fn bind(intel_path: &Path, port: u16) -> Result<Bound> {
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
        busy: Mutex::new(()),
        last: Mutex::new(HashSet::new()),
    });
    Ok(Bound { server, ctx })
}

impl Bound {
    pub fn port(&self) -> u16 {
        self.ctx.port
    }

    /// Answer requests until the process exits.
    pub fn run(self) {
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

fn open_browser(url: &str) {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let _ = Command::new(opener)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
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

fn handle(ctx: &Ctx, mut req: Request) {
    let reply = route(ctx, &mut req);
    let mut resp = Response::from_string(reply.body).with_status_code(reply.code);
    for (k, v) in [
        ("Content-Type", reply.ctype),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Security-Policy", CSP),
    ] {
        if let Ok(h) = Header::from_bytes(k, v) {
            resp.add_header(h);
        }
    }
    let _ = req.respond(resp);
}

fn route(ctx: &Ctx, req: &mut Request) -> Reply {
    if !host_ok(header(req, "Host").as_deref(), ctx.port) {
        return error(403, "forbidden host");
    }
    let method = req.method().clone();
    let url = req.url().to_string();
    let path = url.split('?').next().unwrap_or("");
    match (&method, path) {
        (Method::Get, "/") => Reply {
            code: 200,
            ctype: "text/html; charset=utf-8",
            body: INDEX.to_string(),
        },
        (Method::Get, "/api/status") => status(ctx),
        (Method::Post, "/api/scan" | "/api/update" | "/api/choose" | "/api/reveal") => {
            // A cross-site page can send a simple request; it cannot send JSON without a preflight.
            if !origin_ok(header(req, "Origin").as_deref(), ctx.port) {
                return error(403, "forbidden origin");
            }
            let json_body = header(req, "Content-Type")
                .is_some_and(|c| c.to_ascii_lowercase().starts_with("application/json"));
            if !json_body {
                return error(415, "expected application/json");
            }
            match path {
                "/api/update" => return update(ctx),
                "/api/choose" => return choose(),
                _ => {}
            }
            let mut body = String::new();
            if let Err(e) = req.as_reader().take(MAX_BODY).read_to_string(&mut body) {
                return error(400, format!("unreadable body: {e}"));
            }
            if path == "/api/reveal" {
                reveal(ctx, &body)
            } else {
                scan(ctx, &body)
            }
        }
        _ => error(404, "not found"),
    }
}

fn status(ctx: &Ctx) -> Reply {
    let text = match fs::read_to_string(&ctx.intel) {
        Ok(t) => t,
        Err(e) => return error(500, format!("reading {}: {e}", ctx.intel.display())),
    };
    let (parsed, errs) = intel::parse(&text);
    if let Some(e) = errs.first() {
        return error(500, format!("threat list is invalid: {e}"));
    }
    let updated = Regex::new(r"<!--\s*vigil:updated=(\S+?)\s*-->")
        .ok()
        .and_then(|re| re.captures(&text).map(|c| c[1].to_string()));
    json_reply(
        200,
        &json!({
            "updated": updated,
            "counts": {
                "hashes": parsed.hashes.len(),
                "packages": parsed.packages.len(),
                "domains": parsed.domains.len(),
                "yara": parsed.yara.iter().map(|b| b.rules.len()).sum::<usize>(),
            },
            "clamscan": clamav::find_clamscan().is_some(),
            "clamav_db": clamav::default_db(None).is_some(),
        }),
    )
}

#[derive(Deserialize)]
struct ScanReq {
    path: String,
    #[serde(default = "yes")]
    clamav: bool,
}

fn yes() -> bool {
    true
}

/// `~` and `~/x` expand to `$HOME`; everything else is taken literally.
fn expand_tilde(p: &str) -> PathBuf {
    let p = p.trim();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    match (p, home) {
        ("~", Some(h)) => h,
        (_, Some(h)) if p.starts_with("~/") => h.join(&p[2..]),
        _ => PathBuf::from(p),
    }
}

fn scan(ctx: &Ctx, body: &str) -> Reply {
    let req: ScanReq = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => return error(400, format!("bad request: {e}")),
    };
    if req.path.trim().is_empty() {
        return error(400, "Enter a folder to scan.");
    }
    let path = expand_tilde(&req.path);
    if !path.exists() {
        return error(400, format!("{} does not exist.", path.display()));
    }
    let _guard = ctx.busy.lock().unwrap_or_else(PoisonError::into_inner);
    let parsed = match crate::load_intel(&ctx.intel) {
        Ok(Ok(i)) => i,
        Ok(Err(errs)) => return error(500, format!("threat list is invalid: {}", errs[0])),
        Err(e) => return error(500, format!("{e:#}")),
    };
    let job = scan::Job {
        path: &path,
        intel_path: &ctx.intel,
        out_dir: &ctx.root.join(".vigil"),
        use_clamav: req.clamav,
        clamav_db: None,
    };
    match scan::run(&parsed, &job) {
        Ok(o) => {
            *ctx.last.lock().unwrap_or_else(PoisonError::into_inner) =
                o.findings.iter().map(|f| f.path.clone()).collect();
            Reply {
                code: 200,
                ctype: "application/json",
                body: report::render_json(&o.findings, &o.warnings),
            }
        }
        Err(e) => error(500, format!("{e:#}")),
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
            r#"POSIX path of (choose folder with prompt "Choose a folder to scan")"#,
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
        last_line(&stderr).unwrap_or("The folder picker failed."),
    )
}

#[derive(Deserialize)]
struct RevealReq {
    path: String,
}

/// Show a file from the latest scan in Finder. Anything else is refused.
fn reveal(ctx: &Ctx, body: &str) -> Reply {
    let req: RevealReq = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => return error(400, format!("bad request: {e}")),
    };
    let allowed = ctx
        .last
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&req.path);
    if !allowed {
        return error(403, "That file is not in the latest scan results.");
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
        Ok(o) if o.status.success() => json_reply(200, &json!({ "ok": true })),
        Ok(_) => error(500, "Could not show the file."),
        Err(e) => error(500, format!("could not open the file manager: {e}")),
    }
}

fn last_line(s: &str) -> Option<&str> {
    s.lines().map(str::trim).rfind(|l| !l.is_empty())
}

fn update(ctx: &Ctx) -> Reply {
    let _guard = ctx.busy.lock().unwrap_or_else(PoisonError::into_inner);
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
    .current_dir(&ctx.root)
    .stdin(Stdio::null());
    if let Ok(exe) = std::env::current_exe() {
        cmd.env("VIGIL_BIN", exe); // the updater's validate gate uses this binary
    }
    let out = match cmd.output() {
        Ok(o) => o,
        Err(e) => return error(500, format!("could not run uv: {e}")),
    };
    // The updater prints its summary on stdout and logs (including errors) on stderr.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let (first, second) = if out.status.success() {
        (&stdout, &stderr)
    } else {
        (&stderr, &stdout)
    };
    let line = last_line(first).or_else(|| last_line(second));
    if out.status.success() {
        json_reply(200, &json!({ "message": line.unwrap_or("Done") }))
    } else {
        error(500, line.unwrap_or("Update failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn tilde_expansion() {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap());
        assert_eq!(expand_tilde("~"), home);
        assert_eq!(expand_tilde(" ~/Projects "), home.join("Projects"));
        assert_eq!(expand_tilde("/tmp/x"), PathBuf::from("/tmp/x"));
        assert_eq!(expand_tilde("~other/x"), PathBuf::from("~other/x"));
    }

    #[test]
    fn picked_path_is_clean() {
        assert_eq!(picked_path("/Users/x/Downloads/\n"), "/Users/x/Downloads");
        assert_eq!(picked_path("/Users/x/My Folder\n"), "/Users/x/My Folder");
        assert_eq!(picked_path("/\n"), "/");
    }

    /// One raw HTTP/1.0 request against a server bound to a free port.
    fn raw_get(port: u16, host: &str) -> String {
        use std::io::Write;
        let mut conn = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(conn, "GET / HTTP/1.0\r\nHost: {host}\r\n\r\n").unwrap();
        let mut out = String::new();
        conn.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn bound_free_port_guards_its_own_port() {
        let dir = tempfile::tempdir().unwrap();
        let intel = dir.path().join("vulnerabilities.md");
        fs::write(&intel, "").unwrap();
        let bound = bind(&intel, 0).unwrap();
        let port = bound.port();
        assert_ne!(port, 0);
        std::thread::spawn(move || bound.run());
        assert!(raw_get(port, &format!("127.0.0.1:{port}")).starts_with("HTTP/1.0 200"));
        assert!(raw_get(port, &format!("localhost:{port}")).starts_with("HTTP/1.0 200"));
        assert!(raw_get(port, "127.0.0.1:7878").starts_with("HTTP/1.0 403"));
    }

    fn test_ctx() -> Ctx {
        Ctx {
            intel: PathBuf::from("vulnerabilities.md"),
            root: PathBuf::from("."),
            port: 7878,
            busy: Mutex::new(()),
            last: Mutex::new(HashSet::from(["/tmp/found.txt".to_string()])),
        }
    }

    #[test]
    fn reveal_only_allows_latest_findings() {
        let ctx = test_ctx();
        assert_eq!(reveal(&ctx, r#"{"path":"/etc/passwd"}"#).code, 403);
        assert_eq!(reveal(&ctx, r#"{"path":"/tmp/found.txt/"}"#).code, 403);
        assert_eq!(reveal(&ctx, "{}").code, 400);
        ctx.last.lock().unwrap().clear();
        assert_eq!(reveal(&ctx, r#"{"path":"/tmp/found.txt"}"#).code, 403);
    }

    #[test]
    fn last_output_line() {
        assert_eq!(last_line("a\n\nb  \n\n"), Some("b"));
        assert_eq!(last_line(" \n"), None);
    }
}
