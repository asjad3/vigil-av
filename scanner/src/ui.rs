//! `vigil ui`: a tiny local web UI. Binds 127.0.0.1 only, serves one embedded page and a
//! three-endpoint JSON API that reuses the scan pipeline in-process.
use crate::{clamav, intel, report, scan};
use anyhow::{anyhow, Context, Result};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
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

pub fn serve(intel_path: &Path, port: u16, open: bool) -> Result<()> {
    let intel = fs::canonicalize(intel_path)
        .with_context(|| format!("reading {}", intel_path.display()))?;
    let root = intel
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let server = Server::http(("127.0.0.1", port))
        .map_err(|e| anyhow!("cannot listen on 127.0.0.1:{port}: {e}"))?;
    let port = server.server_addr().to_ip().map_or(port, |a| a.port());
    let url = format!("http://127.0.0.1:{port}");
    println!("Vigil is running at {url} (Ctrl-C to stop)");
    if open {
        open_browser(&url);
    }
    let ctx = Arc::new(Ctx {
        intel,
        root,
        port,
        busy: Mutex::new(()),
    });
    for req in server.incoming_requests() {
        let ctx = Arc::clone(&ctx);
        std::thread::spawn(move || handle(&ctx, req));
    }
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
        (Method::Post, "/api/scan" | "/api/update") => {
            // A cross-site page can send a simple request; it cannot send JSON without a preflight.
            if !origin_ok(header(req, "Origin").as_deref(), ctx.port) {
                return error(403, "forbidden origin");
            }
            let json_body = header(req, "Content-Type")
                .is_some_and(|c| c.to_ascii_lowercase().starts_with("application/json"));
            if !json_body {
                return error(415, "expected application/json");
            }
            if path == "/api/update" {
                return update(ctx);
            }
            let mut body = String::new();
            if let Err(e) = req.as_reader().take(MAX_BODY).read_to_string(&mut body) {
                return error(400, format!("unreadable body: {e}"));
            }
            scan(ctx, &body)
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
        Ok(o) => Reply {
            code: 200,
            ctype: "application/json",
            body: report::render_json(&o.findings, &o.warnings),
        },
        Err(e) => error(500, format!("{e:#}")),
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
    fn last_output_line() {
        assert_eq!(last_line("a\n\nb  \n\n"), Some("b"));
        assert_eq!(last_line(" \n"), None);
    }
}
