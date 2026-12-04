//! The web UI, embedded in the binary: `ui/index.html`, `ui/app.css`, `ui/app.js` and
//! everything under `ui/assets/`. Only embedded files with a known type are served.
use include_dir::{include_dir, Dir};
use regex::Regex;
use sha2::{Digest, Sha256};

static UI: Dir<'static> = include_dir!("$CARGO_MANIFEST_DIR/ui");

pub struct Asset {
    pub ctype: &'static str,
    pub body: &'static [u8],
}

fn content_type(name: &str) -> Option<&'static str> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    Some(match ext.as_str() {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => return None,
    })
}

/// `%20` and friends; `None` for malformed escapes or non-UTF-8 results.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// CSP source expressions (`'sha256-...'`) for every inline `<script>` in `html`, so the page may
/// keep a small bootstrap script without opening scripts up to `'unsafe-inline'`.
pub fn inline_script_hashes(html: &str) -> Vec<String> {
    let Ok(re) = Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script>") else {
        return Vec::new();
    };
    re.captures_iter(html)
        .filter(|c| !c[1].to_ascii_lowercase().contains("src"))
        .map(|c| format!("'sha256-{}'", base64(&Sha256::digest(c[2].as_bytes()))))
        .collect()
}

/// Hashes for the embedded index page.
pub fn index_script_hashes() -> Vec<String> {
    get("/")
        .map(|a| inline_script_hashes(&String::from_utf8_lossy(a.body)))
        .unwrap_or_default()
}

/// The embedded file for a URL path (`/` is the index page).
pub fn get(url_path: &str) -> Option<Asset> {
    let decoded = percent_decode(url_path)?;
    let rel = match decoded.strip_prefix('/')? {
        "" => "index.html",
        r => r,
    };
    // Plain relative names only: no empty, dot or dot-dot segments, no backslashes or NULs.
    if rel
        .split('/')
        .any(|seg| seg.is_empty() || seg.starts_with('.') || seg.contains(['\\', '\0']))
    {
        return None;
    }
    let ctype = content_type(rel)?;
    UI.get_file(rel).map(|f| Asset {
        ctype,
        body: f.contents(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_index_css_js_and_assets_with_the_right_types() {
        let index = get("/").unwrap();
        assert_eq!(index.ctype, "text/html; charset=utf-8");
        assert!(!index.body.is_empty());
        assert_eq!(get("/index.html").unwrap().body, index.body);
        assert_eq!(get("/app.css").unwrap().ctype, "text/css; charset=utf-8");
        assert_eq!(
            get("/app.js").unwrap().ctype,
            "text/javascript; charset=utf-8"
        );
        let shield = get("/assets/shield.png").unwrap();
        assert_eq!(shield.ctype, "image/png");
        assert_eq!(&shield.body[1..4], b"PNG");
    }

    #[test]
    fn motion_module_and_vendored_three_are_served_and_their_imports_resolve() {
        for p in [
            "/assets/motion.js",
            "/assets/vendor/three.module.min.js",
            "/assets/vendor/RoomEnvironment.js",
        ] {
            let a = get(p).unwrap_or_else(|| panic!("{p} should be served"));
            assert_eq!(a.ctype, "text/javascript; charset=utf-8", "{p}");
            assert!(!a.body.is_empty(), "{p}");
        }
        // The page's CSP forbids import maps (inline), so every module import must be a relative
        // path to an embedded file; no bare `from 'three'` may remain.
        let re = Regex::new(r#"from\s*['"]([^'"]+)['"]"#).unwrap();
        for (file, base) in [
            ("/assets/motion.js", "/assets/"),
            ("/assets/vendor/RoomEnvironment.js", "/assets/vendor/"),
        ] {
            let src = String::from_utf8_lossy(get(file).unwrap().body).into_owned();
            let mut n = 0;
            for c in re.captures_iter(&src) {
                let spec = &c[1];
                assert!(spec.starts_with("./"), "{file}: bare import {spec}");
                let url = format!("{base}{}", spec.trim_start_matches("./"));
                assert!(get(&url).is_some(), "{file} imports {spec}, which is not embedded");
                n += 1;
            }
            assert!(n > 0, "{file} should import something");
        }
        // Loaded by index.html as an external module (allowed by script-src 'self'), not inline.
        let index = String::from_utf8_lossy(get("/").unwrap().body).into_owned();
        assert!(index.contains(r#"<script type="module" src="/assets/motion.js"></script>"#));
        assert_eq!(index_script_hashes().len(), 1, "only the existing inline bootstrap is hashed");
    }

    #[test]
    fn everything_else_is_refused() {
        for p in [
            "/Cargo.toml",
            "/../Cargo.toml",
            "/assets/../../Cargo.toml",
            "/%2e%2e/Cargo.toml",
            "/assets/%2e%2e/%2e%2e/Cargo.toml",
            "/assets/",
            "/assets",
            "//app.css",
            "/.DS_Store",
            "/assets/.hidden.png",
            "/assets/nope.png",
            "/assets\\shield.png",
            "/%zz",
            "/app.rs",
        ] {
            assert!(get(p).is_none(), "{p} should not be served");
        }
    }

    #[test]
    fn content_types_by_extension() {
        assert_eq!(content_type("a.SVG"), Some("image/svg+xml"));
        assert_eq!(content_type("a.json"), Some("application/json"));
        assert_eq!(content_type("a.swift"), None);
        assert_eq!(content_type("noext"), None);
    }

    #[test]
    fn inline_scripts_are_hashed_for_the_csp() {
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(
            base64(&Sha256::digest(b"abc")),
            "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
        );
        let html = "<script>abc</script><script src=\"/app.js\"></script>\n<SCRIPT type=\"module\">abc</SCRIPT>";
        let h = inline_script_hashes(html);
        assert_eq!(h.len(), 2, "{h:?}");
        assert_eq!(
            h[0],
            "'sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='"
        );
        assert!(inline_script_hashes("<p>none</p>").is_empty());
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("/a%20b").as_deref(), Some("/a b"));
        assert_eq!(percent_decode("%e2%9c%93").as_deref(), Some("✓"));
        assert_eq!(percent_decode("%ff"), None);
        assert_eq!(percent_decode("%4"), None);
    }
}
