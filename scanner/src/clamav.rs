//! ClamAV stage: run `clamscan` with the custom DB, validate YARA/hash DBs through ClamAV,
//! and a pure-Rust sha256 fallback when ClamAV is unavailable.
use crate::compile::{self, sig_name};
use crate::intel::{severity_for, HashRow, Intel};
use crate::packages::walk;
use crate::report::{Finding, Severity};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Detection {
    pub path: String,
    pub signature: String,
}

pub fn find_clamscan() -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|d| d.join("clamscan"))
        .find(|p| p.is_file())
}

fn has_db_files(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|rd| {
        rd.filter_map(Result::ok).any(|e| {
            e.path()
                .extension()
                .is_some_and(|x| x == "cvd" || x == "cld")
        })
    })
}

/// Explicit `--clamav-db` or autodetect. `None` means "no usable default DB" (custom DB only).
pub fn default_db(explicit: Option<&Path>) -> Option<PathBuf> {
    let candidates: Vec<PathBuf> = match explicit {
        Some(p) => vec![p.to_path_buf()],
        None => [
            "/opt/homebrew/var/lib/clamav",
            "/usr/local/var/lib/clamav",
            "/var/lib/clamav",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect(),
    };
    candidates.into_iter().find(|d| has_db_files(d))
}

fn parse_found(line: &str) -> Option<Detection> {
    let body = line.trim_end().strip_suffix(" FOUND")?;
    let (path, sig) = body.rsplit_once(": ")?;
    Some(Detection {
        path: path.to_string(),
        signature: sig.to_string(),
    })
}

/// `clamscan -r --no-summary --infected -d <default-db> -d <custom> PATH`.
/// `-d` replaces ClamAV's default DB, so the default dir is passed explicitly when one exists.
pub fn scan(
    clamscan: &Path,
    target: &Path,
    custom_db: &Path,
    default_db: Option<&Path>,
    exclude_file: Option<&str>,
) -> Result<Vec<Detection>> {
    let mut cmd = Command::new(clamscan);
    cmd.args(["-r", "--no-summary", "--infected"]);
    if let Some(d) = default_db {
        cmd.arg("-d").arg(d);
    }
    cmd.arg("-d").arg(custom_db);
    // Never flag Vigil's own generated rules or the intel file that embeds them.
    cmd.arg(r"--exclude-dir=(^|/)\.vigil/?$");
    if let Some(f) = exclude_file {
        cmd.arg(format!("--exclude=(^|/){}$", regex::escape(f)));
    }
    cmd.arg(target);
    let out = cmd
        .output()
        .with_context(|| format!("running {}", clamscan.display()))?;
    let dets: Vec<Detection> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(parse_found)
        .collect();
    match out.status.code() {
        Some(0) | Some(1) => Ok(dets),
        _ if !dets.is_empty() => Ok(dets),
        _ => bail!(
            "clamscan failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    }
}

/// Map ClamAV signature names back to intel rows (ClamAV appends `.UNOFFICIAL` to custom DBs).
pub fn to_findings(dets: Vec<Detection>, intel: &Intel) -> Vec<Finding> {
    dets.into_iter()
        .map(|d| {
            let sig = d
                .signature
                .strip_suffix(".UNOFFICIAL")
                .unwrap_or(&d.signature);
            let (severity, source) =
                if let Some(h) = intel.hashes.iter().find(|h| sig_name(&h.name) == sig) {
                    (severity_for(h.status), Some(h.source.clone()))
                } else if let Some(r) = sig.strip_prefix("YARA.").and_then(|n| {
                    intel
                        .yara
                        .iter()
                        .flat_map(|b| &b.rules)
                        .find(|r| r.name == n)
                }) {
                    (
                        r.status.map_or(Severity::Suspicious, severity_for),
                        r.source.clone(),
                    )
                } else {
                    (Severity::Malicious, None) // default-DB hit
                };
            Finding {
                kind: "clamav",
                severity,
                path: d.path,
                detail: sig.to_string(),
                source,
            }
        })
        .collect()
}

/// Fallback without ClamAV: sha256 every file and match `## Hashes` directly. YARA is not applied.
pub fn hash_fallback(root: &Path, hashes: &[HashRow], skip: &[PathBuf]) -> Vec<Finding> {
    let by_hash: HashMap<&str, &HashRow> = hashes.iter().map(|h| (h.sha256.as_str(), h)).collect();
    let mut out = Vec::new();
    if by_hash.is_empty() {
        return out;
    }
    for e in walk(root, skip).filter(|e| e.file_type().is_file()) {
        let Ok(mut f) = File::open(e.path()) else {
            continue;
        };
        let mut hasher = Sha256::new();
        if std::io::copy(&mut f, &mut hasher).is_err() {
            continue;
        }
        let hex: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if let Some(h) = by_hash.get(hex.as_str()) {
            out.push(Finding {
                kind: "clamav",
                severity: severity_for(h.status),
                path: e.path().display().to_string(),
                detail: format!("{} (sha256 match, built-in matcher)", sig_name(&h.name)),
                source: Some(h.source.clone()),
            });
        }
    }
    out
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Run clamscan against a throwaway DB and an empty file. Returns ClamAV's complaints, if any.
/// Note: clamscan exits 0 even when a YARA file fails to parse, so stderr is inspected too.
fn probe(clamscan: &Path, hsb: &str, yar: &str) -> Vec<String> {
    let dir = TempDir(std::env::temp_dir().join(format!(
        "vigil-validate-{}-{}",
        std::process::id(),
        yar.len() + hsb.len()
    )));
    let db = dir.0.join("db");
    let setup = || -> Result<()> {
        fs::create_dir_all(&db)?;
        if !hsb.is_empty() {
            fs::write(db.join("custom.hsb"), hsb)?;
        }
        if !yar.is_empty() {
            fs::write(db.join("custom.yar"), yar)?;
        }
        fs::write(dir.0.join("probe"), b"")?;
        Ok(())
    };
    if let Err(e) = setup() {
        return vec![format!("could not prepare validation DB: {e}")];
    }
    let out = match Command::new(clamscan)
        .arg("-d")
        .arg(&db)
        .arg(dir.0.join("probe"))
        .output()
    {
        Ok(o) => o,
        Err(e) => return vec![format!("could not run clamscan: {e}")],
    };
    let stderr = String::from_utf8_lossy(&out.stderr);
    let mut msgs: Vec<String> = stderr
        .lines()
        .filter(|l| l.contains("LibClamAV Error") || l.contains("failed to parse or load"))
        .map(|l| l.trim().trim_start_matches("LibClamAV ").to_string())
        .collect();
    if msgs.is_empty() && !matches!(out.status.code(), Some(0) | Some(1)) {
        msgs.push(format!(
            "clamscan exited with {}: {}",
            out.status,
            stderr.trim()
        ));
    }
    msgs
}

/// ClamAV-side validation: hashes and YARA must load. Errors are `(line, message)`.
pub fn validate_with_clamav(clamscan: &Path, intel: &Intel) -> Vec<(usize, String)> {
    let (hsb, yar) = (compile::render_hsb(intel), compile::render_yar(intel));
    if hsb.is_empty() && yar.is_empty() {
        return Vec::new();
    }
    let all = probe(clamscan, &hsb, &yar);
    if all.is_empty() {
        return Vec::new();
    }
    // Localise: try each YARA block alone, then fall back to the combined message.
    let mut errs = Vec::new();
    for b in &intel.yara {
        for m in probe(clamscan, "", &format!("{}\n", b.text.trim_end())) {
            errs.push((b.line, format!("ClamAV rejected YARA block: {m}")));
        }
    }
    if errs.is_empty() {
        let line = intel.yara.first().map_or(1, |b| b.line);
        errs = all
            .into_iter()
            .map(|m| (line, format!("ClamAV rejected database: {m}")))
            .collect();
    }
    errs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intel::{parse, Status};

    #[test]
    fn parses_found_lines() {
        let d = parse_found("/tmp/a b/x.txt: Vigil.TEST.UNOFFICIAL FOUND").unwrap();
        assert_eq!(
            (d.path.as_str(), d.signature.as_str()),
            ("/tmp/a b/x.txt", "Vigil.TEST.UNOFFICIAL")
        );
        assert!(parse_found("/tmp/x: OK").is_none());
    }

    fn intel() -> Intel {
        let md = "<!-- vigil:schema=1 -->\n## Hashes\n| sha256 | name | source | added | status |\n|---|---|---|---|---|\n\
| 315819cf20bc9f111d9e8cd88b3348c90f57c91e2a895bf6fcb26f6317c17680 | T.One | https://e.com/h | 2026-12-02 | unverified |\n\n\
## YARA\n```yara\nrule R1 {\n meta: source = \"https://e.com/y\" status = \"verified\"\n condition: true\n}\n```\n";
        let (i, e) = parse(md);
        assert!(e.is_empty(), "{e:?}");
        i
    }

    #[test]
    fn severity_comes_from_row_status_and_default_db_is_malicious() {
        let det = |s: &str| Detection {
            path: "p".into(),
            signature: s.into(),
        };
        let f = to_findings(
            vec![
                det("Vigil.T.One.UNOFFICIAL"),
                det("YARA.R1.UNOFFICIAL"),
                det("Win.Test.EICAR_HDB-1"),
            ],
            &intel(),
        );
        assert_eq!(f[0].severity, Severity::Suspicious);
        assert_eq!(f[0].source.as_deref(), Some("https://e.com/h"));
        assert_eq!(f[1].severity, Severity::Malicious);
        assert_eq!(f[1].source.as_deref(), Some("https://e.com/y"));
        assert_eq!(f[2].severity, Severity::Malicious);
        assert!(f[2].source.is_none());
        assert_eq!(intel().hashes[0].status, Status::Unverified);
    }

    #[test]
    fn hash_fallback_matches_fixture_by_sha256() {
        let md = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../vulnerabilities.md"),
        )
        .unwrap();
        let (i, e) = parse(&md);
        assert!(e.is_empty(), "{e:?}");
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let f = hash_fallback(&root, &i.hashes, &[]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].path.ends_with("hash/sample.txt"));
        assert!(f[0].detail.starts_with("Vigil.TEST.HashSample"));
        assert_eq!(f[0].severity, Severity::Malicious);
    }
}
