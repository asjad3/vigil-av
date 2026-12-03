//! IOC stage: literal, case-insensitive search for `## Domains` indicators in hosts/history files
//! and in package.json install scripts.
use crate::intel::{severity_for, DomainRow};
use crate::packages::{walk, Skip};
use crate::report::Finding;
use regex::Regex;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

const SCRIPT_KEYS: [&str; 3] = ["preinstall", "install", "postinstall"];

/// `/etc/hosts`, `~/.bash_history`, `~/.zsh_history` (missing files are skipped later).
pub fn default_files() -> Vec<PathBuf> {
    let mut v = vec![PathBuf::from("/etc/hosts")];
    if let Some(home) = std::env::var_os("HOME") {
        v.push(Path::new(&home).join(".bash_history"));
        v.push(Path::new(&home).join(".zsh_history"));
    }
    v
}

fn snippet(line: &str) -> String {
    let t = line.trim();
    if t.chars().count() > 100 {
        format!("{}...", t.chars().take(100).collect::<String>())
    } else {
        t.to_string()
    }
}

fn finding(row: &DomainRow, path: &Path, detail: String) -> Finding {
    Finding {
        kind: "ioc",
        severity: severity_for(row.status),
        path: path.display().to_string(),
        detail,
        source: Some(row.source.clone()),
    }
}

pub fn scan(root: &Path, rows: &[DomainRow], text_files: &[PathBuf], skip: &Skip) -> Vec<Finding> {
    let mut out = Vec::new();
    if rows.is_empty() {
        return out;
    }
    // Whole-token match: `evil.com` hits `x.evil.com` but not `notevil.com`; `1.2.3.4` not `11.2.3.45`.
    let needles: Vec<(&DomainRow, Regex)> = rows
        .iter()
        .map(|r| {
            let re = format!(
                r"(?i)(?:^|[^a-z0-9-]){}(?:$|[^a-z0-9-])",
                regex::escape(&r.indicator)
            );
            (
                r,
                Regex::new(&re).expect("escaped literal is a valid regex"),
            )
        })
        .collect();

    for path in text_files {
        let Ok(bytes) = fs::read(path) else { continue };
        let is_hosts = path.file_name().is_some_and(|n| n == "hosts");
        for (i, line) in String::from_utf8_lossy(&bytes).lines().enumerate() {
            if is_hosts && line.trim_start().starts_with('#') {
                continue;
            }
            for (row, needle) in &needles {
                if needle.is_match(line) {
                    out.push(finding(
                        row,
                        path,
                        format!(
                            "{} referenced on line {}: {}",
                            row.indicator,
                            i + 1,
                            snippet(line)
                        ),
                    ));
                }
            }
        }
    }

    for entry in
        walk(root, skip).filter(|e| e.file_type().is_file() && e.file_name() == "package.json")
    {
        let Some(v) = fs::read_to_string(entry.path())
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        else {
            continue;
        };
        for key in SCRIPT_KEYS {
            let Some(script) = v
                .get("scripts")
                .and_then(|s| s.get(key))
                .and_then(Value::as_str)
            else {
                continue;
            };
            for (row, needle) in &needles {
                if needle.is_match(script) {
                    out.push(finding(
                        row,
                        entry.path(),
                        format!(
                            "scripts.{key} references {}: {}",
                            row.indicator,
                            snippet(script)
                        ),
                    ));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intel::Status;

    fn row(ind: &str, status: Status) -> DomainRow {
        DomainRow {
            indicator: ind.into(),
            kind: "domain".into(),
            source: "https://example.com/vigil-test".into(),
            added: "2026-12-02".into(),
            status,
        }
    }

    #[test]
    fn postinstall_script_match_is_case_insensitive() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ioc");
        let f = scan(
            &root,
            &[row("vigil-test-ioc.invalid", Status::Verified)],
            &[],
            &Skip::default(),
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].detail.starts_with("scripts.postinstall"));
        assert_eq!(f[0].severity, crate::report::Severity::Malicious);
        // Only install-type scripts count: the `test` script is not searched.
        let none = scan(
            &root,
            &[row("echo ok", Status::Verified)],
            &[],
            &Skip::default(),
        );
        assert!(none.is_empty());
    }

    #[test]
    fn hosts_and_history_files_are_searched_and_hosts_comments_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        fs::write(
            &hosts,
            "127.0.0.1 localhost\n# 0.0.0.0 evil.example.com\n0.0.0.0 EVIL.example.com\n",
        )
        .unwrap();
        let hist = dir.path().join(".zsh_history");
        fs::write(
            &hist,
            b": 1700000000:0;curl https://evil.example.com/x\n\xff\xfe junk\n",
        )
        .unwrap();
        let f = scan(
            dir.path(),
            &[row("evil.example.com", Status::Unverified)],
            &[hosts, hist, dir.path().join("missing")],
            &Skip::default(),
        );
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f
            .iter()
            .all(|x| x.severity == crate::report::Severity::Suspicious));
        assert!(f[0].detail.contains("line 3"));
    }

    #[test]
    fn indicators_match_whole_tokens_only() {
        let dir = tempfile::tempdir().unwrap();
        let hist = dir.path().join(".zsh_history");
        fs::write(
            &hist,
            "curl https://notevil.com/a\nping 11.2.3.45\ncurl https://cdn.EVIL.com/x\nnc 1.2.3.4 80\n",
        )
        .unwrap();
        let rows = [
            row("evil.com", Status::Verified),
            row("1.2.3.4", Status::Verified),
        ];
        let f = scan(dir.path(), &rows, &[hist], &Skip::default());
        let lines: Vec<_> = f.iter().map(|x| x.detail.clone()).collect();
        assert_eq!(f.len(), 2, "{lines:?}");
        assert!(lines[0].contains("line 3") && lines[1].contains("line 4"));
    }
}
