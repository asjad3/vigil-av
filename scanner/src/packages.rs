//! Supply-chain stage: match lockfiles and installed packages against `## Packages`.
use crate::intel::{severity_for, PackageRow};
use crate::report::Finding;
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use walkdir::{DirEntry, WalkDir};

/// Called with each directory a walk enters.
pub type VisitFn = Arc<dyn Fn(&Path) + Send + Sync>;

/// What a walk leaves out, plus hooks the scan engine uses for cancel and live progress.
#[derive(Default, Clone)]
pub struct Skip {
    /// Directories skipped by canonical path (the CLI uses this for `.vigil`).
    pub canonical: Vec<PathBuf>,
    /// Absolute paths skipped by prefix: user exclusions, the quarantine, caches, the trash.
    pub prefixes: Vec<PathBuf>,
    /// Directory names skipped at any depth below the root (`.git`).
    pub names: Vec<OsString>,
    /// When set, a walk ends as soon as the flag is raised.
    pub cancel: Option<Arc<AtomicBool>>,
    /// Called with every directory a walk enters.
    pub visit: Option<VisitFn>,
}

impl Skip {
    pub fn canonical(dirs: Vec<PathBuf>) -> Self {
        Skip {
            canonical: dirs,
            ..Skip::default()
        }
    }

    pub fn cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    }

    fn skips_dir(&self, e: &DirEntry) -> bool {
        let path = e.path();
        (e.depth() > 0 && self.names.iter().any(|n| e.file_name() == n.as_os_str()))
            || self.prefixes.iter().any(|p| path.starts_with(p))
            || (!self.canonical.is_empty()
                && path
                    .canonicalize()
                    .is_ok_and(|p| self.canonical.contains(&p)))
    }

    /// `clamscan` regex options with the same meaning as this skip list.
    pub fn clam_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        for p in &self.prefixes {
            let re = ere_escape(&p.to_string_lossy());
            args.push(format!("--exclude-dir=^{re}/?$"));
            args.push(format!("--exclude=^{re}$"));
        }
        for n in &self.names {
            args.push(format!(
                "--exclude-dir=(^|/){}/?$",
                ere_escape(&n.to_string_lossy())
            ));
        }
        args
    }
}

/// Escape POSIX ERE / PCRE metacharacters so a path matches literally.
pub fn ere_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(
            c,
            '\\' | '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Walk `root`, leaving out what `skip` names. Unreadable entries are ignored.
pub fn walk<'a>(root: &Path, skip: &'a Skip) -> impl Iterator<Item = DirEntry> + 'a {
    WalkDir::new(root)
        .into_iter()
        .filter_entry(move |e| {
            if !e.file_type().is_dir() {
                return true;
            }
            if skip.skips_dir(e) {
                return false;
            }
            if let Some(v) = &skip.visit {
                v(e.path());
            }
            true
        })
        .take_while(move |_| !skip.cancelled())
        .filter_map(Result::ok)
}

type NameVersion = (String, String);

fn walk_v1_deps(deps: &serde_json::Map<String, Value>, out: &mut Vec<NameVersion>) {
    for (name, e) in deps {
        if let Some(v) = e.get("version").and_then(Value::as_str) {
            out.push((name.clone(), v.to_string()));
        }
        if let Some(d) = e.get("dependencies").and_then(Value::as_object) {
            walk_v1_deps(d, out);
        }
    }
}

/// package-lock.json: v2/v3 `packages` map and v1/v2 `dependencies` tree.
pub fn from_package_lock(text: &str) -> Result<Vec<NameVersion>> {
    let v: Value = serde_json::from_str(text)?;
    let mut out = Vec::new();
    if let Some(pk) = v.get("packages").and_then(Value::as_object) {
        for (key, e) in pk {
            let from_key = key.rsplit_once("node_modules/").map(|(_, n)| n.to_string());
            let name = e
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or(from_key);
            if let (Some(n), Some(ver)) = (name, e.get("version").and_then(Value::as_str)) {
                out.push((n, ver.to_string()));
            }
        }
    }
    if let Some(d) = v.get("dependencies").and_then(Value::as_object) {
        walk_v1_deps(d, &mut out);
    }
    Ok(out)
}

/// yarn.lock, classic (`version "1.2.3"`) and berry (`version: 1.2.3`).
pub fn from_yarn_lock(text: &str) -> Vec<NameVersion> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            current = None;
            if let Some(h) = line.trim_end().strip_suffix(':') {
                let spec = h.split(',').next().unwrap_or("").trim().trim_matches('"');
                // The version separator is the first `@` after position 0 (scoped names start with `@`).
                current = spec
                    .get(1..)
                    .and_then(|s| s.find('@'))
                    .map(|i| spec[..i + 1].to_string());
            }
        } else if let Some(name) = &current {
            let t = line.trim();
            if let Some(v) = t
                .strip_prefix("version:")
                .or_else(|| t.strip_prefix("version "))
            {
                out.push((name.clone(), v.trim().trim_matches('"').to_string()));
                current = None;
            }
        }
    }
    out
}

fn parse_pnpm_key(key: &str) -> Option<NameVersion> {
    let k = key.trim_start_matches('/');
    let k = k.split('(').next()?;
    // v5: `/name/1.2.3_peer` (version is the last path segment).
    if let Some((n, v)) = k.rsplit_once('/') {
        if v.starts_with(|c: char| c.is_ascii_digit()) && !n.is_empty() {
            return Some((n.to_string(), v.split('_').next()?.to_string()));
        }
    }
    // v6+: `name@1.2.3`, `@scope/name@1.2.3`.
    let i = k.get(1..)?.find('@')? + 1;
    let (n, v) = (&k[..i], &k[i + 1..]);
    v.starts_with(|c: char| c.is_ascii_digit())
        .then(|| (n.to_string(), v.to_string()))
}

/// pnpm-lock.yaml: keys of `packages:` and `snapshots:`.
pub fn from_pnpm_lock(text: &str) -> Result<Vec<NameVersion>> {
    let v: serde_yaml::Value = serde_yaml::from_str(text)?;
    let mut out = Vec::new();
    for section in ["packages", "snapshots"] {
        if let Some(m) = v.get(section).and_then(serde_yaml::Value::as_mapping) {
            out.extend(
                m.keys()
                    .filter_map(|k| k.as_str())
                    .filter_map(parse_pnpm_key),
            );
        }
    }
    Ok(out)
}

pub fn from_package_json(text: &str) -> Option<NameVersion> {
    let v: Value = serde_json::from_str(text).ok()?;
    Some((
        v.get("name")?.as_str()?.to_string(),
        v.get("version")?.as_str()?.to_string(),
    ))
}

fn in_node_modules(p: &Path) -> bool {
    p.components().any(|c| c.as_os_str() == "node_modules")
}

pub fn scan(
    root: &Path,
    rows: &[PackageRow],
    skip: &Skip,
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let mut by_name: HashMap<&str, Vec<&PackageRow>> = HashMap::new();
    for r in rows.iter().filter(|r| r.ecosystem == "npm") {
        by_name.entry(r.package.as_str()).or_default().push(r);
    }
    let mut findings = Vec::new();
    if by_name.is_empty() {
        return findings;
    }
    for entry in walk(root, skip).filter(|e| e.file_type().is_file()) {
        let path = entry.path();
        let fname = entry.file_name().to_string_lossy();
        let read =
            || fs::read_to_string(path).with_context(|| format!("reading {}", path.display()));
        let pkgs: Result<Vec<NameVersion>> = match fname.as_ref() {
            "package-lock.json" => read().and_then(|t| from_package_lock(&t)),
            "yarn.lock" => read().map(|t| from_yarn_lock(&t)),
            "pnpm-lock.yaml" => read().and_then(|t| from_pnpm_lock(&t)),
            "package.json" if in_node_modules(path) => Ok(read()
                .ok()
                .and_then(|t| from_package_json(&t))
                .into_iter()
                .collect()),
            _ => continue,
        };
        let pkgs = match pkgs {
            Ok(p) => p,
            Err(e) => {
                warnings.push(format!("skipped {}: {e:#}", path.display()));
                continue;
            }
        };
        let mut seen = HashSet::new();
        for (name, version) in pkgs {
            for r in by_name.get(name.as_str()).into_iter().flatten() {
                let hit = r.versions.iter().any(|v| v == "*" || *v == version);
                if hit && seen.insert((name.clone(), version.clone(), r.advisory.clone())) {
                    findings.push(Finding {
                        kind: "package",
                        severity: severity_for(r.status),
                        path: path.display().to_string(),
                        detail: format!(
                            "npm package {name}@{version} matches advisory {}",
                            r.advisory
                        ),
                        source: Some(r.source.clone()),
                    });
                }
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intel::Status;

    fn fixture(rel: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(rel)
    }

    fn rule(pkg: &str, versions: &[&str], status: Status) -> PackageRow {
        PackageRow {
            ecosystem: "npm".into(),
            package: pkg.into(),
            versions: versions.iter().map(|s| s.to_string()).collect(),
            advisory: "VIGIL-TEST-1".into(),
            source: "https://example.com/vigil-test".into(),
            added: "2026-12-02".into(),
            status,
        }
    }

    fn scan_fixture(rel: &str, rows: &[PackageRow]) -> Vec<Finding> {
        scan(&fixture(rel), rows, &Skip::default(), &mut Vec::new())
    }

    #[test]
    fn package_lock_v3_matches_exact_version_only() {
        let rows = [rule(
            "vigil-test-malicious-pkg",
            &["6.6.6"],
            Status::Verified,
        )];
        let f = scan_fixture("npm-v3", &rows);
        assert_eq!(f.len(), 1, "{f:?}"); // the nested 1.0.0 copy must not match
        assert_eq!(f[0].severity, crate::report::Severity::Malicious);
        assert!(f[0].detail.contains("6.6.6"));
        assert!(f[0].path.ends_with("package-lock.json"));
    }

    #[test]
    fn wildcard_matches_every_version_and_unverified_is_suspicious() {
        let rows = [rule("vigil-test-malicious-pkg", &["*"], Status::Unverified)];
        let f = scan_fixture("npm-v3", &rows);
        assert_eq!(f.len(), 2);
        assert!(f
            .iter()
            .all(|x| x.severity == crate::report::Severity::Suspicious));
    }

    #[test]
    fn yarn_lock_classic_and_berry() {
        let rows = [rule(
            "vigil-test-malicious-pkg",
            &["6.6.6"],
            Status::Verified,
        )];
        assert_eq!(scan_fixture("yarn", &rows).len(), 1);
        let berry = "__metadata:\n  version: 6\n\n\"@scope/x@npm:^1.0.0, @scope/x@npm:^1.1.0\":\n  version: 1.1.0\n  resolution: \"@scope/x@npm:1.1.0\"\n\n\"left-pad@npm:^1.3.0\":\n  version: 1.3.0\n";
        assert_eq!(
            from_yarn_lock(berry),
            [
                ("@scope/x".to_string(), "1.1.0".to_string()),
                ("left-pad".to_string(), "1.3.0".to_string())
            ]
        );
    }

    #[test]
    fn pnpm_lock_versions_9_6_and_5() {
        let rows = [rule(
            "vigil-test-malicious-pkg",
            &["6.6.6"],
            Status::Verified,
        )];
        assert_eq!(scan_fixture("pnpm", &rows).len(), 1);
        let v6 = "lockfileVersion: '6.0'\npackages:\n  /@scope/pkg@2.0.0(react@18.0.0):\n    dev: false\n";
        assert_eq!(
            from_pnpm_lock(v6).unwrap(),
            [("@scope/pkg".to_string(), "2.0.0".to_string())]
        );
        let v5 = "lockfileVersion: 5.4\npackages:\n  /@scope/pkg/2.0.0_react@18.0.0:\n    dev: false\n  /left-pad/1.3.0:\n    dev: false\n";
        assert_eq!(
            from_pnpm_lock(v5).unwrap(),
            [
                ("@scope/pkg".to_string(), "2.0.0".to_string()),
                ("left-pad".to_string(), "1.3.0".to_string())
            ]
        );
    }

    #[test]
    fn package_lock_v1_dependencies_tree() {
        let v1 = r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}"#;
        assert_eq!(
            from_package_lock(v1).unwrap(),
            [
                ("a".to_string(), "1.0.0".to_string()),
                ("b".to_string(), "2.0.0".to_string())
            ]
        );
    }

    #[test]
    fn node_modules_package_json_is_matched_but_plain_package_json_is_not() {
        let rows = [rule(
            "vigil-test-malicious-pkg",
            &["6.6.6"],
            Status::Verified,
        )];
        let f = scan_fixture("nm", &rows);
        assert_eq!(f.len(), 1);
        assert!(f[0].path.contains("node_modules"));
        // A package.json outside node_modules (ioc fixture) never counts as an installed package.
        assert!(scan_fixture("ioc", &[rule("ioc-fixture", &["*"], Status::Verified)]).is_empty());
    }

    #[test]
    fn malformed_lockfile_becomes_warning_not_error() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package-lock.json"), "{ not json").unwrap();
        let mut w = Vec::new();
        let f = scan(
            dir.path(),
            &[rule("x", &["*"], Status::Verified)],
            &Skip::default(),
            &mut w,
        );
        assert!(f.is_empty());
        assert_eq!(w.len(), 1);
    }
}
