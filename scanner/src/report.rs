//! Findings model plus human and JSON rendering.
use serde::Serialize;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Severity {
    #[serde(rename = "MALICIOUS")]
    Malicious,
    #[serde(rename = "SUSPICIOUS")]
    Suspicious,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Malicious => "MALICIOUS",
            Severity::Suspicious => "SUSPICIOUS",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// `clamav` | `package` | `ioc`
    pub kind: &'static str,
    pub severity: Severity,
    pub path: String,
    pub detail: String,
    pub source: Option<String>,
}

#[derive(Serialize)]
struct Summary<'a> {
    total: usize,
    malicious: usize,
    suspicious: usize,
    clamav: usize,
    packages: usize,
    iocs: usize,
    warnings: &'a [String],
}

#[derive(Serialize)]
struct JsonReport<'a> {
    findings: &'a [Finding],
    summary: Summary<'a>,
}

/// Sort (most severe first) and drop exact duplicates.
pub fn normalize(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen = HashSet::new();
    let mut v: Vec<Finding> = findings
        .into_iter()
        .filter(|f| seen.insert((f.kind, f.path.clone(), f.detail.clone())))
        .collect();
    v.sort_by(|a, b| (a.severity, a.kind, &a.path).cmp(&(b.severity, b.kind, &b.path)));
    v
}

fn summary<'a>(f: &[Finding], warnings: &'a [String]) -> Summary<'a> {
    let count = |k: &str| f.iter().filter(|x| x.kind == k).count();
    Summary {
        total: f.len(),
        malicious: f
            .iter()
            .filter(|x| x.severity == Severity::Malicious)
            .count(),
        suspicious: f
            .iter()
            .filter(|x| x.severity == Severity::Suspicious)
            .count(),
        clamav: count("clamav"),
        packages: count("package"),
        iocs: count("ioc"),
        warnings,
    }
}

pub fn render_json(findings: &[Finding], warnings: &[String]) -> String {
    let r = JsonReport {
        findings,
        summary: summary(findings, warnings),
    };
    serde_json::to_string_pretty(&r).expect("report serializes")
}

pub fn render_human(findings: &[Finding], warnings: &[String]) -> String {
    let mut out = String::new();
    for w in warnings {
        out.push_str(&format!("warning: {w}\n"));
    }
    for f in findings {
        out.push_str(&format!(
            "[{}] {:<7} {}\n",
            f.severity.label(),
            f.kind,
            f.path
        ));
        out.push_str(&format!("    {}", f.detail));
        if let Some(s) = &f.source {
            out.push_str(&format!("  ({s})"));
        }
        out.push('\n');
    }
    let s = summary(findings, warnings);
    if findings.is_empty() {
        out.push_str("No threats found.\n");
    } else {
        out.push_str(&format!(
            "{} finding(s): {} malicious, {} suspicious\n",
            s.total, s.malicious, s.suspicious
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(sev: Severity, path: &str) -> Finding {
        Finding {
            kind: "package",
            severity: sev,
            path: path.into(),
            detail: "d".into(),
            source: None,
        }
    }

    #[test]
    fn normalize_sorts_and_dedups() {
        let v = normalize(vec![
            f(Severity::Suspicious, "b"),
            f(Severity::Malicious, "a"),
            f(Severity::Malicious, "a"),
        ]);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].severity, Severity::Malicious);
    }

    #[test]
    fn json_shape() {
        let v = vec![f(Severity::Malicious, "a")];
        let j: serde_json::Value = serde_json::from_str(&render_json(&v, &["w".into()])).unwrap();
        assert_eq!(j["findings"][0]["kind"], "package");
        assert_eq!(j["findings"][0]["severity"], "MALICIOUS");
        assert!(j["findings"][0]["source"].is_null());
        assert_eq!(j["summary"]["total"], 1);
        assert_eq!(j["summary"]["malicious"], 1);
        assert_eq!(j["summary"]["warnings"][0], "w");
    }
}
