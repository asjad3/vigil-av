//! Parser and schema checker for `vulnerabilities.md` (schema v1, see ARCHITECTURE.md section 1).
use regex::Regex;
use serde::Serialize;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Verified,
    Unverified,
}

#[derive(Debug, Clone, Serialize)]
pub struct HashRow {
    pub sha256: String,
    pub name: String,
    pub source: String,
    pub added: String,
    pub status: Status,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageRow {
    pub ecosystem: String,
    pub package: String,
    /// Exact versions, or `["*"]` for every version.
    pub versions: Vec<String>,
    pub advisory: String,
    pub source: String,
    pub added: String,
    pub status: Status,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainRow {
    pub indicator: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub source: String,
    pub added: String,
    pub status: Status,
}

#[derive(Debug, Clone)]
pub struct YaraRule {
    pub name: String,
    pub source: Option<String>,
    pub added: Option<String>,
    pub status: Option<Status>,
}

#[derive(Debug, Clone)]
pub struct YaraBlock {
    /// 1-based line of the opening fence.
    pub line: usize,
    pub text: String,
    pub rules: Vec<YaraRule>,
}

#[derive(Debug, Default)]
pub struct Intel {
    pub hashes: Vec<HashRow>,
    pub packages: Vec<PackageRow>,
    pub domains: Vec<DomainRow>,
    pub yara: Vec<YaraBlock>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub msg: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

pub fn severity_for(status: Status) -> crate::report::Severity {
    match status {
        Status::Verified => crate::report::Severity::Malicious,
        Status::Unverified => crate::report::Severity::Suspicious,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Section {
    Other,
    Hashes,
    Packages,
    Domains,
    Yara,
}

#[derive(Clone, Copy, PartialEq)]
enum Table {
    Header,
    Separator,
    Rows,
}

const HASH_COLS: &[&str] = &["sha256", "name", "source", "added", "status"];
const PKG_COLS: &[&str] = &[
    "ecosystem",
    "package",
    "versions",
    "advisory",
    "source",
    "added",
    "status",
];
const DOMAIN_COLS: &[&str] = &["indicator", "type", "source", "added", "status"];

fn split_row(line: &str) -> Option<Vec<&str>> {
    let t = line.trim().strip_prefix('|')?.strip_suffix('|')?;
    Some(t.split('|').map(str::trim).collect())
}

fn check<T>(r: Result<T, String>, n: usize, field: &str, errs: &mut Vec<ParseError>) -> Option<T> {
    match r {
        Ok(v) => Some(v),
        Err(m) => {
            errs.push(ParseError {
                line: n,
                msg: format!("{field}: {m}"),
            });
            None
        }
    }
}

fn nonempty_token(s: &str) -> Result<(), String> {
    if s.is_empty() {
        Err("must not be empty".into())
    } else if s.chars().any(char::is_whitespace) {
        Err(format!("must not contain whitespace (got `{s}`)"))
    } else {
        Ok(())
    }
}

fn chk_sha256(s: &str) -> Result<(), String> {
    if s.len() == 64 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
        Ok(())
    } else {
        Err(format!("must be 64 lowercase hex characters (got `{s}`)"))
    }
}

fn chk_name(s: &str) -> Result<(), String> {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        Ok(())
    } else {
        Err(format!("must match ^[A-Za-z0-9._-]+$ (got `{s}`)"))
    }
}

fn chk_source(s: &str) -> Result<(), String> {
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"));
    match rest {
        Some(r) if !r.is_empty() && !s.chars().any(char::is_whitespace) => Ok(()),
        _ => Err(format!("must be an http(s):// URL (got `{s}`)")),
    }
}

fn chk_added(s: &str) -> Result<(), String> {
    let b = s.as_bytes();
    let shape = b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        });
    if shape {
        let m: u32 = s[5..7].parse().unwrap_or(0);
        let d: u32 = s[8..10].parse().unwrap_or(0);
        if (1..=12).contains(&m) && (1..=31).contains(&d) {
            return Ok(());
        }
    }
    Err(format!("must be a YYYY-MM-DD date (got `{s}`)"))
}

fn chk_status(s: &str) -> Result<Status, String> {
    match s {
        "verified" => Ok(Status::Verified),
        "unverified" => Ok(Status::Unverified),
        _ => Err(format!("must be `verified` or `unverified` (got `{s}`)")),
    }
}

fn chk_versions(s: &str) -> Result<Vec<String>, String> {
    let v: Vec<String> = s.split(',').map(|x| x.trim().to_string()).collect();
    for x in &v {
        nonempty_token(x)?;
    }
    if v.iter().any(|x| x == "*") && v.len() != 1 {
        return Err("`*` cannot be combined with other versions".into());
    }
    Ok(v)
}

fn chk_one_of(s: &str, allowed: &[&str]) -> Result<(), String> {
    if allowed.contains(&s) {
        Ok(())
    } else {
        Err(format!("must be one of {allowed:?} (got `{s}`)"))
    }
}

fn extract_rules(text: &str, start_line: usize) -> Vec<(usize, YaraRule)> {
    let rule_re =
        Regex::new(r"(?m)^[ \t]*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)")
            .unwrap();
    let status_re = Regex::new(r#"status\s*=\s*"([^"]*)""#).unwrap();
    let source_re = Regex::new(r#"source\s*=\s*"([^"]*)""#).unwrap();
    let added_re = Regex::new(r#"added\s*=\s*"([^"]*)""#).unwrap();
    let hits: Vec<_> = rule_re.captures_iter(text).collect();
    let mut out = Vec::new();
    for (i, c) in hits.iter().enumerate() {
        let m = c.get(0).unwrap();
        let end = hits
            .get(i + 1)
            .map_or(text.len(), |n| n.get(0).unwrap().start());
        let body = &text[m.start()..end];
        let line = start_line + 1 + text[..m.start()].matches('\n').count();
        out.push((
            line,
            YaraRule {
                name: c[1].to_string(),
                source: source_re.captures(body).map(|x| x[1].to_string()),
                added: added_re.captures(body).map(|x| x[1].to_string()),
                status: status_re
                    .captures(body)
                    .and_then(|x| chk_status(&x[1]).ok()),
            },
        ));
    }
    out
}

fn finish_yara(intel: &mut Intel, errs: &mut Vec<ParseError>, start: usize, text: String) {
    if text.trim().is_empty() {
        return;
    }
    let found = extract_rules(&text, start);
    if found.is_empty() {
        errs.push(ParseError {
            line: start,
            msg: "YARA block contains no `rule` definition".into(),
        });
    }
    let mut rules = Vec::new();
    for (line, r) in found {
        if intel
            .yara
            .iter()
            .flat_map(|b| &b.rules)
            .chain(rules.iter())
            .any(|x: &YaraRule| x.name == r.name)
        {
            errs.push(ParseError {
                line,
                msg: format!("duplicate YARA rule name `{}`", r.name),
            });
        }
        match &r.source {
            Some(s) => {
                check(
                    chk_source(s),
                    line,
                    &format!("rule {} meta source", r.name),
                    errs,
                );
            }
            None => errs.push(ParseError {
                line,
                msg: format!("rule {}: meta `source` is required", r.name),
            }),
        }
        if r.status.is_none() {
            errs.push(ParseError {
                line,
                msg: format!(
                    "rule {}: meta `status` must be \"verified\" or \"unverified\"",
                    r.name
                ),
            });
        }
        rules.push(r);
    }
    intel.yara.push(YaraBlock {
        line: start,
        text,
        rules,
    });
}

/// Parse the whole file, collecting every problem (never stops at the first).
pub fn parse(text: &str) -> (Intel, Vec<ParseError>) {
    let schema_re = Regex::new(r"<!--\s*vigil:schema=(\S+?)\s*-->").unwrap();
    let mut intel = Intel::default();
    let mut errs: Vec<ParseError> = Vec::new();
    let mut section = Section::Other;
    let mut table = Table::Header;
    let mut fence: Option<(usize, String)> = None;
    let mut schema_ok = false;

    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        if fence.is_some() {
            if raw.trim() == "```" {
                let (start, buf) = fence.take().unwrap();
                finish_yara(&mut intel, &mut errs, start, buf);
            } else {
                let f = fence.as_mut().unwrap();
                f.1.push_str(raw);
                f.1.push('\n');
            }
            continue;
        }
        if let Some(c) = schema_re.captures(raw) {
            if &c[1] == "1" {
                schema_ok = true;
            } else {
                errs.push(ParseError {
                    line: n,
                    msg: format!("unsupported schema version `{}` (expected 1)", &c[1]),
                });
                schema_ok = true; // already reported
            }
            continue;
        }
        if let Some(h) = raw.strip_prefix("## ") {
            section = match h.trim() {
                "Hashes" => Section::Hashes,
                "Packages" => Section::Packages,
                "Domains" => Section::Domains,
                "YARA" => Section::Yara,
                _ => Section::Other,
            };
            table = Table::Header;
            continue;
        }
        if section == Section::Yara {
            let t = raw.trim_start();
            if let Some(lang) = t.strip_prefix("```") {
                if matches!(lang.trim(), "yara" | "yar") {
                    fence = Some((n, String::new()));
                }
            }
            continue;
        }
        let cols: &[&str] = match section {
            Section::Hashes => HASH_COLS,
            Section::Packages => PKG_COLS,
            Section::Domains => DOMAIN_COLS,
            _ => continue,
        };
        if !raw.trim_start().starts_with('|') {
            continue;
        }
        let Some(cells) = split_row(raw) else {
            errs.push(ParseError {
                line: n,
                msg: "malformed table row (must start and end with `|`)".into(),
            });
            continue;
        };
        match table {
            Table::Header => {
                let lower: Vec<String> = cells.iter().map(|c| c.to_lowercase()).collect();
                if lower != cols {
                    errs.push(ParseError {
                        line: n,
                        msg: format!("table header must be exactly: {}", cols.join(" | ")),
                    });
                }
                table = Table::Separator;
            }
            Table::Separator => {
                let sep = cells.iter().all(|c| {
                    let c = c.trim_matches(':');
                    !c.is_empty() && c.chars().all(|x| x == '-')
                });
                if !sep {
                    errs.push(ParseError {
                        line: n,
                        msg: "expected table separator row (`|---|---|`)".into(),
                    });
                }
                table = Table::Rows;
            }
            Table::Rows => {
                if cells.len() != cols.len() {
                    errs.push(ParseError {
                        line: n,
                        msg: format!(
                            "expected {} columns, found {} (`|` inside cells is not allowed)",
                            cols.len(),
                            cells.len()
                        ),
                    });
                    continue;
                }
                match section {
                    Section::Hashes => parse_hash(&cells, n, &mut intel, &mut errs),
                    Section::Packages => parse_package(&cells, n, &mut intel, &mut errs),
                    _ => parse_domain(&cells, n, &mut intel, &mut errs),
                }
            }
        }
    }
    if let Some((start, _)) = fence {
        errs.push(ParseError {
            line: start,
            msg: "unterminated ```yara code block".into(),
        });
    }
    if !schema_ok {
        errs.push(ParseError {
            line: 1,
            msg: "missing `<!-- vigil:schema=1 -->` marker".into(),
        });
    }
    errs.sort_by_key(|e| e.line);
    (intel, errs)
}

fn parse_hash(c: &[&str], n: usize, intel: &mut Intel, errs: &mut Vec<ParseError>) {
    let before = errs.len();
    check(chk_sha256(c[0]), n, "sha256", errs);
    check(chk_name(c[1]), n, "name", errs);
    check(chk_source(c[2]), n, "source", errs);
    check(chk_added(c[3]), n, "added", errs);
    let status = check(chk_status(c[4]), n, "status", errs);
    if errs.len() == before {
        intel.hashes.push(HashRow {
            sha256: c[0].into(),
            name: c[1].into(),
            source: c[2].into(),
            added: c[3].into(),
            status: status.unwrap(),
        });
    }
}

fn parse_package(c: &[&str], n: usize, intel: &mut Intel, errs: &mut Vec<ParseError>) {
    let before = errs.len();
    check(chk_one_of(c[0], &["npm"]), n, "ecosystem", errs);
    check(nonempty_token(c[1]), n, "package", errs);
    let versions = check(chk_versions(c[2]), n, "versions", errs);
    check(nonempty_token(c[3]), n, "advisory", errs);
    check(chk_source(c[4]), n, "source", errs);
    check(chk_added(c[5]), n, "added", errs);
    let status = check(chk_status(c[6]), n, "status", errs);
    if errs.len() == before {
        intel.packages.push(PackageRow {
            ecosystem: c[0].into(),
            package: c[1].into(),
            versions: versions.unwrap(),
            advisory: c[3].into(),
            source: c[4].into(),
            added: c[5].into(),
            status: status.unwrap(),
        });
    }
}

fn parse_domain(c: &[&str], n: usize, intel: &mut Intel, errs: &mut Vec<ParseError>) {
    let before = errs.len();
    check(nonempty_token(c[0]), n, "indicator", errs);
    check(chk_one_of(c[1], &["domain", "ip", "url"]), n, "type", errs);
    check(chk_source(c[2]), n, "source", errs);
    check(chk_added(c[3]), n, "added", errs);
    let status = check(chk_status(c[4]), n, "status", errs);
    if errs.len() == before {
        intel.domains.push(DomainRow {
            indicator: c[0].into(),
            kind: c[1].into(),
            source: c[2].into(),
            added: c[3].into(),
            status: status.unwrap(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "315819cf20bc9f111d9e8cd88b3348c90f57c91e2a895bf6fcb26f6317c17680";

    fn doc(hash_row: &str, pkg_row: &str, dom_row: &str) -> String {
        format!(
            "# Vigil Threat Intel\n<!-- vigil:schema=1 -->\n<!-- vigil:updated=2026-12-02T09:00:00Z -->\n\n\
## Hashes\n| sha256 | name | source | added | status |\n|---|---|---|---|---|\n{hash_row}\n\n\
## Notes\n| anything | goes |\n\n\
## Packages\n| ecosystem | package | versions | advisory | source | added | status |\n|---|---|---|---|---|---|---|\n{pkg_row}\n\n\
## Domains\n| indicator | type | source | added | status |\n|---|---|---|---|---|\n{dom_row}\n\n\
## YARA\n```yara\nrule Vigil_X {{\n  meta: source = \"https://example.com/x\" status = \"verified\"\n  strings: $a = \"zz\"\n  condition: $a\n}}\n```\n"
        )
    }

    fn good() -> String {
        doc(
            &format!("| {SHA} | Vigil.Test | https://example.com/a | 2026-12-02 | verified |"),
            "| npm | @scope/pkg | 1.0.0, 1.0.1 | MAL-1 | https://osv.dev/x | 2026-12-02 | unverified |",
            "| evil.example.com | domain | https://example.com/d | 2026-12-02 | verified |",
        )
    }

    #[test]
    fn accepts_valid_document() {
        let (intel, errs) = parse(&good());
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(intel.hashes.len(), 1);
        assert_eq!(intel.packages[0].versions, ["1.0.0", "1.0.1"]);
        assert_eq!(intel.packages[0].status, Status::Unverified);
        assert_eq!(intel.domains[0].kind, "domain");
        assert_eq!(intel.yara[0].rules[0].name, "Vigil_X");
        assert_eq!(intel.yara[0].rules[0].status, Some(Status::Verified));
    }

    #[test]
    fn accepts_wildcard_version_and_empty_tables() {
        let d = doc(
            "",
            "| npm | p | * | A-1 | http://x.io | 2026-01-31 | verified |",
            "",
        );
        let (intel, errs) = parse(&d);
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(intel.packages[0].versions, ["*"]);
        assert!(intel.hashes.is_empty());
    }

    fn first_err(d: &str) -> ParseError {
        let (_, errs) = parse(d);
        assert!(!errs.is_empty(), "expected an error");
        errs[0].clone()
    }

    #[test]
    fn rejects_bad_hash_rows_with_line_numbers() {
        // Hash row is on line 8 of the generated document.
        let bad_sha = doc(
            &format!(
                "| {} | Vigil.T | https://e.com | 2026-12-02 | verified |",
                SHA.to_uppercase()
            ),
            "",
            "",
        );
        let e = first_err(&bad_sha);
        assert_eq!(e.line, 8);
        assert!(e.msg.starts_with("sha256"), "{e}");

        let bad_name = doc(
            &format!("| {SHA} | bad name! | https://e.com | 2026-12-02 | verified |"),
            "",
            "",
        );
        assert!(first_err(&bad_name).msg.starts_with("name"));

        let no_src = doc(
            &format!("| {SHA} | A | ftp://e.com | 2026-12-02 | verified |"),
            "",
            "",
        );
        assert!(first_err(&no_src).msg.starts_with("source"));

        let bad_date = doc(
            &format!("| {SHA} | A | https://e.com | 2026-13-02 | verified |"),
            "",
            "",
        );
        assert!(first_err(&bad_date).msg.starts_with("added"));

        let bad_status = doc(
            &format!("| {SHA} | A | https://e.com | 2026-12-02 | maybe |"),
            "",
            "",
        );
        assert!(first_err(&bad_status).msg.starts_with("status"));
    }

    #[test]
    fn rejects_bad_package_and_domain_rows() {
        let pypi = doc(
            "",
            "| pypi | p | 1.0 | A-1 | https://e.com | 2026-12-02 | verified |",
            "",
        );
        let e = first_err(&pypi);
        assert_eq!(e.line, 16);
        assert!(e.msg.starts_with("ecosystem"));

        let star = doc(
            "",
            "| npm | p | *, 1.0 | A-1 | https://e.com | 2026-12-02 | verified |",
            "",
        );
        assert!(first_err(&star).msg.contains("`*`"));

        let ty = doc(
            "",
            "",
            "| x.com | hostname | https://e.com | 2026-12-02 | verified |",
        );
        let e = first_err(&ty);
        assert_eq!(e.line, 21);
        assert!(e.msg.starts_with("type"));

        let cols = doc("", "", "| x.com | domain | https://e.com | verified |");
        assert!(first_err(&cols).msg.contains("columns"));
    }

    #[test]
    fn rejects_schema_header_and_yara_problems() {
        let no_schema = good().replace("<!-- vigil:schema=1 -->", "");
        assert!(first_err(&no_schema).msg.contains("schema"));

        let v2 = good().replace("schema=1", "schema=2");
        assert_eq!(first_err(&v2).line, 2);

        let hdr = good().replace("| sha256 | name |", "| hash | name |");
        assert!(first_err(&hdr).msg.contains("header"));

        let no_meta = good().replace(
            "meta: source = \"https://example.com/x\" status = \"verified\"",
            "",
        );
        let (_, errs) = parse(&no_meta);
        assert!(errs.iter().any(|e| e.msg.contains("source")), "{errs:?}");

        let dup = format!(
            "{}```yara\nrule Vigil_X {{ condition: true }}\n```\n",
            good()
        );
        let (_, errs) = parse(&dup);
        assert!(errs.iter().any(|e| e.msg.contains("duplicate")), "{errs:?}");

        let open = format!("{}```yara\nrule Y {{ condition: true }}\n", good());
        let (_, errs) = parse(&open);
        assert!(
            errs.iter().any(|e| e.msg.contains("unterminated")),
            "{errs:?}"
        );
    }

    #[test]
    fn reports_every_bad_row_not_just_the_first() {
        let d = doc(
            &format!("| nothex | A | https://e.com | 2026-12-02 | verified |\n| {SHA} | B | nope | 2026-12-02 | verified |"),
            "",
            "",
        );
        let (_, errs) = parse(&d);
        assert!(errs.len() >= 2);
        assert_eq!((errs[0].line, errs[1].line), (8, 9));
    }
}
