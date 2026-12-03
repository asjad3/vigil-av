//! The agent layer: the Hermes scheduled jobs (`~/.hermes/cron/jobs.json`), the git history of
//! the intel file as an activity feed, running jobs on demand, and the OpenRouter assistant
//! behind "Ask Vigil" and "Explain". The API key is read from the environment or
//! `~/.hermes/.env` and is never logged or echoed.
use anyhow::{anyhow, bail, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const FALLBACK_MODEL: &str = "qwen/qwen3.7-flash";
const OPENROUTER_URL: &str = "https://openrouter.ai/api/v1/chat/completions";
/// How much scan and intel context goes into a prompt.
const CONTEXT_CHARS: usize = 6000;

// ---- running programs with a time limit ----

pub struct Captured {
    pub ok: bool,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Captured {
    /// stdout then stderr, as one block of text.
    pub fn output(&self) -> String {
        let mut s = self.stdout.trim_end().to_string();
        if !self.stderr.trim().is_empty() {
            if !s.is_empty() {
                s.push('\n');
            }
            s.push_str(self.stderr.trim_end());
        }
        s
    }
}

fn drain(r: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = r {
            let _ = r.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    })
}

/// Run `cmd` with stdin closed, capturing output; kill it after `limit`.
pub fn run_capture(cmd: &mut Command, limit: Duration) -> std::io::Result<Captured> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());
    let start = Instant::now();
    let (ok, timed_out) = loop {
        if let Some(status) = child.try_wait()? {
            break (status.success(), false);
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            break (false, true);
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    Ok(Captured {
        ok,
        timed_out,
        stdout: out.join().unwrap_or_default(),
        stderr: err.join().unwrap_or_default(),
    })
}

pub fn last_line(s: &str) -> Option<&str> {
    s.lines().map(str::trim).rfind(|l| !l.is_empty())
}

// ---- Hermes jobs ----

#[derive(Debug, Clone)]
pub struct JobInfo {
    pub id: String,
    pub name: String,
    /// `update` or `scout` for Vigil's two jobs.
    pub role: Option<&'static str>,
    pub schedule: String,
    pub cron: String,
    pub last_run: Option<String>,
    pub next_run: Option<String>,
    pub last_status: Option<String>,
    pub running: bool,
    pub model: Option<String>,
    pub provider: Option<String>,
}

impl JobInfo {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "job": self.role,
            "schedule": self.schedule,
            "cron": self.cron,
            "last_run": self.last_run,
            "next_run": self.next_run,
            "last_status": self.last_status,
            "running": self.running,
        })
    }
}

pub fn jobs_path(home: &Path) -> PathBuf {
    home.join(".hermes/cron/jobs.json")
}

/// `30 3,11,19 * * *` becomes "Daily at 03:30, 11:30 and 19:30"; anything else is returned as is.
pub fn humanize_cron(expr: &str) -> String {
    let f: Vec<&str> = expr.split_whitespace().collect();
    if let [min, hours, "*", "*", "*"] = f.as_slice() {
        if let Ok(m) = min.parse::<u32>() {
            let hs: Vec<u32> = hours.split(',').filter_map(|h| h.parse().ok()).collect();
            if m < 60
                && !hs.is_empty()
                && hs.len() == hours.split(',').count()
                && hs.iter().all(|h| *h < 24)
            {
                let times: Vec<String> = hs.iter().map(|h| format!("{h:02}:{m:02}")).collect();
                return format!("Daily at {}", join_and(&times));
            }
        }
    }
    expr.to_string()
}

fn join_and(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

fn role_of(name: &str) -> Option<&'static str> {
    if name.contains("update") {
        Some("update")
    } else if name.contains("scout") {
        Some("scout")
    } else {
        None
    }
}

/// Parse the Hermes jobs file. A missing or malformed file means no jobs.
pub fn parse_jobs(text: &str) -> Vec<JobInfo> {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let s = |j: &Value, k: &str| j.get(k).and_then(Value::as_str).map(str::to_string);
    v.get("jobs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|j| {
            let name = s(j, "name")?;
            let sched = j.get("schedule");
            let cron = sched
                .and_then(|x| x.get("expr"))
                .and_then(Value::as_str)
                .or_else(|| j.get("schedule_display").and_then(Value::as_str))
                .unwrap_or("")
                .to_string();
            let display = sched
                .and_then(|x| x.get("display"))
                .and_then(Value::as_str)
                .unwrap_or(&cron);
            Some(JobInfo {
                id: s(j, "id")?,
                role: role_of(&name),
                schedule: humanize_cron(display),
                cron,
                last_run: s(j, "last_run_at"),
                next_run: s(j, "next_run_at"),
                last_status: s(j, "last_status"),
                running: s(j, "state").as_deref() == Some("running"),
                model: s(j, "model"),
                provider: s(j, "provider"),
                name,
            })
        })
        .collect()
}

pub fn read_jobs(home: Option<&Path>) -> Vec<JobInfo> {
    home.and_then(|h| std::fs::read_to_string(jobs_path(h)).ok())
        .map_or_else(Vec::new, |t| parse_jobs(&t))
}

/// The scout job's model without OpenRouter's `:online` (web search) variant suffix.
pub fn scout_model(jobs: &[JobInfo]) -> String {
    jobs.iter()
        .find(|j| j.role == Some("scout"))
        .and_then(|j| j.model.as_deref())
        .map(|m| m.split(':').next().unwrap_or(m))
        .filter(|m| !m.is_empty())
        .unwrap_or(FALLBACK_MODEL)
        .to_string()
}

pub fn scout_provider(jobs: &[JobInfo]) -> String {
    jobs.iter()
        .find(|j| j.role == Some("scout"))
        .and_then(|j| j.provider.clone())
        .unwrap_or_else(|| "openrouter".to_string())
}

fn hermes_bin(home: Option<&Path>) -> PathBuf {
    home.map(|h| h.join(".local/bin/hermes"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("hermes"))
}

/// Queue the scout job and let Hermes run it: `hermes cron run <id>` then `hermes cron tick`.
pub fn run_scout(home: Option<&Path>) -> Result<String> {
    let id = read_jobs(home)
        .into_iter()
        .find(|j| j.role == Some("scout"))
        .map(|j| j.id)
        .ok_or_else(|| anyhow!("The research job is not set up in Hermes."))?;
    let hermes = hermes_bin(home);
    let limit = Duration::from_secs(30 * 60);
    let mut last = String::new();
    for args in [["cron", "run", id.as_str()], ["cron", "tick", ""]] {
        let mut cmd = Command::new(&hermes);
        cmd.args(args.iter().filter(|a| !a.is_empty()));
        let out = run_capture(&mut cmd, limit).map_err(|e| anyhow!("could not run hermes: {e}"))?;
        if out.timed_out {
            bail!("The research run took too long and was stopped.");
        }
        if !out.ok {
            bail!(
                "hermes {} failed: {}",
                args[1],
                last_line(&out.output()).unwrap_or("no output")
            );
        }
        last = last_line(&out.output()).unwrap_or("").to_string();
    }
    Ok(if last.is_empty() {
        "Research run finished.".to_string()
    } else {
        last
    })
}

// ---- activity from git ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counts {
    pub packages: u32,
    pub hashes: u32,
    pub domains: u32,
    pub promoted: u32,
}

/// Counts from an `intel: +6 packages, +0 hashes, +0 domains, 2 promoted` subject; `None` for
/// commits that are not intel updates. The flag says the agent wrote it (`[llm, ...]`).
pub fn parse_subject(subject: &str) -> Option<(Counts, bool)> {
    let rest = subject.strip_prefix("intel:")?;
    let num = |re: &str| -> u32 {
        Regex::new(re)
            .ok()
            .and_then(|r| r.captures(rest).and_then(|c| c[1].parse().ok()))
            .unwrap_or(0)
    };
    Some((
        Counts {
            packages: num(r"\+(\d+)\s+packages?"),
            hashes: num(r"\+(\d+)\s+hashes"),
            domains: num(r"\+(\d+)\s+domains?"),
            promoted: num(r"(\d+)\s+promoted"),
        },
        subject.contains("[llm"),
    ))
}

fn plural(n: u32, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// "Added 6 malicious npm packages, promoted 2 to verified".
pub fn humanize(c: &Counts, llm: bool) -> String {
    let mut parts = Vec::new();
    if c.packages > 0 {
        let word = if llm {
            "npm package"
        } else {
            "malicious npm package"
        };
        parts.push(plural(c.packages, word, &format!("{word}s")));
    }
    if c.hashes > 0 {
        parts.push(plural(c.hashes, "file hash", "file hashes"));
    }
    if c.domains > 0 {
        parts.push(plural(c.domains, "domain", "domains"));
    }
    let mut msg = if parts.is_empty() {
        String::new()
    } else {
        format!("Added {}", join_and(&parts))
    };
    if llm && !parts.is_empty() {
        msg.push_str(" (unverified)");
    }
    if c.promoted > 0 {
        if msg.is_empty() {
            msg = format!("Promoted {} to verified", c.promoted);
        } else {
            msg.push_str(&format!(", promoted {} to verified", c.promoted));
        }
    }
    if msg.is_empty() {
        "No new entries".to_string()
    } else {
        msg
    }
}

fn git(repo: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// One entry per intel commit, newest first: `{commit, at, actor, message, added, promoted}`.
pub fn activity(repo: &Path, file: &str, limit: usize) -> Vec<Value> {
    let n = limit.to_string();
    let Some(log) = git(
        repo,
        &[
            "log",
            "-n",
            &n,
            "--grep=^intel:",
            "--format=%H%x09%aI%x09%s",
            "--",
            file,
        ],
    ) else {
        return Vec::new();
    };
    log.lines()
        .filter_map(|l| {
            let mut it = l.splitn(3, '\t');
            let (commit, at, subject) = (it.next()?, it.next()?, it.next()?);
            let (c, llm) = parse_subject(subject)?;
            Some(json!({
                "commit": commit,
                "at": at,
                "actor": if llm { "agent" } else { "feeds" },
                "message": humanize(&c, llm),
                "added": {"packages": c.packages, "hashes": c.hashes, "domains": c.domains},
                "promoted": c.promoted,
            }))
        })
        .collect()
}

/// New entries added today (local date), for "Learned N threats today".
pub fn learned_today(entries: &[Value]) -> u64 {
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    entries
        .iter()
        .filter(|e| {
            e["at"]
                .as_str()
                .and_then(|a| chrono::DateTime::parse_from_rfc3339(a).ok())
                .is_some_and(|t| {
                    t.with_timezone(&chrono::Local)
                        .format("%Y-%m-%d")
                        .to_string()
                        == today
                })
        })
        .map(|e| {
            ["packages", "hashes", "domains"]
                .iter()
                .map(|k| e["added"][k].as_u64().unwrap_or(0))
                .sum::<u64>()
        })
        .sum()
}

pub fn valid_commit(c: &str) -> bool {
    (7..=40).contains(&c.len()) && c.chars().all(|ch| matches!(ch, '0'..='9' | 'a'..='f'))
}

struct Cell {
    kind: &'static str,
    key: String,
    row: Value,
    status: String,
}

fn parse_table_line(line: &str) -> Option<Cell> {
    let cells: Vec<&str> = line
        .trim()
        .strip_prefix('|')?
        .strip_suffix('|')?
        .split('|')
        .map(str::trim)
        .collect();
    if cells
        .iter()
        .all(|c| c.chars().all(|ch| matches!(ch, '-' | ':' | ' ')))
    {
        return None; // separator row
    }
    let is_sha = |s: &str| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit());
    match cells.as_slice() {
        [eco, pkg, versions, _advisory, source, added, status] if *eco != "ecosystem" => {
            Some(Cell {
                kind: "package",
                key: format!("{eco}/{pkg}"),
                row: json!({"type": "package", "name": pkg, "detail": versions,
                        "source": source, "added": added, "status": status}),
                status: status.to_string(),
            })
        }
        [sha, name, source, added, status] if is_sha(sha) => Some(Cell {
            kind: "hash",
            key: sha.to_string(),
            row: json!({"type": "hash", "name": name, "detail": sha,
                        "source": source, "added": added, "status": status}),
            status: status.to_string(),
        }),
        [ind, ty, source, added, status] if *ind != "indicator" && *ind != "sha256" => Some(Cell {
            kind: "domain",
            key: ind.to_string(),
            row: json!({"type": "domain", "name": ind, "detail": ty,
                        "source": source, "added": added, "status": status}),
            status: status.to_string(),
        }),
        _ => None,
    }
}

/// Rows a commit touched, from `git show` output: `+|` table lines are added rows, a `-|` row
/// with the same identity means the row was changed (promoted when unverified became verified).
pub fn parse_diff_rows(diff: &str) -> Vec<Value> {
    let mut removed: Vec<Cell> = Vec::new();
    let mut added: Vec<Cell> = Vec::new();
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix('-').filter(|r| r.starts_with('|')) {
            removed.extend(parse_table_line(rest));
        } else if let Some(rest) = line.strip_prefix('+').filter(|r| r.starts_with('|')) {
            added.extend(parse_table_line(rest));
        }
    }
    added
        .into_iter()
        .map(|a| {
            let before = removed.iter().find(|r| r.kind == a.kind && r.key == a.key);
            let change = match before {
                None => "added",
                Some(b) if b.status == "unverified" && a.status == "verified" => "promoted",
                Some(_) => "updated",
            };
            let mut row = a.row;
            row["change"] = json!(change);
            row
        })
        .collect()
}

pub fn commit_rows(repo: &Path, file: &str, commit: &str) -> Option<Vec<Value>> {
    if !valid_commit(commit) {
        return None;
    }
    let diff = git(
        repo,
        &["show", "--format=", "--no-color", commit, "--", file],
    )?;
    Some(parse_diff_rows(&diff))
}

/// The `vigil-run: {json}` line the updater writes into an intel commit's body: which sources the run
/// checked and what each returned. `None` for older commits written before the updater recorded it.
pub fn commit_report(repo: &Path, commit: &str) -> Option<Value> {
    if !valid_commit(commit) {
        return None;
    }
    let body = git(repo, &["show", "-s", "--format=%B", commit])?;
    parse_report(&body)
}

fn parse_report(body: &str) -> Option<Value> {
    body.lines()
        .find_map(|l| l.strip_prefix("vigil-run: "))
        .and_then(|j| serde_json::from_str::<Value>(j).ok())
        .filter(Value::is_object)
}

// ---- the assistant ----

/// Value of `NAME=...` in a dotenv file (`export` prefix, quotes and comments tolerated).
pub fn env_value(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let l = l.trim();
        let l = l.strip_prefix("export ").unwrap_or(l);
        let v = l.strip_prefix(name)?.trim_start().strip_prefix('=')?.trim();
        let v = if let Some(q) = v.chars().next().filter(|c| matches!(c, '"' | '\'')) {
            v[1..].split(q).next().unwrap_or("")
        } else {
            v.split(" #").next().unwrap_or("").trim()
        };
        (!v.is_empty()).then(|| v.to_string())
    })
}

pub fn api_key(home: Option<&Path>) -> Option<String> {
    std::env::var("OPENROUTER_API_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty())
        .or_else(|| {
            let text = std::fs::read_to_string(home?.join(".hermes/.env")).ok()?;
            env_value(&text, "OPENROUTER_API_KEY")
        })
}

pub fn truncate_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}...", &s[..i]),
        None => s.to_string(),
    }
}

/// Intel counts and the last scan's findings, as plain text for the model.
pub fn context(counts: &Value, updated: Option<&str>, last_scan: Option<&Value>) -> String {
    let n = |k: &str| counts[k].as_u64().unwrap_or(0);
    let mut s = format!(
        "Threat intelligence: {} file hashes, {} packages, {} domains, {} YARA rules (updated {}).\n",
        n("hashes"),
        n("packages"),
        n("domains"),
        n("yara"),
        updated.unwrap_or("unknown")
    );
    match last_scan {
        None => s.push_str("No scan has been run yet.\n"),
        Some(r) => {
            s.push_str(&format!(
                "Last scan: {} scan finished {}, {} files, {} findings.\n",
                r["kind"].as_str().unwrap_or("?"),
                r["finished"].as_str().unwrap_or("?"),
                r["files"],
                r["threats"]
            ));
            for f in r["findings"].as_array().into_iter().flatten() {
                s.push_str(&format!(
                    "- [{}] {}: {} ({})\n",
                    f["severity"].as_str().unwrap_or("?"),
                    f["kind"].as_str().unwrap_or("?"),
                    f["detail"].as_str().unwrap_or("?"),
                    f["path"].as_str().unwrap_or("?")
                ));
            }
        }
    }
    truncate_chars(&s, CONTEXT_CHARS)
}

pub const SYSTEM_PROMPT: &str = "You are Vigil, a concise security assistant built into a macOS antivirus app. \
Answer plainly in a few sentences. Use only the context given; if it does not answer the question, say so. \
Never invent threat names, CVEs or URLs. Give practical next steps when a risk exists.";

pub fn explain_prompt(finding: &Value) -> String {
    let field = |k: &str| truncate_chars(finding[k].as_str().unwrap_or("unknown"), 400);
    format!(
        "Explain this antivirus finding to a non-expert in at most 90 words: what it is, how risky it is, \
and what to do.\nKind: {}\nSeverity: {}\nDetail: {}\nPath: {}\nSource: {}",
        field("kind"),
        field("severity"),
        field("detail"),
        field("path"),
        finding["source"].as_str().unwrap_or("none")
    )
}

/// The assistant's text from an OpenRouter chat completion (reasoning tags removed).
pub fn extract_answer(v: &Value) -> Option<String> {
    let text = v["choices"][0]["message"]["content"].as_str()?;
    let cleaned = Regex::new(r"(?s)<think>.*?</think>")
        .ok()?
        .replace_all(text, "")
        .trim()
        .to_string();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// One chat completion. Errors never include the key.
///
/// Reasoning is switched off: the small models used here otherwise spend the whole token budget
/// thinking and return no text. A model that insists on reasoning gets one retry without the switch.
pub fn chat(key: &str, model: &str, system: &str, user: &str) -> Result<String> {
    let scrub = |s: String| s.replace(key, "***");
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .http_status_as_error(false)
        .build()
        .into();
    let mut body = json!({
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "max_tokens": 700,
        "temperature": 0.2,
        "reasoning": {"enabled": false},
    });
    for attempt in 0..2 {
        let mut resp = agent
            .post(OPENROUTER_URL)
            .header("Authorization", &format!("Bearer {key}"))
            .header("X-Title", "Vigil")
            .send_json(&body)
            .map_err(|e| anyhow!(scrub(format!("could not reach OpenRouter: {e}"))))?;
        let status = resp.status().as_u16();
        let v: Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| anyhow!(scrub(format!("unreadable reply from OpenRouter: {e}"))))?;
        if status == 400 && attempt == 0 {
            body["reasoning"] = json!({"effort": "low", "exclude": true});
            body["max_tokens"] = json!(2000);
            continue;
        }
        if status != 200 {
            let why = v["error"]["message"].as_str().unwrap_or("request failed");
            bail!("{}", scrub(format!("OpenRouter replied {status}: {why}")));
        }
        return extract_answer(&v).ok_or_else(|| anyhow!("The model returned an empty answer."));
    }
    bail!("OpenRouter rejected the request")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects_parse_into_counts_and_actor() {
        let (c, llm) =
            parse_subject("intel: +6 packages, +0 hashes, +0 domains, 2 promoted").unwrap();
        assert_eq!(
            c,
            Counts {
                packages: 6,
                hashes: 0,
                domains: 0,
                promoted: 2
            }
        );
        assert!(!llm);
        let (c, llm) =
            parse_subject("intel: +2 packages, +9 hashes, +1 domains [llm, unverified]").unwrap();
        assert_eq!(
            c,
            Counts {
                packages: 2,
                hashes: 9,
                domains: 1,
                promoted: 0
            }
        );
        assert!(llm);
        let (c, _) = parse_subject("intel: +105 packages, +0 hashes, +0 domains").unwrap();
        assert_eq!(c.packages, 105);
        assert!(parse_subject("Native macOS app: vigil app").is_none());
        assert!(parse_subject("fix intel: +1 packages").is_none());
    }

    #[test]
    fn messages_are_humanized() {
        let c = |p, h, d, pr| Counts {
            packages: p,
            hashes: h,
            domains: d,
            promoted: pr,
        };
        assert_eq!(
            humanize(&c(6, 0, 0, 2), false),
            "Added 6 malicious npm packages, promoted 2 to verified"
        );
        assert_eq!(
            humanize(&c(2, 9, 1, 0), true),
            "Added 2 npm packages, 9 file hashes and 1 domain (unverified)"
        );
        assert_eq!(
            humanize(&c(1, 0, 0, 0), false),
            "Added 1 malicious npm package"
        );
        assert_eq!(humanize(&c(0, 0, 0, 3), false), "Promoted 3 to verified");
        assert_eq!(humanize(&c(0, 0, 0, 0), false), "No new entries");
    }

    #[test]
    fn diff_rows_split_added_and_promoted() {
        let sha = "68dea7a46904df6a64ec91df039900098a9711989a04c8c5ace383dab3634627";
        let diff = format!(
            "diff --git a/v.md b/v.md\n--- a/v.md\n+++ b/v.md\n@@ -1,3 +1,3 @@\n\
-<!-- vigil:updated=2026-12-03T08:25:06Z -->\n+<!-- vigil:updated=2026-12-03T14:00:31Z -->\n\
-| npm | aetheria-baileys | 1.0.0 | - | https://e.com/1 | 2026-12-03 | unverified |\n\
+| npm | aetheria-baileys | 1.0.0 | - | https://e.com/1 | 2026-12-03 | verified |\n\
+| npm | @scope/new | * | MAL-1 | https://osv.dev/MAL-1 | 2026-12-03 | verified |\n\
+|---|---|---|---|---|---|---|\n\
+| {sha} | Vigil.Trojan.x | https://e.com/2 | 2026-12-03 | unverified |\n\
+| evil.example.com | domain | https://e.com/3 | 2026-12-03 | unverified |\n\
-| npm | changed | 1.0.0 | A | https://e.com/4 | 2026-12-01 | verified |\n\
+| npm | changed | 1.0.0, 1.0.1 | A | https://e.com/4 | 2026-12-01 | verified |\n"
        );
        let rows = parse_diff_rows(&diff);
        let view: Vec<(String, String, String)> = rows
            .iter()
            .map(|r| {
                (
                    r["type"].as_str().unwrap().to_string(),
                    r["name"].as_str().unwrap().to_string(),
                    r["change"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            view,
            [
                (
                    "package".into(),
                    "aetheria-baileys".into(),
                    "promoted".into()
                ),
                ("package".into(), "@scope/new".into(), "added".into()),
                ("hash".into(), "Vigil.Trojan.x".into(), "added".into()),
                ("domain".into(), "evil.example.com".into(), "added".into()),
                ("package".into(), "changed".into(), "updated".into()),
            ]
        );
        assert_eq!(rows[1]["detail"], "*");
        assert_eq!(rows[1]["source"], "https://osv.dev/MAL-1");
        assert_eq!(rows[2]["detail"], sha);
        assert_eq!(rows[3]["detail"], "domain");
    }

    #[test]
    fn commit_ids_are_validated_before_reaching_git() {
        assert!(valid_commit("5100c95"));
        assert!(valid_commit("5100c952e65ef7acac05b4fbf47a045816f730b6"));
        assert!(!valid_commit("5100c9"));
        assert!(!valid_commit("--output=/tmp/x"));
        assert!(!valid_commit("HEAD"));
        assert!(!valid_commit("5100c95; rm -rf"));
        assert!(commit_rows(Path::new("."), "v.md", "../etc").is_none());
    }

    #[test]
    fn run_report_is_read_from_the_commit_body() {
        let body = "intel: +1 packages, +0 hashes, +0 domains\n\nvigil-run: {\"kind\":\"feeds\",\"sources\":[{\"name\":\"OSV\",\"new\":1}]}\n";
        let r = parse_report(body).unwrap();
        assert_eq!(r["sources"][0]["name"], "OSV");
        assert!(parse_report("intel: +1 packages\n").is_none());
        assert!(parse_report("vigil-run: not json").is_none());
    }

    #[test]
    fn git_activity_reads_intel_commits_only() {
        let tmp = tempfile::tempdir().unwrap();
        let run = |args: &[&str]| {
            Command::new("git")
                .arg("-C")
                .arg(tmp.path())
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@example.com",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .stdout(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        if !run(&["init", "-q"]) {
            eprintln!("skipping: git not available");
            return;
        }
        let md = tmp.path().join("v.md");
        for (body, msg) in [
            ("a\n", "Vigil: first commit"),
            ("a\nb\n", "intel: +1 packages, +0 hashes, +0 domains"),
            (
                "a\nb\nc\n",
                "intel: +0 packages, +2 hashes, +0 domains [llm, unverified]",
            ),
        ] {
            std::fs::write(&md, body).unwrap();
            assert!(run(&["add", "v.md"]));
            assert!(run(&["commit", "-q", "-m", msg]));
        }
        let a = activity(tmp.path(), "v.md", 50);
        assert_eq!(a.len(), 2, "{a:?}");
        assert_eq!(a[0]["actor"], "agent");
        assert_eq!(a[0]["message"], "Added 2 file hashes (unverified)");
        assert_eq!(a[1]["actor"], "feeds");
        assert_eq!(a[1]["added"]["packages"], 1);
        assert!(a[0]["at"].as_str().unwrap().contains('T'));
        assert_eq!(learned_today(&a), 3);
        let rows = commit_rows(tmp.path(), "v.md", a[1]["commit"].as_str().unwrap()).unwrap();
        assert!(rows.is_empty(), "no table lines in this fixture");
        assert!(activity(tmp.path(), "v.md", 1).len() == 1);
        assert!(activity(&tmp.path().join("missing"), "v.md", 5).is_empty());
    }

    #[test]
    fn cron_is_humanized() {
        assert_eq!(
            humanize_cron("30 3,11,19 * * *"),
            "Daily at 03:30, 11:30 and 19:30"
        );
        assert_eq!(humanize_cron("0 9 * * *"), "Daily at 09:00");
        assert_eq!(humanize_cron("*/15 * * * *"), "*/15 * * * *");
        assert_eq!(humanize_cron("0 25 * * *"), "0 25 * * *");
        assert_eq!(humanize_cron("0 9 * * 1"), "0 9 * * 1");
    }

    #[test]
    fn jobs_file_parses_and_picks_the_scout_model() {
        let text = r#"{"jobs":[
          {"id":"67c8","name":"vigil-scout","model":"qwen/qwen3.7-flash:online","provider":"openrouter",
           "schedule":{"kind":"cron","expr":"30 3,11,19 * * *","display":"30 3,11,19 * * *"},
           "next_run_at":"2026-12-04T03:30:00+05:00","last_run_at":"2026-12-03T20:27:15+05:00",
           "last_status":"ok","state":"scheduled"},
          {"id":"f207","name":"vigil-update","model":null,"schedule":{"expr":"0 3 * * *"},"state":"running"}]}"#;
        let jobs = parse_jobs(text);
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].role, Some("scout"));
        assert_eq!(jobs[0].schedule, "Daily at 03:30, 11:30 and 19:30");
        assert_eq!(jobs[0].last_status.as_deref(), Some("ok"));
        assert_eq!(jobs[1].role, Some("update"));
        assert!(jobs[1].running && !jobs[0].running);
        assert_eq!(scout_model(&jobs), "qwen/qwen3.7-flash");
        assert_eq!(scout_provider(&jobs), "openrouter");
        assert_eq!(scout_model(&[]), FALLBACK_MODEL);
        assert!(parse_jobs("not json").is_empty());
        assert_eq!(jobs[0].to_json()["job"], "scout");
    }

    #[test]
    fn dotenv_values_are_read_without_quotes_or_comments() {
        let env = "# c\nOTHER=1\nexport OPENROUTER_API_KEY = \"sk-or-abc\"  # key\nX=y\n";
        assert_eq!(
            env_value(env, "OPENROUTER_API_KEY").as_deref(),
            Some("sk-or-abc")
        );
        assert_eq!(
            env_value("OPENROUTER_API_KEY=sk-or-plain # c", "OPENROUTER_API_KEY").as_deref(),
            Some("sk-or-plain")
        );
        assert_eq!(
            env_value("OPENROUTER_API_KEY=''", "OPENROUTER_API_KEY"),
            None
        );
        assert_eq!(
            env_value("OPENROUTER_API_KEY_2=x", "OPENROUTER_API_KEY"),
            None
        );
        assert_eq!(env_value("", "OPENROUTER_API_KEY"), None);
    }

    #[test]
    fn context_is_bounded_and_lists_findings() {
        let counts = json!({"hashes": 3, "packages": 4, "domains": 1, "yara": 2});
        let last = json!({"kind": "quick", "finished": "2026-12-03T10:00:00Z", "files": 10, "threats": 1,
            "findings": [{"severity": "MALICIOUS", "kind": "clamav", "detail": "Eicar", "path": "/tmp/e"}]});
        let c = context(&counts, Some("2026-12-03T00:00:00Z"), Some(&last));
        assert!(c.contains("3 file hashes, 4 packages"));
        assert!(c.contains("- [MALICIOUS] clamav: Eicar (/tmp/e)"));
        assert!(context(&counts, None, None).contains("No scan has been run"));
        let many = json!({"kind":"full","finished":"x","files":1,"threats":9999,
            "findings": (0..9999).map(|i| json!({"severity":"MALICIOUS","kind":"clamav","detail":format!("Sig{i}"),"path":"/tmp/p"})).collect::<Vec<_>>()});
        assert!(context(&counts, None, Some(&many)).chars().count() <= CONTEXT_CHARS + 3);
        assert_eq!(truncate_chars("héllo wörld", 5), "héllo...");
        assert_eq!(truncate_chars("short", 50), "short");
    }

    #[test]
    fn answers_are_extracted_and_think_tags_dropped() {
        let v = json!({"choices": [{"message": {"content": "<think>hmm\nlong</think>\n\nIt is a test file."}}]});
        assert_eq!(extract_answer(&v).as_deref(), Some("It is a test file."));
        assert_eq!(extract_answer(&json!({"choices": []})), None);
        assert_eq!(
            extract_answer(&json!({"choices": [{"message": {"content": "  "}}]})),
            None
        );
    }

    #[test]
    fn explain_prompt_carries_the_finding_fields() {
        let p = explain_prompt(
            &json!({"kind":"clamav","severity":"MALICIOUS","detail":"Eicar","path":"/tmp/e","source":null}),
        );
        assert!(
            p.contains("at most 90 words")
                && p.contains("Detail: Eicar")
                && p.contains("Source: none")
        );
    }

    #[test]
    fn run_capture_collects_output_and_enforces_the_limit() {
        let ok = run_capture(
            Command::new("sh").args(["-c", "echo out; echo err >&2"]),
            Duration::from_secs(10),
        )
        .unwrap();
        assert!(ok.ok && !ok.timed_out);
        assert_eq!(ok.output(), "out\nerr");
        let bad = run_capture(
            Command::new("sh").args(["-c", "echo no; exit 3"]),
            Duration::from_secs(10),
        )
        .unwrap();
        assert!(!bad.ok && !bad.timed_out);
        let slow = run_capture(Command::new("sleep").arg("5"), Duration::from_millis(150)).unwrap();
        assert!(slow.timed_out && !slow.ok);
        assert!(run_capture(
            &mut Command::new("/nonexistent/vigil-x"),
            Duration::from_secs(1)
        )
        .is_err());
    }
}
