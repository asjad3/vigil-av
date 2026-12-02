# Vigil — Architecture

AI-assisted antivirus: **ClamAV** does the scanning; a **Rust CLI (`vigil`)** turns a human-readable
threat file (`vulnerabilities.md`) into ClamAV signatures plus supply-chain checks; a **Python updater**
(scheduled by **Hermes Agent** cron, with plain cron / GitHub Actions as fallback) refreshes that file
2–3x per day from free intel feeds and one cheap LLM web-search pass.

```
             ┌────────────── updater/ (Python) ───────────────┐
 OSV.dev ───▶│ feeds.py  (deterministic, no LLM)               │
 GHSA    ───▶│   └─▶ merge.py ──▶ vulnerabilities.md ◀─ git    │
 abuse.ch ──▶│ ingest-llm ◀── Hermes skill "vigil-threat-scout"│◀── web search (1 LLM call/run)
             └──────────────────────┬──────────────────────────┘
                                    │  `vigil validate` gate before write
             ┌──────────── scanner/ (Rust, binary `vigil`) ─────┐
             │ intel.rs   parse md ─▶ compile.rs ─▶ .vigil/      │
             │                         custom.hsb  custom.yar    │
             │ clamav.rs  clamscan -d <default db> -d .vigil/    │
             │ packages.rs lockfiles/node_modules vs ## Packages │
             │ iocs.rs    hosts/shell history/install scripts    │
             │ report.rs  human + --json                         │
             └───────────────────────────────────────────────────┘
```

## 1. The contract: `vulnerabilities.md` (schema v1)

The **only** interface between updater and scanner. Both sides MUST parse/write exactly this.

````markdown
# Vigil Threat Intel
<!-- vigil:schema=1 -->
<!-- vigil:updated=2026-12-02T09:00:00Z -->

## Hashes
| sha256 | name | source | added | status |
|---|---|---|---|---|
| <64 lowercase hex> | Vigil.Trojan.Example | https://bazaar.abuse.ch/sample/... | 2026-12-02 | verified |

## Packages
| ecosystem | package | versions | advisory | source | added | status |
|---|---|---|---|---|---|---|
| npm | example-pkg | 1.2.3, 1.2.4 | MAL-2025-1234 | https://osv.dev/vulnerability/MAL-2025-1234 | 2026-12-02 | verified |

## Domains
| indicator | type | source | added | status |
|---|---|---|---|---|
| evil.example.com | domain | https://urlhaus.abuse.ch/... | 2026-12-02 | unverified |

## YARA
```yara
rule Vigil_Example {
  meta: source = "https://..." added = "2026-12-02" status = "verified"
  strings: $a = "malicious-marker-string"
  condition: $a
}
```
````

Rules:
- Section order and headings are fixed. Unknown sections are ignored (humans may add `## Notes`).
- Columns are fixed and ordered as above. Cells are trimmed; `|` inside cells is not allowed.
- `status` ∈ {`verified`, `unverified`}. `type` ∈ {`domain`, `ip`, `url`}. `ecosystem` = `npm` only (v1).
- `versions`: comma-separated exact versions, or `*` = every version.
- `name` (hashes) must match `^[A-Za-z0-9._-]+$` (it becomes a ClamAV signature name; prefix `Vigil.`).
- `source` is **required** and must be an `http(s)://` URL. `added` is `YYYY-MM-DD`.
- Dedup keys: Hashes → sha256; Packages → (ecosystem, package, advisory); Domains → indicator; YARA → rule name.
- The file is append-mostly. The only in-place edit allowed is `unverified` → `verified` promotion.

## 2. Scanner — `scanner/` (Rust crate, binary `vigil`)

Crates: `clap` (derive), `serde`/`serde_json`, `anyhow`, `walkdir`, `regex`, `sha2` (tests), `serde_yaml` (pnpm). No async.

| Command | Behaviour |
|---|---|
| `vigil validate [--intel FILE]` | Parse + schema-check every row; compile YARA via ClamAV if `clamscan` exists. Exit 0 ok / 2 invalid, errors list `line N: reason`. |
| `vigil compile [--intel FILE] [--out DIR]` | Write `DIR/custom.hsb` (`<sha256>:*:Vigil.<name>:73` per line), `DIR/custom.yar` (all YARA blocks concatenated), `DIR/packages.json`, `DIR/iocs.json`. Default DIR `.vigil/`. |
| `vigil scan PATH [--intel FILE] [--json] [--no-clamav] [--clamav-db DIR]` | compile → run checks below → report. Exit 0 clean / 1 findings / 2 error. |

Scan stages (each independently skippable, all results merged into one report):
1. **ClamAV** — `clamscan -r --no-summary --infected -d <default-db> -d .vigil/ PATH`. Passing `-d` replaces the default DB, so the default DB dir must be passed explicitly (`--clamav-db`, else autodetect `/opt/homebrew/var/lib/clamav`, `/usr/local/var/lib/clamav`, `/var/lib/clamav`; if none has `*.cvd/*.cld`, run custom DB only and warn). If `clamscan` is missing: warn and skip (fallback: Rust computes sha256 of files and matches `## Hashes` itself, so hashes still work). Parse `path: SigName FOUND` lines.
2. **Packages** — walk PATH for `package-lock.json` (v1+v2/v3 `packages` map), `yarn.lock` (classic + berry), `pnpm-lock.yaml`, and `node_modules/**/package.json`. Match name + version against `## Packages`.
3. **IOCs** — grep `## Domains` indicators (case-insensitive, literal) in: `/etc/hosts`, `~/.bash_history`, `~/.zsh_history`, and `scripts.{preinstall,install,postinstall}` of every package.json under PATH.

Finding severity: `verified` → **MALICIOUS**, `unverified` → **SUSPICIOUS**, ClamAV default-DB hits → **MALICIOUS**.
`--json` output: `{"findings":[{"kind":"clamav|package|ioc","severity":"...","path":"...","detail":"...","source":"..."}],"summary":{...}}`.

## 3. Updater — `updater/` (Python ≥3.11, `uv`, package `vigil_updater`, deps: `httpx`, `pytest`)

`python -m vigil_updater run [--intel FILE] [--commit] [--dry-run]` — the cron entrypoint:
1. **Feeds (deterministic, zero LLM tokens)** — state of last run kept in `updater/state.json` (`last_run` ISO time).
   - **OSV malicious packages:** GET `https://osv-vulnerabilities.storage.googleapis.com/npm/modified_id.csv` (rows `modified_iso,id`, newest first); take rows newer than `last_run` whose id starts `MAL-`; GET `https://api.osv.dev/v1/vulns/{id}`; emit Packages rows (`verified`, versions from `affected[].versions`, or `*` if only ranges/none).
   - **GitHub Advisories (malware):** GET `https://api.github.com/advisories?type=malware&ecosystem=npm&per_page=100&sort=published` (use `GITHUB_TOKEN` if set); emit Packages rows from `vulnerabilities[].package.name` + `vulnerable_version_range` (exact `= x.y.z` → version, else `*`).
   - **abuse.ch (optional, only if `ABUSECH_AUTH_KEY` set):** MalwareBazaar `get_recent` → Hashes (cap 100/run); URLhaus recent → Domains (cap 100/run). Skip silently without key.
   - Per-feed failures are logged and skipped; one dead feed never fails the run.
2. **Promotion** — any `unverified` Packages row now present in OSV/GHSA results → `verified`.
3. **Merge** — dedupe by keys, append, bump `vigil:updated`, write to a temp file, run `vigil validate --intel tmp` (if binary on PATH or `VIGIL_BIN`); only on success replace the real file. `--commit` → `git commit -m "intel: +N packages, +M hashes, +K domains"`.

`python -m vigil_updater ingest-llm FILE.json` — accepts the scout output:
`{"items":[{"kind":"package|hash|domain","ecosystem":"npm","package":"x","versions":["1.0.1"],"sha256":"...","indicator":"...","type":"domain","name":"...","source":"https://...","summary":"..."}]}`.
Every item is forced to `status=unverified`; items without an http(s) `source`, or failing schema, are dropped with a log line. **LLM never writes YARA in v1.** Then same merge + validate gate.

## 4. Hermes Agent — `hermes/`

- `hermes/skills/vigil-threat-scout/SKILL.md` — Hermes skill (Markdown + YAML frontmatter). Instructions: web-search the last 24h for npm/supply-chain compromises (X/Twitter, Hacker News, Socket/Snyk/StepSecurity/Aikido blogs, GitHub security advisories); output **only** the JSON schema above to a file; then run `ingest-llm`. Hard cap: ≤ 5 searches, ≤ 20 items, concise.
- `hermes/README.md` — install Hermes (`NousResearch/hermes-agent`), point it at a cheap model (default: Gemini Flash free tier via `GEMINI_API_KEY`; alternative: local Ollama model), and register a cron job 3x/day (`0 3,11,19 * * *`) that runs: `python -m vigil_updater run --commit` then the scout skill. Verify actual Hermes CLI/cron syntax against its docs before writing; do not invent flags.
- Fallbacks with zero LLM: `scripts/crontab.example` and `.github/workflows/update-intel.yml` (scheduled `0 3,11,19 * * *`, runs deterministic `run --commit`, pushes).

## 5. Repo layout

```
vigil-av/
  ARCHITECTURE.md  README.md  vulnerabilities.md  .gitignore
  scanner/   Cargo.toml  src/{main,intel,compile,clamav,packages,iocs,report}.rs  tests/ fixtures/
  updater/   pyproject.toml  vigil_updater/{__main__,feeds,mdio,merge,llm}.py  tests/
  hermes/    README.md  skills/vigil-threat-scout/SKILL.md
  scripts/   crontab.example
  .github/workflows/  ci.yml  update-intel.yml
```

## 6. Out of scope (v1)

Custom scan engine · realtime/on-access beyond ClamAV's own · GUI/quarantine UI · process-memory scanning ·
LLM-written YARA · NVD/KEV ingestion (CVE-only, no scannable indicators) · X API · ecosystems other than npm.

## 7. Risks

- **Poisoned/hallucinated intel → false positives:** source URL required, LLM items forced `unverified`
  (reported as SUSPICIOUS, never MALICIOUS), validate gate, git history for rollback.
- **ClamAV YARA support is a subset of YARA:** validate compiles via ClamAV itself, not YARA-X.
