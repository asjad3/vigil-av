# Hermes Agent integration

[Hermes Agent](https://github.com/NousResearch/hermes-agent) runs the scheduled part of Vigil: a
zero-LLM refresh of the threat feeds plus one cheap LLM "scout" pass (skill `vigil-threat-scout`).
Syntax below was checked against the Hermes docs (README, `user-guide/features/cron`, `skills`,
`reference/environment-variables`, `developer-guide/creating-skills`) on 2026-12-02. Anything not
confirmed is marked **Unconfirmed**.

## 1. Install Hermes
```bash
curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash   # Linux / macOS / WSL2
source ~/.zshrc        # or ~/.bashrc
hermes setup           # wizard; `hermes doctor` diagnoses problems
```

## 2. Pick a cheap model
- Interactive: `hermes model` (choose provider and model; no code changes).
- **Gemini Flash free tier:** put `GEMINI_API_KEY=...` in `~/.hermes/.env` (documented alias of
  `GOOGLE_API_KEY`, key from <https://aistudio.google.com/app/apikey>), then choose Google AI Studio
  in `hermes model`.
- **Local Ollama:** choose a custom/own endpoint in `hermes model` and point it at
  `http://localhost:11434/v1`. **Unconfirmed:** the exact menu entry and the model name to use.
  (`OLLAMA_API_KEY` in the docs is for Ollama *Cloud*, not local.)
- To pin the model for cron only (so chatting with another model never changes it):
  `hermes config set cron.model <model-name>` (plus `cron.model_provider`), or per job
  `hermes cron create ... --model <m> --provider <p>`. Unpinned jobs follow the main model.

## 3. Install the skill
Skills live in `~/.hermes/skills/<name>/SKILL.md`. Either copy/symlink, or add this repo as an
external skills dir in `~/.hermes/config.yaml`:
```bash
ln -s "$PWD/hermes/skills/vigil-threat-scout" ~/.hermes/skills/vigil-threat-scout
```
```yaml
skills:
  external_dirs:
    - /ABS/PATH/vigil-av/hermes/skills
```
Check with `hermes skills list`; the skill is also available as `/vigil-threat-scout` in chat.

## 4. Register the cron jobs (3x/day)
Two jobs, so the deterministic refresh never depends on the LLM.

**a) Deterministic refresh, no LLM tokens** (`--no-agent`: script stdout is delivered, empty = silent).
Scripts must be files inside `~/.hermes/scripts/`, and their environment is sanitized, so export
your own keys in the script:
```bash
mkdir -p ~/.hermes/scripts
cat > ~/.hermes/scripts/vigil-update.sh <<'SH'
#!/bin/bash
set -e
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
# export GITHUB_TOKEN=... ABUSECH_AUTH_KEY=...   # optional: GitHub rate limit, abuse.ch feeds
cd /ABS/PATH/vigil-av
VIGIL_BIN=/ABS/PATH/vigil-av/scanner/target/release/vigil \
  uv run --project updater python -m vigil_updater run --commit
SH
hermes cron create "0 3,11,19 * * *" --no-agent --script vigil-update.sh --name vigil-update
```
**b) LLM scout** (30 min later; runs the skill from the repo root):
```bash
hermes cron create "30 3,11,19 * * *" \
  "Run the vigil-threat-scout skill now." \
  --skill vigil-threat-scout --workdir /ABS/PATH/vigil-av --name vigil-scout
```
Manage: `hermes cron list | status | run <name> | pause <name> | resume <name> | remove <name>`.
Agent jobs execute inside the Hermes gateway, so keep it running (`hermes gateway start`).
**Unconfirmed:** whether the built-in scheduler needs the gateway when you only use the CLI; if
the scout never fires, start the gateway or drive `hermes cron tick` from system cron.

Single-job alternative: one agent job whose prompt says "run
`uv run --project updater python -m vigil_updater run --commit`, then run vigil-threat-scout".
That spends tokens on the deterministic part too, so the two-job layout is preferred.

## 5. Zero-LLM fallbacks
`scripts/crontab.example` (plain cron) or `.github/workflows/update-intel.yml` (GitHub Actions).
Use these instead of, or alongside, job (a); the updater dedupes so running both is harmless.
