#!/bin/bash
# Zero-LLM Vigil intel refresh for Hermes cron (`--no-agent --script vigil-update.sh`).
# Prints only the updater summary line (stdout is delivered; empty = silent).
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
# export GITHUB_TOKEN=... ABUSECH_AUTH_KEY=...   # optional: GitHub rate limit, abuse.ch feeds
VIGIL_REPO="${VIGIL_REPO:-$HOME/Developer/vigil-av}"
export VIGIL_BIN="${VIGIL_BIN:-$HOME/.cargo/bin/vigil}"
cd "$VIGIL_REPO" || exit 1
git pull --ff-only -q >/dev/null 2>&1 || true
uv run --project updater python -m vigil_updater run --commit && { git push -q >/dev/null 2>&1 || echo "vigil: push failed"; }
