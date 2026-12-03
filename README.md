# Vigil

Vigil is a small AI-assisted antivirus for a student infosec project. **ClamAV** does the file
scanning; a **Rust CLI (`vigil`)** compiles a human-readable threat file, `vulnerabilities.md`, into
ClamAV signatures and adds npm supply-chain and IOC checks; a **Python updater** refreshes that file
3x/day from OSV, GitHub advisories and (optionally) abuse.ch, while a **Hermes Agent** skill does one
cheap LLM web-search pass whose findings always land as *unverified* (reported as SUSPICIOUS).

## Quickstart
```bash
# 1. ClamAV (+ signatures)
brew install clamav && freshclam          # Debian/Ubuntu: sudo apt install clamav && sudo freshclam

# 2. Build and scan
cd scanner && cargo build --release && cd ..
./scanner/target/release/vigil scan <path>        # add --json for machine output

# 3. Refresh threat intel (needs uv: https://docs.astral.sh/uv/)
cd updater && uv run python -m vigil_updater run --dry-run   # preview; drop the flag to write
uv run python -m vigil_updater run --commit                  # write + git commit
uv run pytest -q                                             # offline tests
cd ..
# optional env: GITHUB_TOKEN (rate limit), ABUSECH_AUTH_KEY (MalwareBazaar/URLhaus), VIGIL_BIN

# 4. Schedule it
#   Hermes Agent (cron + LLM scout): see hermes/README.md
#   Plain cron: scripts/crontab.example      GitHub Actions: .github/workflows/update-intel.yml
```

Design, the `vulnerabilities.md` schema and the component contracts: [ARCHITECTURE.md](ARCHITECTURE.md).

## GUI
`./scanner/target/release/vigil ui` opens a local page at http://127.0.0.1:7878 (use `--intel FILE`, `--port N`, `--no-open`).
Enter a folder and press Scan, or use "Update threat list" to run the updater; it listens on localhost only.

## Desktop app
`scripts/make-app.sh` builds the release binary, wraps it as a native macOS app (a `tao` + `wry` window around the same UI, served on a private localhost port) and installs it to `~/Applications/Vigil.app`, ad-hoc signed; then open it with `open ~/Applications/Vigil.app` or from Finder. The window is the `vigil app [--intel FILE]` subcommand, which defaults to `~/Developer/vigil-av/vulnerabilities.md` when that file exists; closing the window quits the app. It looks for `clamscan`, `freshclam`, `uv` and `git` in `/opt/homebrew/bin` and `/usr/local/bin` as well as `PATH`, since Finder launches apps with a minimal one. macOS only; rebuild with the script after pulling changes.
