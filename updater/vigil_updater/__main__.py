"""Vigil updater CLI: `python -m vigil_updater run|ingest-llm` (see ARCHITECTURE.md section 3)."""
from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import feeds, llm
from .mdio import TEMPLATE, Doc, parse_ts
from .merge import merge

log = logging.getLogger("vigil")
PKG_DIR = Path(__file__).resolve().parent
REPO = PKG_DIR.parent.parent  # vigil-av/
DEFAULT_INTEL = REPO / "vulnerabilities.md"
DEFAULT_STATE = PKG_DIR.parent / "state.json"


def find_vigil() -> str | None:
    env = os.environ.get("VIGIL_BIN")
    if env:
        return env  # explicit: if it is broken, the gate fails closed
    return shutil.which("vigil") or next(
        (str(p) for p in [REPO / "scanner/target/release/vigil", REPO / "scanner/target/debug/vigil"] if p.is_file()), None)


def validated_write(intel: Path, text: str, dry_run: bool) -> bool:
    """Write `text` to a temp file, gate it with `vigil validate`, then atomically replace `intel`.
    Returns False (and leaves `intel` untouched) when validation fails."""
    fd, tmp_name = tempfile.mkstemp(prefix=".vigil-intel-", suffix=".md", dir=intel.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        binary = find_vigil()
        if binary is None:
            log.warning("vigil binary not found (PATH / VIGIL_BIN / scanner/target): skipping validate gate")
        else:
            try:
                r = subprocess.run([binary, "validate", "--intel", str(tmp)], capture_output=True, text=True, timeout=120)
                code, out = r.returncode, (r.stdout + r.stderr).strip()
            except (OSError, subprocess.TimeoutExpired) as e:
                code, out = 2, str(e)
            if code != 0:
                log.error("vigil validate failed (exit %s); intel file NOT modified:\n%s", code, out[:2000])
                return False
        if not dry_run:
            if intel.exists():
                shutil.copymode(intel, tmp)
            os.replace(tmp, intel)
        return True
    finally:
        tmp.unlink(missing_ok=True)


def git_commit(intel: Path, message: str, extra: tuple[Path, ...] = (), body: str = "") -> None:
    paths = [str(intel.resolve())] + [str(p.resolve()) for p in extra if p.exists()]
    try:
        subprocess.run(["git", "add", "--", *paths], cwd=intel.parent, check=True, capture_output=True)
        msg = ["-m", message] + (["-m", body] if body else [])
        r = subprocess.run(["git", "commit", *msg, "--", *paths], cwd=intel.parent, capture_output=True, text=True)
        log.info("git: %s", (r.stdout.strip().splitlines() or [r.stderr.strip()])[0])
    except (OSError, subprocess.CalledProcessError) as e:
        log.warning("git commit failed: %s", getattr(e, "stderr", b"") or e)


def run_report_body(report: dict, added: list, origin: dict) -> str:
    """Commit-body line the UI's Agent screen reads to explain what a run checked.
    `origin` maps id(item) -> source name so each source gets its count of new entries."""
    by_src: dict[str, int] = {}
    for item in added:
        name = origin.get(id(item))
        if name:
            by_src[name] = by_src.get(name, 0) + 1
    for s in report.get("sources", []):
        s["new"] = by_src.get(s["name"], 0)
    return "vigil-run: " + json.dumps(report, separators=(",", ":"))


def apply(intel: Path, items: list, now: datetime, args, suffix: str = "", before_commit=None, extra=(),
          report: dict | None = None, origin: dict | None = None) -> int:
    """Merge items into the intel file through the validate gate. Returns exit code (0 ok, 2 invalid).
    `before_commit` runs after a successful write; `extra` paths are committed with the intel file.
    `report` (+ `origin`) becomes the commit body that explains the run."""
    doc = Doc.parse(intel.read_text(encoding="utf-8") if intel.exists() else TEMPLATE)
    stats = merge(doc, items)
    if not stats.changed:
        print("no changes")
        return 0
    doc.updated = now
    print(stats.message(suffix) + (" (dry-run)" if args.dry_run else ""))
    if args.dry_run:
        for row in stats.added_rows[:5]:
            print("  +", " | ".join(row.cells()))
        if len(stats.added_rows) > 5:
            print(f"  ... {len(stats.added_rows) - 5} more")
    if not validated_write(intel, doc.to_text(), args.dry_run):
        return 2
    if before_commit and not args.dry_run:
        before_commit()
    if args.commit and not args.dry_run:
        body = run_report_body(report, stats.added_rows, origin or {}) if report else ""
        git_commit(intel, stats.message(suffix), extra, body)
    return 0


def load_state(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def cmd_run(args, client) -> int:
    now = datetime.now(timezone.utc)
    today = now.date().isoformat()
    intel, state_path = Path(args.intel), Path(args.state)
    state = load_state(state_path)
    doc_updated = Doc.parse(intel.read_text(encoding="utf-8")).updated if intel.exists() else None
    cursor = (parse_ts(state.get("osv_cursor")) or parse_ts(state.get("last_run"))
              or (doc_updated if doc_updated and doc_updated.year > 1970 else None) or now - timedelta(hours=24))

    items, failed, ran, new_cursor = [], [], [], cursor
    sources: list[dict] = []  # what this run checked, for the commit body / Agent screen
    origin: dict[int, str] = {}

    def feed(name, url, fn):
        ran.append(name)
        src = {"name": name, "url": url, "status": "ok", "fetched": 0}
        sources.append(src)
        try:
            return fn(), src
        except Exception as e:  # noqa: BLE001 - a dead feed never fails the run
            failed.append(name)
            src.update(status="failed", note=str(e)[:200])
            log.warning("feed %s failed: %s", name, e)
            return None, src

    def took(name, src, rows, note=""):
        items.extend(rows)
        origin.update((id(r), name) for r in rows)
        src["fetched"] = len(rows)
        if note:
            src["note"] = note

    since = cursor.strftime("%Y-%m-%d %H:%M UTC")
    res, src = feed("OSV malicious packages", feeds.OSV_CSV, lambda: feeds.fetch_osv(client, cursor, today, args.max_osv))
    if res:
        rows, new_cursor = res
        took("OSV malicious packages", src, rows, f"npm MAL- records changed since {since}")
        log.info("osv: %d package rows", len(rows))
    rows, src = feed("GitHub malware advisories", feeds.GHSA_URL,
                     lambda: feeds.fetch_ghsa(client, os.environ.get("GITHUB_TOKEN"), today))
    if rows is not None:
        took("GitHub malware advisories", src, rows, "newest 100 npm malware advisories")
        log.info("ghsa: %d package rows", len(rows))
    if os.environ.get("ABUSECH_AUTH_KEY"):
        res, src = feed("abuse.ch", "https://abuse.ch", lambda: feeds.fetch_abusech(client, os.environ["ABUSECH_AUTH_KEY"], today))
        if res:
            took("abuse.ch", src, res[0] + res[1], f"MalwareBazaar {len(res[0])} hashes, URLhaus {len(res[1])} hosts")
            log.info("abuse.ch: %d hashes, %d domains", len(res[0]), len(res[1]))
    else:
        sources.append({"name": "abuse.ch", "url": "https://abuse.ch", "status": "skipped",
                        "fetched": 0, "note": "no ABUSECH_AUTH_KEY set"})

    if len(failed) == len(ran):
        log.error("all feeds failed")
        return 1
    def save_state():
        state["last_run"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        if "OSV malicious packages" not in failed:
            state["osv_cursor"] = new_cursor.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        try:
            state_path.write_text(json.dumps(state, indent=2) + "\n")
        except OSError as e:
            log.warning("could not write state: %s", e)

    report = {"kind": "feeds", "since": cursor.strftime("%Y-%m-%dT%H:%M:%SZ"), "sources": sources}
    code = apply(intel, items, now, args, before_commit=save_state, extra=(state_path,), report=report, origin=origin)
    if code == 0 and not args.dry_run:
        save_state()  # also covers the "no changes" path (cursor/last_run still advance)
    return code


def cmd_ingest(args, client) -> int:
    now = datetime.now(timezone.utc)
    try:
        items = llm.load_items(args.file, now.date().isoformat())
        searches = llm.load_searches(args.file)
    except (OSError, ValueError) as e:
        log.error("ingest-llm: cannot read %s: %s", args.file, e)
        return 2
    report = {"kind": "agent", "searches": searches,
              "sources": [{"name": "Agent web research", "url": "", "status": "ok", "fetched": len(items),
                           "note": "searches below are reported by the agent itself"}]}
    origin = {id(i): "Agent web research" for i in items}
    return apply(Path(args.intel), items, now, args, " [llm, unverified]", report=report, origin=origin)


def main(argv: list[str] | None = None, client=None) -> int:
    p = argparse.ArgumentParser(prog="vigil_updater", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--intel", default=str(DEFAULT_INTEL), help="path to vulnerabilities.md")
    common.add_argument("--commit", action="store_true", help="git commit the intel file if it changed")
    common.add_argument("--dry-run", action="store_true", help="fetch/merge/validate but write nothing")
    r = sub.add_parser("run", parents=[common], help="fetch deterministic feeds and merge")
    r.add_argument("--state", default=str(DEFAULT_STATE), help="state.json path")
    r.add_argument("--max-osv", type=int, default=500, help="max OSV MAL records per run")
    r.set_defaults(fn=cmd_run)
    i = sub.add_parser("ingest-llm", parents=[common], help="ingest Hermes scout JSON (forced unverified)")
    i.add_argument("file")
    i.set_defaults(fn=cmd_ingest)
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    own = client is None
    client = client or feeds.make_client()
    try:
        return args.fn(args, client)
    finally:
        if own:
            client.close()


if __name__ == "__main__":
    sys.exit(main())
