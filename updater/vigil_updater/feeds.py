"""Deterministic threat feeds (no LLM): OSV malicious packages, GitHub malware advisories, abuse.ch."""
from __future__ import annotations

import ipaddress
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import httpx

from .mdio import Domain, Hash, Package, parse_ts

log = logging.getLogger("vigil")

OSV_CSV = "https://osv-vulnerabilities.storage.googleapis.com/npm/modified_id.csv"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
GHSA_URL = "https://api.github.com/advisories"
MB_URL = "https://mb-api.abuse.ch/api/v1/"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{n}/"

_EXACT = re.compile(r"^=\s*([0-9A-Za-z][0-9A-Za-z.+~_-]*)$")
_VERSION_OK = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+~_-]*$")
_BENIGN_HOSTS = (
    "github.com", "githubusercontent.com", "google.com", "googleapis.com", "googleusercontent.com",
    "dropbox.com", "discord.com", "discordapp.com", "t.me", "telegram.org", "pastebin.com",
    "mediafire.com", "mega.nz", "live.com", "sharepoint.com", "amazonaws.com", "cloudfront.net",
    "archive.org", "bit.ly", "gitlab.com", "bitbucket.org", "microsoft.com", "windows.net",
)


def make_client(transport: httpx.BaseTransport | None = None) -> httpx.Client:
    return httpx.Client(timeout=30, follow_redirects=True, transport=transport,
                        headers={"User-Agent": "vigil-updater/0.1 (student infosec project)"})


def _sort_versions(vs) -> list[str]:
    def key(v):
        return [(0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"[.+~_-]", v)]
    return sorted(set(vs), key=key)


# ---- OSV ----------------------------------------------------------------------------------

def parse_osv_vuln(obj: dict, today: str) -> list[Package]:
    """One OSV record -> Packages rows. Exact `versions` win; unbounded ranges (introduced 0, no
    fix) -> `*`; ranges that are bounded with no version list are skipped (cannot be expressed
    without flagging clean releases)."""
    if obj.get("withdrawn"):
        return []
    vid = obj.get("id", "")
    per_pkg: dict[str, set[str] | None] = {}  # None == "*"
    for aff in obj.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("ecosystem") != "npm" or not pkg.get("name"):
            continue
        name = pkg["name"]
        versions = {v for v in aff.get("versions", []) if _VERSION_OK.match(v)}
        if versions:
            if per_pkg.get(name, set()) is not None:
                per_pkg[name] = per_pkg.get(name, set()) | versions
            continue
        events = [e for r in aff.get("ranges", []) for e in r.get("events", [])]
        bounded = any(k in e for e in events for k in ("fixed", "last_affected", "limit"))
        unbounded = not events or any(str(e.get("introduced")) == "0" for e in events)
        if unbounded and not bounded:
            per_pkg[name] = None
        else:
            log.info("osv: skip bounded range without versions: %s %s", vid, name)
    src = f"https://osv.dev/vulnerability/{vid}"
    return [Package("npm", n, "*" if v is None or not v else ", ".join(_sort_versions(v)), vid, src, today, "verified")
            for n, v in per_pkg.items() if v is None or v]


def fetch_osv(client: httpx.Client, cursor: datetime, today: str, cap: int = 500):
    """Returns (rows, new_cursor). Only MAL- ids modified after `cursor`, oldest first, <= cap."""
    new: list[tuple[datetime, str]] = []
    with client.stream("GET", OSV_CSV) as resp:
        resp.raise_for_status()
        for line in resp.iter_lines():  # newest first
            ts_s, _, vid = line.partition(",")
            ts = parse_ts(ts_s)
            if ts is None:
                continue
            if ts <= cursor:
                break
            if vid.strip().startswith("MAL-"):
                new.append((ts, vid.strip()))
    new.sort()
    if len(new) > cap:
        log.info("osv: %d new MAL ids, processing oldest %d this run", len(new), cap)
        new = new[:cap]

    def one(entry):
        try:
            r = client.get(OSV_VULN.format(id=entry[1]))
            r.raise_for_status()
            return parse_osv_vuln(r.json(), today)
        except Exception as e:  # noqa: BLE001 - one bad record must not kill the feed
            log.warning("osv: %s failed: %s", entry[1], e)
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(one, new))
    rows = [r for res in results if res for r in res]
    new_cursor = cursor
    for (ts, _), res in zip(new, results):
        if res is None:
            break  # do not advance past a failed record; it is retried next run
        new_cursor = ts
    return rows, new_cursor


# ---- GitHub advisories --------------------------------------------------------------------

def _ghsa_versions(range_s: str | None) -> str | None:
    """`>= 0` -> `*`; `= 1.2.3` -> `1.2.3`; bounded ranges -> None (skipped, would flag clean versions)."""
    r = (range_s or "").strip()
    if r in ("", "*", ">= 0", ">=0"):
        return "*"
    m = _EXACT.match(r)
    return m.group(1) if m else None


def parse_ghsa(advisories: list[dict], today: str) -> list[Package]:
    rows = []
    for adv in advisories:
        if adv.get("withdrawn_at") or adv.get("type", "malware") != "malware":
            continue
        gid = adv.get("ghsa_id", "")
        src = adv.get("html_url") or f"https://github.com/advisories/{gid}"
        merged: dict[str, set[str] | None] = {}
        for vuln in adv.get("vulnerabilities", []):
            pkg = vuln.get("package") or {}
            if pkg.get("ecosystem") != "npm" or not pkg.get("name"):
                continue
            v = _ghsa_versions(vuln.get("vulnerable_version_range"))
            if v is None:
                log.info("ghsa: skip bounded range: %s %s %s", gid, pkg["name"], vuln.get("vulnerable_version_range"))
                continue
            cur = merged.get(pkg["name"], set())
            merged[pkg["name"]] = None if v == "*" or cur is None else cur | {v}
        for name, vs in merged.items():
            rows.append(Package("npm", name, "*" if vs is None else ", ".join(_sort_versions(vs)), gid, src, today, "verified"))
    return rows


def fetch_ghsa(client: httpx.Client, token: str | None, today: str) -> list[Package]:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = client.get(GHSA_URL, headers=headers,
                   params={"type": "malware", "ecosystem": "npm", "per_page": 100, "sort": "published", "direction": "desc"})
    r.raise_for_status()
    return parse_ghsa(r.json(), today)


# ---- abuse.ch (optional) ------------------------------------------------------------------

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("._-") or "Unknown"


def parse_malwarebazaar(obj: dict, today: str, cap: int = 100) -> list[Hash]:
    if obj.get("query_status") != "ok":
        if obj.get("query_status") in ("no_results", "no_selector"):
            return []
        raise RuntimeError(f"malwarebazaar: {obj.get('query_status')}")
    rows = []
    for d in obj.get("data", [])[:cap]:
        sha = str(d.get("sha256_hash", "")).lower()
        if re.fullmatch(r"[0-9a-f]{64}", sha):
            rows.append(Hash(sha, f"Vigil.MB.{_safe_name(d.get('signature') or 'Unknown')}.{sha[:8]}",
                             f"https://bazaar.abuse.ch/sample/{sha}/", today, "verified"))
    return rows


def parse_urlhaus(obj: dict, today: str, cap: int = 100) -> list[Domain]:
    if obj.get("query_status") != "ok":
        if obj.get("query_status") == "no_results":
            return []
        raise RuntimeError(f"urlhaus: {obj.get('query_status')}")
    rows, seen = [], set()
    for d in obj.get("urls", []):
        host = str(d.get("host", "")).strip().lower()
        if not host or host in seen or d.get("url_status") != "online":
            continue
        if any(host == b or host.endswith("." + b) for b in _BENIGN_HOSTS):
            continue
        try:
            ipaddress.ip_address(host)
            kind = "ip"
        except ValueError:
            kind = "domain"
            if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", host):
                continue
        seen.add(host)
        ref = d.get("urlhaus_reference") or f"https://urlhaus.abuse.ch/url/{d.get('id')}/"
        rows.append(Domain(host, kind, ref, today, "unverified"))  # hosts may be compromised legit sites
        if len(rows) >= cap:
            break
    return rows


def fetch_abusech(client: httpx.Client, key: str, today: str):
    h = {"Auth-Key": key}
    mb = client.post(MB_URL, data={"query": "get_recent", "selector": "100"}, headers=h)
    mb.raise_for_status()
    hashes = parse_malwarebazaar(mb.json(), today)
    uh = client.get(URLHAUS_URL.format(n=100), headers=h)
    uh.raise_for_status()
    return hashes, parse_urlhaus(uh.json(), today)


def utc_today() -> str:
    return datetime.now(timezone.utc).date().isoformat()
