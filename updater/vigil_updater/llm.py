"""ingest-llm: validate the Hermes scout output; everything becomes `unverified`."""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from pathlib import Path

from .mdio import Domain, Hash, Package

log = logging.getLogger("vigil")

MAX_ITEMS = 50
_URL = re.compile(r"^https?://[^\s|]+$", re.I)
_SHA = re.compile(r"^[0-9a-fA-F]{64}$")
_NPM = re.compile(r"^(@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+$")
_VER = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+~_-]*$")
_HOST = re.compile(r"^(?=.{4,253}$)([a-z0-9-]+\.)+[a-z]{2,}$")


def _name(raw: str | None, sha: str) -> str:
    n = re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw or "")).strip("._-")
    if not n:
        return f"Vigil.LLM.{sha[:8]}"
    return n if n.startswith("Vigil.") else f"Vigil.{n}"


def _convert(item: dict, today: str):
    """Return a row or raise ValueError(reason)."""
    source = str(item.get("source", "")).strip()
    if not _URL.match(source):
        raise ValueError("missing/invalid http(s) source")
    kind = item.get("kind")
    if kind == "package":
        eco = item.get("ecosystem", "npm")
        pkg = str(item.get("package", "")).strip()
        if eco != "npm" or not _NPM.match(pkg):
            raise ValueError("bad ecosystem/package")
        vs = item.get("versions") or ["*"]
        vs = [vs] if isinstance(vs, str) else vs
        vs = [str(v).strip() for v in vs]
        if "*" in vs:
            vs = ["*"]
        elif not all(_VER.match(v) for v in vs):
            raise ValueError("bad versions")
        return Package("npm", pkg, ", ".join(vs), "-", source, today, "unverified")
    if kind == "hash":
        sha = str(item.get("sha256", "")).strip()
        if not _SHA.match(sha):
            raise ValueError("bad sha256")
        sha = sha.lower()
        return Hash(sha, _name(item.get("name"), sha), source, today, "unverified")
    if kind == "domain":
        ind = str(item.get("indicator", "")).strip()
        typ = item.get("type", "domain")
        if typ == "domain":
            ind = ind.lower()
            ok = bool(_HOST.match(ind))
        elif typ == "ip":
            try:
                ipaddress.ip_address(ind)
                ok = True
            except ValueError:
                ok = False
        elif typ == "url":
            ok = bool(_URL.match(ind))
        else:
            raise ValueError("bad type")
        if not ok:
            raise ValueError("bad indicator")
        return Domain(ind, typ, source, today, "unverified")
    raise ValueError(f"unknown kind {kind!r}")


def load_items(path: str | Path, today: str) -> list:
    data = json.loads(Path(path).read_text())
    items = data.get("items") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise ValueError("expected {\"items\": [...]}")
    rows = []
    for i, item in enumerate(items[:MAX_ITEMS]):
        try:
            rows.append(_convert(item if isinstance(item, dict) else {}, today))
        except ValueError as e:
            log.warning("ingest-llm: dropped item %d: %s", i, e)
    if len(items) > MAX_ITEMS:
        log.warning("ingest-llm: ignored %d items beyond cap %d", len(items) - MAX_ITEMS, MAX_ITEMS)
    return rows


def load_searches(path: str | Path, cap: int = 20) -> list[dict]:
    """Optional `searches` list from the scout JSON: what it looked at, shown on the Agent screen.
    Untrusted text: only short strings and http(s) URLs are kept."""
    data = json.loads(Path(path).read_text())
    raw = data.get("searches") if isinstance(data, dict) else None
    out = []
    for s in raw if isinstance(raw, list) else []:
        if not isinstance(s, dict):
            continue
        q = str(s.get("query") or "").strip()[:200]
        u = str(s.get("url") or "").strip()
        u = u if _URL.match(u) and len(u) <= 500 else ""
        if q or u:
            out.append({"query": q, "url": u, "found": str(s.get("found") or "").strip()[:200]})
        if len(out) >= cap:
            break
    return out
