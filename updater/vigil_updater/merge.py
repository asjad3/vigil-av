"""Dedupe + append + unverified->verified promotion on a mdio.Doc."""
from __future__ import annotations

from dataclasses import dataclass, field

from .mdio import Doc, Domain, Hash, Package


@dataclass
class Stats:
    packages: int = 0
    hashes: int = 0
    domains: int = 0
    promoted: int = 0
    added_rows: list = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.packages or self.hashes or self.domains or self.promoted)

    def message(self, suffix: str = "") -> str:
        extra = f", {self.promoted} promoted" if self.promoted else ""
        return f"intel: +{self.packages} packages, +{self.hashes} hashes, +{self.domains} domains{extra}{suffix}"


def _vers(cell: str) -> set[str]:
    return {v.strip() for v in cell.split(",") if v.strip()}


def _covers(existing: str, new: str) -> bool:
    e = _vers(existing)
    return "*" in e or _vers(new) <= e


def merge(doc: Doc, items: list) -> Stats:
    """Add `items` (Package/Hash/Domain) to `doc`. Dedup keys: sha256 / (ecosystem, package,
    advisory) / indicator. Existing `unverified` rows matched by a `verified` item are promoted."""
    stats = Stats()
    tables = {"Hashes": Hash, "Packages": Package, "Domains": Domain}
    existing = {}
    for title in tables:
        existing[title] = {}
        for row in doc.rows(title):
            c = row.cells
            if title == "Hashes":
                key = c["sha256"].lower()
            elif title == "Packages":
                key = (c["ecosystem"], c["package"], c["advisory"])
            else:
                key = c["indicator"].lower()
            existing[title][key] = row
    by_pkg: dict[tuple[str, str], list] = {}
    for key, row in existing["Packages"].items():
        by_pkg.setdefault(key[:2], []).append(row)

    for item in items:
        title = item.TABLE
        verified = item.status == "verified"
        row = existing[title].get(item.key)

        if title == "Packages":
            peers = by_pkg.get((item.ecosystem, item.package), [])
            if verified:  # promote unverified reports this verified item fully covers
                for peer in peers:
                    # an LLM "react *" must not become verified because one bad react version is confirmed
                    if peer.cells["status"].lower() != "verified" and _covers(item.versions, peer.cells["versions"]):
                        doc.set_status(title, peer, "verified")
                        stats.promoted += 1
            if row is not None:
                continue
            # an existing row of equal-or-higher trust already covers these versions
            if any(_covers(p.cells["versions"], item.versions)
                   and (p.cells["status"].lower() == "verified" or not verified) for p in peers):
                continue
        elif row is not None:
            if verified and row.cells["status"].lower() != "verified":
                doc.set_status(title, row, "verified")
                stats.promoted += 1
            continue

        new_row = doc.append_row(item)
        stats.added_rows.append(item)
        setattr(stats, title.lower(), getattr(stats, title.lower()) + 1)
        existing[title][item.key] = new_row  # later items in the same batch dedupe against it
        if title == "Packages":
            by_pkg.setdefault((item.ecosystem, item.package), []).append(new_row)
    return stats
