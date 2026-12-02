"""Lossless reader/writer for vulnerabilities.md (schema v1, see ARCHITECTURE.md section 1).

The document is kept as raw lines. Tables are parsed on demand; appending a row or promoting a
status only touches the affected line, so unknown sections, the YARA block and hand-written
formatting survive a parse/serialize round trip byte for byte.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

TABLES: dict[str, tuple[str, ...]] = {
    "Hashes": ("sha256", "name", "source", "added", "status"),
    "Packages": ("ecosystem", "package", "versions", "advisory", "source", "added", "status"),
    "Domains": ("indicator", "type", "source", "added", "status"),
}
ORDER = ["Hashes", "Packages", "Domains", "YARA"]

TEMPLATE = """# Vigil Threat Intel
<!-- vigil:schema=1 -->
<!-- vigil:updated=1970-01-01T00:00:00Z -->

## Hashes
| sha256 | name | source | added | status |
|---|---|---|---|---|

## Packages
| ecosystem | package | versions | advisory | source | added | status |
|---|---|---|---|---|---|---|

## Domains
| indicator | type | source | added | status |
|---|---|---|---|---|
"""

_HEADING = re.compile(r"^##\s+(.*?)\s*$")
_FENCE = re.compile(r"^\s*(```|~~~)")
_UPDATED = re.compile(r"<!--\s*vigil:updated=(\S+?)\s*-->")
_SCHEMA = re.compile(r"<!--\s*vigil:schema=")
_SEP = re.compile(r"^[\s|:-]+$")
_RULE = re.compile(r"^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)


def clean_cell(value: str) -> str:
    return re.sub(r"[|\r\n]+", "/", str(value)).strip()


def split_cells(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def format_row(cells: list[str]) -> str:
    return "| " + " | ".join(clean_cell(c) for c in cells) + " |"


# ---- row models ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Package:
    ecosystem: str
    package: str
    versions: str  # "1.0.0, 1.0.1" or "*"
    advisory: str
    source: str
    added: str
    status: str = "verified"
    TABLE = "Packages"

    @property
    def key(self):
        return (self.ecosystem, self.package, self.advisory)

    def cells(self) -> list[str]:
        return [self.ecosystem, self.package, self.versions, self.advisory, self.source, self.added, self.status]


@dataclass(frozen=True)
class Hash:
    sha256: str
    name: str
    source: str
    added: str
    status: str = "verified"
    TABLE = "Hashes"

    @property
    def key(self):
        return self.sha256.lower()

    def cells(self) -> list[str]:
        return [self.sha256.lower(), self.name, self.source, self.added, self.status]


@dataclass(frozen=True)
class Domain:
    indicator: str
    type: str
    source: str
    added: str
    status: str = "unverified"
    TABLE = "Domains"

    @property
    def key(self):
        return self.indicator.lower()

    def cells(self) -> list[str]:
        return [self.indicator, self.type, self.source, self.added, self.status]


# ---- document -----------------------------------------------------------------------------

@dataclass
class Row:
    cells: dict[str, str]
    index: int  # line index inside Section.lines


@dataclass
class Section:
    title: str
    heading: str
    lines: list[str] = field(default_factory=list)


class Doc:
    def __init__(self, pre: list[str], sections: list[Section], final_newline: bool):
        self.pre = pre
        self.sections = sections
        self.final_newline = final_newline

    # parsing / serializing
    @classmethod
    def parse(cls, text: str) -> "Doc":
        lines = text.split("\n")
        final_newline = len(lines) > 1 and lines[-1] == ""
        if final_newline:
            lines.pop()
        pre: list[str] = []
        sections: list[Section] = []
        in_fence = False
        for line in lines:
            if _FENCE.match(line):
                in_fence = not in_fence
            m = None if in_fence or _FENCE.match(line) else _HEADING.match(line)
            if m:
                sections.append(Section(m.group(1), line))
            elif sections:
                sections[-1].lines.append(line)
            else:
                pre.append(line)
        return cls(pre, sections, final_newline)

    def to_text(self) -> str:
        out = list(self.pre)
        for s in self.sections:
            out.append(s.heading)
            out.extend(s.lines)
        return "\n".join(out) + ("\n" if self.final_newline else "")

    # metadata
    @property
    def updated(self) -> datetime | None:
        for line in self.pre:
            m = _UPDATED.search(line)
            if m:
                return parse_ts(m.group(1))
        return None

    @updated.setter
    def updated(self, when: datetime) -> None:
        marker = f"<!-- vigil:updated={when.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} -->"
        for i, line in enumerate(self.pre):
            if _UPDATED.search(line):
                self.pre[i] = _UPDATED.sub(marker, line)
                return
        at = next((i + 1 for i, l in enumerate(self.pre) if _SCHEMA.search(l)), min(1, len(self.pre)))
        self.pre.insert(at, marker)

    # sections
    def section(self, title: str) -> Section | None:
        return next((s for s in self.sections if s.title.lower() == title.lower()), None)

    def _table_span(self, sec: Section) -> tuple[int, int, int] | None:
        """(header_idx, first_row_idx, end_idx_exclusive) of the first table outside code fences."""
        in_fence = False
        header = None
        for i, line in enumerate(sec.lines):
            if _FENCE.match(line):
                in_fence = not in_fence
            elif not in_fence and line.strip().startswith("|"):
                header = i
                break
        if header is None:
            return None
        first = header + 1
        if first < len(sec.lines) and _SEP.match(sec.lines[first]):
            first += 1
        end = first
        while end < len(sec.lines) and sec.lines[end].strip().startswith("|"):
            end += 1
        return header, first, end

    def rows(self, title: str) -> list[Row]:
        sec = self.section(title)
        span = self._table_span(sec) if sec else None
        if not span:
            return []
        cols = TABLES[title]
        out = []
        for i in range(span[1], span[2]):
            cells = split_cells(sec.lines[i])
            if len(cells) == len(cols):
                out.append(Row(dict(zip(cols, cells)), i))
        return out

    def _ensure_table(self, title: str) -> tuple[Section, tuple[int, int, int]]:
        cols = TABLES[title]
        sec = self.section(title)
        if sec is None:
            sec = Section(title, f"## {title}", [format_row(list(cols)), "|" + "---|" * len(cols)])
            later = ORDER[ORDER.index(title) + 1:]
            pos = next((i for i, s in enumerate(self.sections) if s.title in later), len(self.sections))
            if pos == len(self.sections):
                prev = self.sections[-1].lines if self.sections else self.pre
                if prev and prev[-1].strip():
                    prev.append("")
            else:
                sec.lines.append("")
            self.sections.insert(pos, sec)
        span = self._table_span(sec)
        if span is None:
            sec.lines[0:0] = [format_row(list(cols)), "|" + "---|" * len(cols)]
            span = self._table_span(sec)
        return sec, span

    def append_row(self, item) -> Row:
        sec, span = self._ensure_table(item.TABLE)
        sec.lines.insert(span[2], format_row(item.cells()))
        return Row(dict(zip(TABLES[item.TABLE], (clean_cell(c) for c in item.cells()))), span[2])

    def set_status(self, title: str, row: Row, status: str) -> None:
        sec = self.section(title)
        cells = dict(row.cells, status=status)
        sec.lines[row.index] = format_row([cells[c] for c in TABLES[title]])
        row.cells["status"] = status

    def yara_rule_names(self) -> set[str]:
        sec = self.section("YARA")
        return set(_RULE.findall("\n".join(sec.lines))) if sec else set()


_TS_FRAC = re.compile(r"(\.\d{6})\d+")


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(_TS_FRAC.sub(r"\1", value.strip()).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
