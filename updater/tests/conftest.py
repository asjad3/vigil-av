import json
import stat
from pathlib import Path

import httpx
import pytest

FIX = Path(__file__).parent / "fixtures"
SHA = "a" * 64

SAMPLE = f"""# Vigil Threat Intel
<!-- vigil:schema=1 -->
<!-- vigil:updated=2026-12-02T09:00:00Z -->

## Hashes
| sha256 | name | source | added | status |
|---|---|---|---|---|
| {SHA} | Vigil.Trojan.Example | https://bazaar.abuse.ch/sample/{SHA}/ | 2026-12-02 | verified |

## Packages
| ecosystem | package | versions | advisory | source | added | status |
|---|---|---|---|---|---|---|
| npm | example-pkg | 1.2.3, 1.2.4 | MAL-2025-1234 | https://osv.dev/vulnerability/MAL-2025-1234 | 2026-12-02 | verified |
|npm|weird   spacing|1.0.0|-|https://example.com/r|2026-12-02|unverified|

## Domains
| indicator | type | source | added | status |
|---|---|---|---|---|
| evil.example.com | domain | https://urlhaus.abuse.ch/url/1/ | 2026-12-02 | unverified |

## Notes
Humans may write here.
| not | a | schema | table |

## YARA
```yara
rule Vigil_Example {{
  meta: source = "https://x" added = "2026-12-02" status = "verified"
  strings: $a = "malicious-marker-string"
  condition: $a
}}
## not a heading, inside a fence
```
"""


def fixture(name):
    return json.loads((FIX / name).read_text())


def fake_vigil(tmp_path, code, name="vigil"):
    p = tmp_path / name
    p.write_text(f"#!/bin/sh\necho 'line 3: fake error' >&2\nexit {code}\n")
    p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return p


@pytest.fixture(autouse=True)
def _gate_ok(tmp_path_factory, monkeypatch):
    """Default: a validator that accepts everything, so tests never depend on the real scanner."""
    monkeypatch.setenv("VIGIL_BIN", str(fake_vigil(tmp_path_factory.mktemp("bin"), 0)))
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)


@pytest.fixture
def intel(tmp_path):
    p = tmp_path / "vulnerabilities.md"
    p.write_text(SAMPLE)
    return p


def mock_client(csv_text=None, ghsa=None, ghsa_status=200, osv_status=200):
    """httpx client whose transport serves OSV csv + records, and GHSA, from memory."""
    vulns = {v["id"]: v for v in (fixture(f) for f in ("osv_mal_versions.json", "osv_mal_unbounded.json", "osv_mal_bounded.json"))}
    if csv_text is None:
        csv_text = ("2026-12-02T13:00:00.0Z,GHSA-qqmv-5p3g-px89\n"
                    "2026-12-02T12:45:07.528220083Z,MAL-2026-20962\n"
                    "2026-12-02T12:45:07.33475882Z,MAL-2026-19224\n"
                    "2026-12-02T12:45:07.333881673Z,MAL-2026-16355\n"
                    "2026-12-01T01:00:00.0Z,MAL-2026-OLD\n")

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "osv-vulnerabilities.storage.googleapis.com":
            return httpx.Response(osv_status, text=csv_text)
        if req.url.host == "api.osv.dev":
            vid = req.url.path.rsplit("/", 1)[1]
            return httpx.Response(200, json=vulns[vid]) if vid in vulns else httpx.Response(404)
        if req.url.host == "api.github.com":
            return httpx.Response(ghsa_status, json=ghsa if ghsa is not None else fixture("ghsa_malware.json"))
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))
