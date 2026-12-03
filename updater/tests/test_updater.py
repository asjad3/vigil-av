import json
from datetime import datetime, timezone

import pytest

from conftest import SAMPLE, SHA, fake_vigil, fixture, mock_client
from vigil_updater import feeds, llm
from vigil_updater.__main__ import main
from vigil_updater.mdio import TEMPLATE, Doc, Domain, Hash, Package
from vigil_updater.merge import merge

TODAY = "2026-12-03"


def pkg(name="p", versions="*", adv="MAL-1", status="verified"):
    return Package("npm", name, versions, adv, "https://osv.dev/vulnerability/" + adv, TODAY, status)


# ---- mdio ---------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [SAMPLE, SAMPLE.rstrip("\n"), SAMPLE.replace("\n", "\r\n"), TEMPLATE, SAMPLE + "\n\n"])
def test_roundtrip_is_lossless(text):
    assert Doc.parse(text).to_text() == text


def test_parse_reads_rows_and_yara_and_fence_heading():
    doc = Doc.parse(SAMPLE)
    assert [s.title for s in doc.sections] == ["Hashes", "Packages", "Domains", "Notes", "YARA"]
    assert doc.rows("Packages")[1].cells["package"] == "weird   spacing"
    assert doc.yara_rule_names() == {"Vigil_Example"}
    assert doc.updated == datetime(2026, 12, 2, 9, 0, tzinfo=timezone.utc)


def test_append_and_promote_touch_only_target_lines():
    doc = Doc.parse(SAMPLE)
    doc.append_row(pkg("new-pkg"))
    doc.set_status("Packages", doc.rows("Packages")[1], "verified")
    doc.updated = datetime(2026, 12, 3, tzinfo=timezone.utc)
    old, new = SAMPLE.splitlines(), doc.to_text().splitlines()
    assert [l for l in new if l not in old] == [
        "<!-- vigil:updated=2026-12-03T00:00:00Z -->",
        "| npm | weird   spacing | 1.0.0 | - | https://example.com/r | 2026-12-02 | verified |",
        "| npm | new-pkg | * | MAL-1 | https://osv.dev/vulnerability/MAL-1 | 2026-12-03 | verified |",
    ]
    assert len(new) == len(old) + 1
    assert "## Notes\nHumans may write here.\n| not | a | schema | table |" in doc.to_text()


def test_missing_sections_are_created_in_order():
    text = "# T\n<!-- vigil:schema=1 -->\n\n## Packages\n| ecosystem | package | versions | advisory | source | added | status |\n|---|---|---|---|---|---|---|\n\n## YARA\n```yara\n```\n"
    doc = Doc.parse(text)
    doc.append_row(Hash(SHA, "Vigil.X", "https://x", TODAY))
    doc.append_row(Domain("a.example", "domain", "https://x", TODAY))
    assert [s.title for s in doc.sections] == ["Hashes", "Packages", "Domains", "YARA"]
    assert Doc.parse(doc.to_text()).rows("Domains")[0].cells["indicator"] == "a.example"
    assert doc.to_text().endswith("```yara\n```\n")


# ---- merge --------------------------------------------------------------------------------

def test_dedupe_by_spec_keys():
    doc = Doc.parse(SAMPLE)
    stats = merge(doc, [
        Hash(SHA.upper(), "Vigil.Other", "https://x", TODAY),                      # same sha256
        Package("npm", "example-pkg", "1.2.3, 1.2.4", "MAL-2025-1234", "https://x", TODAY),  # same key
        Domain("EVIL.example.com", "domain", "https://x", TODAY),                  # same indicator
        pkg("fresh", adv="MAL-9"), pkg("fresh", adv="MAL-9"),                      # dup inside batch
        Hash("b" * 64, "Vigil.New", "https://x", TODAY),
    ])
    assert (stats.packages, stats.hashes, stats.domains, stats.promoted) == (1, 1, 0, 0)
    assert stats.message() == "intel: +1 packages, +1 hashes, +0 domains"


def test_package_already_covered_by_existing_row_is_skipped():
    doc = Doc.parse(SAMPLE)
    s = merge(doc, [pkg("example-pkg", "1.2.3", "GHSA-x"), pkg("example-pkg", "9.9.9", "GHSA-y")])
    assert s.packages == 1 and "9.9.9" in doc.to_text() and "GHSA-x" not in doc.to_text()


def test_unverified_to_verified_promotion():
    doc = Doc.parse(SAMPLE)
    stats = merge(doc, [pkg("weird   spacing", "*", "MAL-77"),
                        Domain("evil.example.com", "domain", "https://x", TODAY, "verified")])
    rows = {r.cells["package"]: r.cells["status"] for r in doc.rows("Packages")}
    assert rows["weird   spacing"] == "verified"
    assert doc.rows("Domains")[0].cells["status"] == "verified"
    assert stats.promoted == 2 and stats.changed
    # a verified single version does not launder an unverified "every version" claim
    doc = Doc.parse(SAMPLE)
    s = merge(doc, [pkg("weird   spacing", "9.9.9", "GHSA-z")])
    rows = [r.cells for r in doc.rows("Packages") if r.cells["package"] == "weird   spacing"]
    assert s.promoted == 0 and s.packages == 1 and {r["status"] for r in rows} == {"unverified", "verified"}
    # an unverified item never demotes or promotes
    assert merge(doc, [Domain("evil.example.com", "domain", "https://x", TODAY, "unverified")]).changed is False


# ---- feeds --------------------------------------------------------------------------------

def test_parse_osv_fixtures():
    rows = feeds.parse_osv_vuln(fixture("osv_mal_versions.json"), TODAY)
    assert len(rows) == 1
    assert rows[0].versions.split(", ") == ["0.1.2", "0.2.3", "0.2.4", "0.4.3", "0.4.5", "0.10.0"]
    assert (rows[0].advisory, rows[0].status, rows[0].source) == (
        "MAL-2026-16355", "verified", "https://osv.dev/vulnerability/MAL-2026-16355")
    assert feeds.parse_osv_vuln(fixture("osv_mal_unbounded.json"), TODAY)[0].versions == "*"
    assert feeds.parse_osv_vuln(fixture("osv_mal_bounded.json"), TODAY) == []  # bounded, non-npm skipped


def test_parse_ghsa_fixture():
    rows = {r.package: r for r in feeds.parse_ghsa(fixture("ghsa_malware.json"), TODAY)}
    assert set(rows) == {"wagmi_util", "exact-pkg"}  # bounded + withdrawn skipped
    assert rows["wagmi_util"].versions == "*" and rows["exact-pkg"].versions == "1.2.3"
    assert rows["wagmi_util"].advisory == "GHSA-m6qj-9p3j-cq9x"
    assert rows["wagmi_util"].source == "https://github.com/advisories/GHSA-m6qj-9p3j-cq9x"


def test_parse_abusech():
    hashes = feeds.parse_malwarebazaar({"query_status": "ok", "data": [
        {"sha256_hash": "C" * 64, "signature": "Evil Stealer!"}, {"sha256_hash": "short"}]}, TODAY)
    assert [(h.sha256, h.name) for h in hashes] == [("c" * 64, "Vigil.MB.Evil_Stealer.cccccccc")]
    doms = feeds.parse_urlhaus({"query_status": "ok", "urls": [
        {"host": "bad.example.net", "url_status": "online", "id": 5},
        {"host": "1.2.3.4", "url_status": "online", "id": 6},
        {"host": "raw.githubusercontent.com", "url_status": "online", "id": 7},
        {"host": "gone.example.org", "url_status": "offline", "id": 8}]}, TODAY)
    assert [(d.indicator, d.type, d.status) for d in doms] == [
        ("bad.example.net", "domain", "unverified"), ("1.2.3.4", "ip", "unverified")]


# ---- ingest-llm ---------------------------------------------------------------------------

def test_ingest_llm_forces_unverified_and_drops_bad_items(tmp_path, intel, caplog):
    f = tmp_path / "scout.json"
    f.write_text(json.dumps({"items": [
        {"kind": "package", "ecosystem": "npm", "package": "@scope/evil", "versions": ["1.0.1"], "source": "https://blog.example/x", "status": "verified"},
        {"kind": "hash", "sha256": "d" * 64, "name": "Trojan.Foo", "source": "https://blog.example/h", "status": "verified"},
        {"kind": "domain", "indicator": "C2.Evil.example", "type": "domain", "source": "http://blog.example/d"},
        {"kind": "package", "package": "no-source", "versions": ["1.0.0"]},
        {"kind": "package", "package": "ftp-source", "source": "ftp://x/y"},
        {"kind": "hash", "sha256": "xyz", "source": "https://blog.example/bad"},
        {"kind": "hash", "sha256": "e" * 63, "source": "https://blog.example/bad"},
        {"kind": "yara", "source": "https://blog.example/y"},
        {"kind": "domain", "indicator": "bad|pipe.example", "source": "https://blog.example/z"},
    ]}))
    assert main(["ingest-llm", str(f), "--intel", str(intel)]) == 0
    doc = Doc.parse(intel.read_text())
    added = [r.cells for t in ("Hashes", "Packages", "Domains") for r in doc.rows(t) if r.cells["status"] == "unverified"
             and r.cells.get("package") != "weird   spacing" and r.cells.get("indicator") != "evil.example.com"]
    assert len(added) == 3 and all(c["status"] == "unverified" for c in added)
    assert {c.get("package") or c.get("name") or c.get("indicator") for c in added} == {"@scope/evil", "Vigil.Trojan.Foo", "c2.evil.example"}
    assert caplog.text.count("dropped item") == 6
    assert "[llm" not in intel.read_text()


def test_ingest_llm_bad_file_exits_2(tmp_path, intel):
    f = tmp_path / "bad.json"
    f.write_text("not json")
    before = intel.read_bytes()
    assert main(["ingest-llm", str(f), "--intel", str(intel)]) == 2
    assert intel.read_bytes() == before


# ---- validate gate ------------------------------------------------------------------------

def test_validate_gate_blocks_write_when_validator_exits_2(tmp_path, intel, monkeypatch):
    monkeypatch.setenv("VIGIL_BIN", str(fake_vigil(tmp_path, 2, "bad-vigil")))
    state = tmp_path / "state.json"
    before = intel.read_bytes()
    assert main(["run", "--intel", str(intel), "--state", str(state)], client=mock_client()) == 2
    assert intel.read_bytes() == before
    assert not state.exists()  # cursor not advanced, retried next run
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith(".vigil-intel")] == []
    f = tmp_path / "s.json"
    f.write_text(json.dumps({"items": [{"kind": "package", "package": "x", "source": "https://a.example"}]}))
    assert main(["ingest-llm", str(f), "--intel", str(intel)]) == 2
    assert intel.read_bytes() == before


def test_validate_gate_passes_with_good_validator(tmp_path, intel):
    assert main(["run", "--intel", str(intel), "--state", str(tmp_path / "s.json")], client=mock_client()) == 0
    assert intel.read_bytes() != SAMPLE.encode()


# ---- run ----------------------------------------------------------------------------------

def test_run_end_to_end_with_mocked_http(tmp_path, intel, capsys):
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"last_run": "2026-12-01T12:00:00Z"}))
    assert main(["run", "--intel", str(intel), "--state", str(state)], client=mock_client()) == 0
    doc = Doc.parse(intel.read_text())
    pk = {r.cells["package"]: r.cells for r in doc.rows("Packages")}
    assert set(pk) == {"example-pkg", "weird   spacing", "gemini-computer-use", "remote-harness-mcp", "wagmi_util", "exact-pkg"}
    assert pk["gemini-computer-use"]["status"] == "verified" and pk["remote-harness-mcp"]["versions"] == "*"
    assert doc.updated > datetime(2026, 12, 2, 9, 0, tzinfo=timezone.utc)  # bumped
    assert doc.yara_rule_names() == {"Vigil_Example"} and "## Notes" in intel.read_text()
    st = json.loads(state.read_text())
    assert st["osv_cursor"].startswith("2026-12-02T12:45:07.528220") and "last_run" in st
    out = capsys.readouterr().out
    assert "intel: +4 packages, +0 hashes, +0 domains" in out
    # idempotent: second run adds nothing and leaves the file alone
    snapshot = intel.read_bytes()
    assert main(["run", "--intel", str(intel), "--state", str(state)], client=mock_client()) == 0
    assert intel.read_bytes() == snapshot


def test_one_failing_feed_does_not_fail_the_run(tmp_path, intel):
    state = tmp_path / "state.json"
    assert main(["run", "--intel", str(intel), "--state", str(state)], client=mock_client(ghsa_status=500)) == 0
    names = {r.cells["package"] for r in Doc.parse(intel.read_text()).rows("Packages")}
    assert "remote-harness-mcp" in names and "wagmi_util" not in names
    # and the other way around: OSV dead, GHSA still lands, OSV cursor is not advanced
    state.unlink()
    assert main(["run", "--intel", str(intel), "--state", str(state)], client=mock_client(osv_status=503)) == 0
    assert "wagmi_util" in intel.read_text() and "osv_cursor" not in json.loads(state.read_text())


def test_all_feeds_failing_exits_1(tmp_path, intel):
    before = intel.read_bytes()
    c = mock_client(osv_status=500, ghsa_status=500)
    assert main(["run", "--intel", str(intel), "--state", str(tmp_path / "s.json")], client=c) == 1
    assert intel.read_bytes() == before


def test_dry_run_writes_nothing(tmp_path, intel, capsys):
    state = tmp_path / "state.json"
    before = intel.read_bytes()
    assert main(["run", "--dry-run", "--intel", str(intel), "--state", str(state)], client=mock_client()) == 0
    assert intel.read_bytes() == before and not state.exists()
    assert "(dry-run)" in capsys.readouterr().out
    assert sorted(p.name for p in tmp_path.iterdir()) == ["vulnerabilities.md"]


def test_osv_cap_processes_oldest_first_and_advances_cursor():
    csv = "".join(f"2026-12-02T10:0{i}:00Z,MAL-2026-OLD{i}\n" for i in (3, 2, 1))
    seen = []

    import httpx

    def handler(req):
        if req.url.host.startswith("osv-vulnerabilities"):
            return httpx.Response(200, text=csv)
        seen.append(req.url.path.rsplit("/", 1)[1])
        return httpx.Response(200, json={"id": "x", "affected": []})

    c = httpx.Client(transport=httpx.MockTransport(handler))
    _, cur = feeds.fetch_osv(c, datetime(2026, 12, 1, tzinfo=timezone.utc), TODAY, cap=2)
    assert sorted(seen) == ["MAL-2026-OLD1", "MAL-2026-OLD2"]
    assert cur == datetime(2026, 12, 2, 10, 2, tzinfo=timezone.utc)


def test_commit_flag_commits_intel_and_state(tmp_path, intel, monkeypatch):
    import subprocess
    for k, v in {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}.items():
        monkeypatch.setenv(k, v)
    git = lambda *a: subprocess.run(["git", *a], cwd=tmp_path, capture_output=True, text=True, check=True).stdout
    git("init", "-q")
    git("add", "."), git("commit", "-qm", "init")
    state = tmp_path / "state.json"
    assert main(["run", "--commit", "--intel", str(intel), "--state", str(state)], client=mock_client()) == 0
    assert git("log", "-1", "--format=%s").strip() == "intel: +4 packages, +0 hashes, +0 domains"
    assert set(git("show", "--name-only", "--format=").split()) == {"vulnerabilities.md", "state.json"}
    assert git("status", "--porcelain").strip() == ""


def test_commit_body_explains_what_the_run_checked(tmp_path, intel, monkeypatch):
    import subprocess
    for k, v in {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    git = lambda *a: subprocess.run(["git", *a], cwd=tmp_path, capture_output=True, text=True, check=True).stdout
    git("init", "-q"), git("add", "."), git("commit", "-qm", "init")

    def report():
        line = next(l for l in git("log", "-1", "--format=%b").splitlines() if l.startswith("vigil-run: "))
        return json.loads(line.removeprefix("vigil-run: "))

    state = tmp_path / "state.json"
    assert main(["run", "--commit", "--intel", str(intel), "--state", str(state)], client=mock_client(ghsa_status=500)) == 0
    r = report()
    by = {s["name"]: s for s in r["sources"]}
    assert r["kind"] == "feeds" and set(by) == {"OSV malicious packages", "GitHub malware advisories", "abuse.ch"}
    assert by["OSV malicious packages"]["status"] == "ok" and by["OSV malicious packages"]["new"] >= 1
    assert by["GitHub malware advisories"]["status"] == "failed" and by["GitHub malware advisories"]["new"] == 0
    assert by["abuse.ch"]["status"] == "skipped"

    f = tmp_path / "scout.json"
    f.write_text(json.dumps({
        "items": [{"kind": "package", "package": "agent-found", "versions": ["1.0.0"], "source": "https://blog.example/p"}],
        "searches": [{"query": "npm malware today", "found": "1 relevant post"},
                     {"url": "javascript:alert(1)", "query": ""}, "junk"]}))
    assert main(["ingest-llm", str(f), "--commit", "--intel", str(intel)]) == 0
    r = report()
    assert r["kind"] == "agent" and r["sources"][0]["new"] == 1
    assert r["searches"] == [{"query": "npm malware today", "url": "", "found": "1 relevant post"}]
