"""tools/build_report.py --publish-live / --restore-golden (designer, 2026-11-28).

--render --publish wrote dashboard/public/report/ (the source of the next build) while the live
server serves dashboard/dist/: the running dashboard never showed the new report. Now one
command puts a report folder into dist/report/ and another puts the committed report back.
Static files only: no AI call, nothing under data/golden/ written, the live server's code
version unchanged, the server not restarted (its run history, i.e. the Battle tabs, survives).
The golden report folder is committed, non-test evidence (read only here)."""

from __future__ import annotations

import hashlib
import http.client
import json
import shutil
import subprocess
import sys

import pytest

from live_fakes import PRICES, lab, play  # noqa: F401 (fixture)
from llm_fakes import REPO
from liveserver import server as S
from tools import build_report as B

GOLDEN = REPO / "data" / "golden" / "analyst-report-7"
FILES = ("report.html", "brief.html", "report.js", "brief.pdf", "report.pdf")


def _tree(p):
    return {str(f.relative_to(p)): hashlib.sha256(f.read_bytes()).hexdigest()
            for f in sorted(p.rglob("*")) if f.is_file()}


def _committed(name: str) -> bytes:
    """The committed dashboard copy (git HEAD), whatever the working tree holds right now."""
    return subprocess.run(["git", "show", f"HEAD:dashboard/dist/report/{name}"], cwd=REPO,
                          capture_output=True, check=True).stdout


def _new_report(tmp_path, pdfs=False, rid="report-20261129T041705Z-test"):
    """A report folder: the golden one's rendered files under a new report id."""
    f = tmp_path / rid
    f.mkdir()
    for n in ("report.html", "brief.html", "grounding_result.json"):
        shutil.copyfile(GOLDEN / n, f / n)
    meta = json.loads((GOLDEN / "meta.json").read_text())
    meta.update(report_id=rid, date="2026-11-29")
    (f / "meta.json").write_text(json.dumps(meta))
    if pdfs:
        for n in B.PDF_NAMES:
            (f / n).write_bytes(b"%PDF-1.4 test " + n.encode())
    return f


def _golden_dist(tmp_path):
    d = tmp_path / "dist" / "report"
    d.mkdir(parents=True)
    for n in FILES:
        (d / n).write_bytes(_committed(n))
    return d


def _report_js(d) -> dict:
    t = (d / "report.js").read_text()
    return json.loads(t[t.index("=") + 1:].strip().rstrip(";"))


@pytest.fixture
def no_ai(monkeypatch):
    """Any AI client construction fails the test: neither command may reach a provider."""
    def boom(*a, **k):
        raise AssertionError("an AI client was built")
    monkeypatch.setattr(B.lc, "LLMClient", boom)


def test_publish_live_shows_the_report_and_says_what_it_wrote(tmp_path, no_ai):
    live = _golden_dist(tmp_path)
    folder = _new_report(tmp_path)
    before = _tree(folder)
    out = []
    assert B.publish_live(folder, live, out=out.append) == 0
    js = _report_js(live)
    assert js["meta"]["report_id"] == "report-20261129T041705Z-test" and js["meta"]["pdfs"] is False
    assert (live / "report.html").read_text() == (folder / "report.html").read_text()
    assert (live / "brief.html").read_text() == (folder / "brief.html").read_text()
    assert not (live / "brief.pdf").exists() and not (live / "report.pdf").exists()  # no stale PDFs
    assert _tree(folder) == before  # the source folder is only read (no re-render)
    text = "\n".join(out)
    assert out[0].startswith("published report-20261129T041705Z-test (analyst gpt-6.1-sol")
    for n in ("report.html", "brief.html", "report.js"):
        assert f"  wrote   {live / n}" in out, n
    for n in B.PDF_NAMES:
        assert any(ln.startswith(f"  removed {live / n}") for ln in out), n
    assert "removed" in text and "Reload the dashboard page" in text and "--restore-golden" in text


def test_publish_live_copies_the_reports_own_pdfs(tmp_path, no_ai):
    live = _golden_dist(tmp_path)
    folder = _new_report(tmp_path, pdfs=True)
    B.publish_live(folder, live, out=lambda s: None)
    assert "pdfs" not in _report_js(live)["meta"]
    for n in B.PDF_NAMES:
        assert (live / n).read_bytes() == (folder / n).read_bytes()


def test_restore_golden_is_byte_for_byte_the_committed_report(tmp_path, no_ai):
    live = _golden_dist(tmp_path)
    public = tmp_path / "public" / "report"
    B.publish_live(_new_report(tmp_path), live, out=lambda s: None)
    golden_before = _tree(GOLDEN)
    out = []
    assert B.restore_golden(live, public, out=out.append) == 0
    for d in (live, public):
        for n in FILES:
            assert (d / n).read_bytes() == _committed(n), (d, n)
    assert _tree(GOLDEN) == golden_before  # read only
    assert out[0].startswith("restored the golden report report-20261125T025425Z-832d")


@pytest.mark.parametrize("break_it, why", [
    (lambda f: (f / "brief.html").unlink(), "missing brief.html"),
    (lambda f: (f / "grounding_result.json").write_text('{"ok": false}'), "grounding check did not pass"),
])
def test_publish_live_refuses_an_unpublishable_folder_and_writes_nothing(tmp_path, break_it, why, no_ai):
    live = _golden_dist(tmp_path)
    folder = _new_report(tmp_path)
    break_it(folder)
    before = _tree(live)
    with pytest.raises(B.ReportFolderError, match=why):
        B.publish_live(folder, live, out=lambda s: None)
    assert _tree(live) == before


def test_neither_command_writes_under_data_golden(tmp_path, no_ai):
    before = _tree(GOLDEN)
    with pytest.raises(B.ReportFolderError, match="data/golden"):
        B.publish_live(_new_report(tmp_path), GOLDEN, out=lambda s: None)
    with pytest.raises(B.ReportFolderError, match="data/golden"):
        B.restore_golden(tmp_path / "x", GOLDEN / "sub", out=lambda s: None)
    assert _tree(GOLDEN) == before


def test_cli_publish_live_and_restore_golden(tmp_path, monkeypatch, capsys, no_ai):
    live = _golden_dist(tmp_path)
    monkeypatch.setattr(B, "LIVE_REPORT", live)
    monkeypatch.setattr(B, "DASH_REPORT", tmp_path / "public" / "report")
    folder = _new_report(tmp_path)
    assert B.main(["--publish-live", str(folder)]) == 0
    assert "published report-20261129T041705Z-test" in capsys.readouterr().out
    assert B.main(["--restore-golden"]) == 0
    assert "restored the golden report" in capsys.readouterr().out
    assert (live / "report.js").read_bytes() == _committed("report.js")
    (folder / "brief.html").unlink()
    assert B.main(["--publish-live", str(folder)]) == 1
    assert capsys.readouterr().out.startswith("STOP: ")


def _get(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, body


def _code_version() -> str:
    return subprocess.run([sys.executable, "-m", "liveserver", "--code-version"], cwd=REPO,
                          capture_output=True, text=True, check=True).stdout.strip()


def test_a_running_live_server_serves_it_with_its_version_and_runs_unchanged(lab, tmp_path, monkeypatch):
    """The real live server: publish and restore change what /report/report.js serves, not
    /version (on disk: `python -m liveserver --code-version`), and the server keeps its run."""
    live_dir, runs, transcript = lab
    dist = tmp_path / "dist"
    report = _golden_dist(tmp_path)
    (dist / "index.html").write_text("<!doctype html>")
    srv = S.LiveServer(port=0, live_dir=live_dir, runs_dir=runs, transcript=transcript, dist=dist,
                       prices=PRICES, interval=0.002, keepalive_s=0.1).start()
    try:
        play(lab)  # the fake match (fake provider); from here on no AI client may be built
        monkeypatch.setattr(B.lc, "LLMClient", lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("an AI client was built")))
        disk_before, served_before = _code_version(), _get(srv.port, "/version")[1]
        runs_before = [e["match_id"] for e in srv.log.since(None) if e["type"] == "match_started"]
        assert runs_before
        B.publish_live(_new_report(tmp_path), report, out=lambda s: None)
        assert b"report-20261129T041705Z-test" in _get(srv.port, "/report/report.js")[1]
        assert _get(srv.port, "/report/brief.pdf")[0] == 404
        assert _get(srv.port, "/version")[1] == served_before and _code_version() == disk_before
        B.restore_golden(report, tmp_path / "public" / "report", out=lambda s: None)
        assert _get(srv.port, "/report/report.js")[1] == _committed("report.js")
        assert _get(srv.port, "/version")[1] == served_before and _code_version() == disk_before
        # same server, same history: the runs already shown stay
        assert [e["match_id"] for e in srv.log.since(None) if e["type"] == "match_started"] == runs_before
    finally:
        srv.close()
