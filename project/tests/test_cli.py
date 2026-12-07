# file: tests/test_cli.py
"""CLI behavior: dry run by default, scope refusals, missing inputs, and the offline pipeline."""

from pathlib import Path

import pytest

from vulntriage import cli
from vulntriage.models import load_doc, save_doc
from vulntriage.scanner import ScanError, parse_nmap_xml

SCOPE = """[authorization]
owner = "Lab"
approved_by = "AJ"
reference = "T-1"
expires = 2099-12-31

[targets]
hosts = ["127.0.0.1"]
"""


def write_scope(tmp_path):
    """Write a valid scope file and return its path as a string."""
    path = tmp_path / "scope.toml"
    path.write_text(SCOPE, encoding="utf-8")
    return str(path)


def test_scan_is_dry_run_by_default(tmp_path, capsys):
    """Without --execute, vt prints the command and creates nothing."""
    code = cli.main(["scan", "--scope", write_scope(tmp_path), "--out-dir", str(tmp_path / "scans")])
    out = capsys.readouterr().out
    assert code == 0
    assert "nmap -sT -sV -T3 --max-rate 100 --script vulners" in out and "Dry run" in out
    assert not (tmp_path / "scans").exists()


def test_out_of_scope_target_refused(tmp_path, capsys):
    """A target missing from scope exits 2 with the reason."""
    code = cli.main(["scan", "--scope", write_scope(tmp_path), "--target", "10.9.9.9"])
    assert code == 2
    assert "not in scope" in capsys.readouterr().err


def test_missing_stage_input_is_refused(tmp_path, capsys):
    """Scoring before enrichment exits 2 and says which input is missing."""
    assert cli.main(["score", "--run-dir", str(tmp_path / "nope")]) == 2
    assert "Run the earlier stage first" in capsys.readouterr().err


def test_enrich_and_score_pipeline_offline(tmp_path, nmap_xml, fake_http, monkeypatch):
    """enrich exits 3 (one CVE lacks EPSS) and score tiers the fixture correctly."""
    run_dir = tmp_path / "scans" / "run1"
    save_doc(run_dir / "scan.json", {"scoring": {}}, parse_nmap_xml(nmap_xml))
    monkeypatch.setattr(cli, "Http", lambda: fake_http())
    monkeypatch.setattr("time.sleep", lambda _s: None)
    assert cli.main(["enrich", "--run-dir", str(run_dir), "--cache-dir", str(tmp_path / ".cache")]) == 3
    assert cli.main(["score", "--run-dir", str(run_dir)]) == 0
    meta, scored = load_doc(run_dir / "scored.json")
    assert [(f.cve, f.tier) for f in scored] == [("CVE-2021-41773", "PRI-1"), ("CVE-2023-38408", "PRI-3")]
    assert meta["thresholds"]["epss_threshold"] == 0.10


def test_target_is_normalized_before_nmap(tmp_path, capsys):
    """Nmap gets the same cleaned-up target that the scope check approved."""
    assert cli.main(["scan", "--scope", write_scope(tmp_path), "--target", " 127.0.0.1 "]) == 0
    assert "-- 127.0.0.1\n" in capsys.readouterr().out


def test_failed_scan_exits_1_with_one_line(tmp_path, capsys, monkeypatch):
    """An Nmap failure prints Nmap's reason on one line and exits 1."""
    def broken_scan(_command):
        raise ScanError("nmap exited with 1: no route")

    monkeypatch.setattr(cli, "nmap_version", lambda: "Nmap (test)")
    monkeypatch.setattr(cli, "run_scan", broken_scan)
    args = ["scan", "--scope", write_scope(tmp_path), "--out-dir", str(tmp_path / "scans"), "--execute"]
    assert cli.main(args) == 1
    assert capsys.readouterr().err == "vt: nmap exited with 1: no route\n"


def test_run_without_execute_stops_after_the_dry_run(tmp_path, monkeypatch):
    """A dry run never reaches enrichment, so it makes no network calls and writes no report."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "Http", lambda: pytest.fail("dry run tried to use the network"))
    assert cli.main(["run", "--scope", write_scope(tmp_path)]) == 0
    assert not (tmp_path / "scans").exists() and not (tmp_path / "reports").exists()


def test_run_goes_from_scan_to_report(tmp_path, nmap_xml, fake_http, monkeypatch):
    """One command produces the report, and scoring runs first so the KEV finding leads it."""
    def fake_scan(command):
        Path(command[command.index("-oX") + 1]).write_text(nmap_xml, encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "nmap_version", lambda: "Nmap (test)")
    monkeypatch.setattr(cli, "run_scan", fake_scan)
    monkeypatch.setattr(cli, "Http", lambda: fake_http())
    monkeypatch.setattr("vulntriage.enrich.NVD_DELAY_NO_KEY", 0)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    assert cli.main(["run", "--scope", write_scope(tmp_path), "--execute"]) == 3
    [report] = (tmp_path / "reports").glob("*/report.html")
    # The fixture lists the SSH finding first, so this line is only right if scoring sorted the list.
    html = report.read_text(encoding="utf-8")
    assert "Most urgent: CVE-2021-41773" in html
    assert "1 of 1" in html


def test_unreachable_target_fails_instead_of_reporting_all_clear(tmp_path, capsys, monkeypatch):
    """When no host responds, vt exits 1 and never writes a report that looks clean."""
    def scan_of_a_down_host(command):
        xml = '<nmaprun><runstats><hosts up="0" down="1" total="1"/></runstats></nmaprun>'
        Path(command[command.index("-oX") + 1]).write_text(xml, encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "nmap_version", lambda: "Nmap (test)")
    monkeypatch.setattr(cli, "run_scan", scan_of_a_down_host)
    monkeypatch.setattr(cli, "Http", lambda: pytest.fail("enrichment ran after a failed scan"))
    assert cli.main(["run", "--scope", write_scope(tmp_path), "--execute"]) == 1
    assert "no target responded" in capsys.readouterr().err
    assert not (tmp_path / "reports").exists()


def test_ctrl_c_prints_one_line(tmp_path, capsys, monkeypatch):
    """Stopping a scan with Ctrl+C exits 1 without a traceback."""
    def interrupted(_command):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "nmap_version", lambda: "Nmap (test)")
    monkeypatch.setattr(cli, "run_scan", interrupted)
    args = ["scan", "--scope", write_scope(tmp_path), "--out-dir", str(tmp_path / "scans"), "--execute"]
    assert cli.main(args) == 1
    assert capsys.readouterr().err == "vt: stopped by Ctrl+C\n"
