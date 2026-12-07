# file: tests/test_scanner.py
"""Nmap command construction, XML parsing, and the missing-Nmap message."""

import pytest

from vulntriage import scanner
from vulntriage.scanner import ScanError, build_command, parse_nmap_xml


def test_build_command_is_unprivileged_and_rate_limited(tmp_path):
    """The command uses the connect scan profile and never privileged or noisy options."""
    cmd = build_command(["192.168.56.10"], tmp_path / "scan.xml", ports="22,80")
    assert cmd[:8] == ["nmap", "-sT", "-sV", "-T3", "--max-rate", "100", "--script", "vulners"]
    assert cmd[-1] == "192.168.56.10"
    assert cmd[cmd.index("-p") + 1] == "22,80"
    assert "-sS" not in cmd and "-O" not in cmd and "-sU" not in cmd


def test_parse_extracts_unique_cves_on_open_ports(nmap_xml):
    """Only CVE IDs on open ports are kept; repeats and non-CVE advisories are dropped."""
    findings = parse_nmap_xml(nmap_xml)
    assert sorted((f.port, f.cve) for f in findings) == [(22, "CVE-2023-38408"), (80, "CVE-2021-41773")]
    ssh = next(f for f in findings if f.port == 22)
    assert (ssh.host, ssh.hostname, ssh.service, ssh.product, ssh.version) == (
        "192.168.56.10", "lab-server.local", "ssh", "OpenSSH", "7.4",
    )


def test_missing_nmap_gives_install_hint(monkeypatch):
    """Without Nmap the error tells the user how to install it."""
    monkeypatch.setattr(scanner.shutil, "which", lambda name: None)
    with pytest.raises(ScanError, match="apt install nmap"):
        scanner.nmap_version()


def test_targets_follow_end_of_options_marker(tmp_path):
    """Targets come after "--", so Nmap can never read one as an option."""
    cmd = build_command(["192.168.56.10", "lab-server.local"], tmp_path / "scan.xml")
    assert cmd[-3:] == ["--", "192.168.56.10", "lab-server.local"]


