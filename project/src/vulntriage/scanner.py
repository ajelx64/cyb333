# file: src/vulntriage/scanner.py
"""Run Nmap with the vulners script and turn its XML into Finding records.

Profile: -sT (TCP connect, no root needed), -sV (version banners, which vulners maps to
CVEs), -T3 (Nmap's default timing), --max-rate 100 (caps probes per second so remote scans
stay gentle). Called by cli.py. Depends on: Nmap on PATH, models.Finding.
"""

from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from .models import Finding

BASE_ARGS = ["-sT", "-sV", "-T3", "--max-rate", "100", "--script", "vulners"]


class ScanError(Exception):
    """Nmap is missing or exited with an error (CLI exit code 1)."""


def build_command(targets: list[str], xml_out: Path, ports: str | None = None) -> list[str]:
    """Return the exact Nmap argument list; dry runs print it verbatim."""
    cmd = ["nmap", *BASE_ARGS]
    if ports:
        cmd += ["-p", ports]
    cmd += ["-oX", str(xml_out)]
    return [*cmd, "--", *targets]


def nmap_version() -> str:
    """Return Nmap's version line, or raise ScanError with install steps if Nmap is missing."""
    if shutil.which("nmap") is None:
        raise ScanError("nmap is not installed. Install it with: sudo apt install nmap")
    out = subprocess.run(["nmap", "--version"], capture_output=True, text=True, check=False)
    return out.stdout.splitlines()[0] if out.stdout else "unknown"


def run_scan(cmd: list[str]) -> None:
    """Execute Nmap and raise ScanError with Nmap's own message if it fails."""
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise ScanError(f"nmap exited with {result.returncode}: {result.stderr.strip()}")


def host_counts(xml_text: str) -> tuple[int, int]:
    """Return (hosts that responded, hosts scanned); raise ScanError if none responded.

    Nmap exits 0 even when every target is down, so without this check an unreachable host
    would produce a report that says no vulnerabilities were found.
    """
    try:
        hosts = ET.fromstring(xml_text).find("runstats/hosts")
    except ET.ParseError as exc:
        raise ScanError(f"Nmap's XML output is incomplete: {exc}") from None
    if hosts is None:
        raise ScanError("Nmap's XML output has no host summary, so the scan did not finish")
    up, total = int(hosts.get("up", "0")), int(hosts.get("total", "0"))
    if up == 0:
        raise ScanError("no target responded, so nothing was assessed. Check the address and the network")
    return up, total


def parse_nmap_xml(xml_text: str) -> list[Finding]:
    """Return one Finding per (host, port, CVE) found by vulners on open ports."""
    root = ET.fromstring(xml_text)
    found: dict[tuple[str, int, str], Finding] = {}
    for host in root.iter("host"):
        ip = host.find("address").get("addr", "")
        name_el = host.find("hostnames/hostname")
        hostname = name_el.get("name", "") if name_el is not None else ""
        for port in host.iter("port"):
            if port.find("state").get("state") != "open":
                continue
            script = port.find("script[@id='vulners']")
            if script is None:
                continue
            svc = port.find("service")
            for table in script.iter("table"):
                row = {e.get("key"): e.text for e in table.findall("elem")}
                if row.get("type") != "cve":
                    continue
                f = Finding(
                    host=ip,
                    hostname=hostname,
                    port=int(port.get("portid")),
                    service=svc.get("name", ""),
                    product=svc.get("product", ""),
                    version=svc.get("version", ""),
                    cve=row["id"],
                )
                found.setdefault(f.key(), f)
    return list(found.values())
