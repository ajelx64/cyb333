# file: tests/conftest.py
"""Shared test fixtures: sample Nmap output and an offline stand-in for the HTTP client.

Tests never touch the network; FakeHttp answers NVD, EPSS, and KEV requests from fixed data.
"""

from pathlib import Path

import pytest

from vulntriage.enrich import EPSS_URL, KEV_URL

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def nmap_xml() -> str:
    """Return the sample Nmap XML: two open ports with vulners output, one closed port."""
    return (FIXTURES / "nmap_vulners.xml").read_text(encoding="utf-8")


KEV = {
    "catalogVersion": "2026.11.27",
    "vulnerabilities": [{"cveID": "CVE-2021-41773", "dueDate": "2021-11-17"}],
}
EPSS = {"data": [{"cve": "CVE-2021-41773", "epss": "0.94", "percentile": "0.999"}]}
NVD_SCORES = {"CVE-2021-41773": 7.5, "CVE-2023-38408": 9.8}


def nvd_record(score, version="cvssMetricV31"):
    """Build a minimal NVD API 2.0 response carrying one CVSS score."""
    data = {"baseScore": score, "vectorString": "CVSS:3.1/AV:N"}
    return {"vulnerabilities": [{"cve": {"metrics": {version: [{"cvssData": data}]}}}]}


class FakeHttp:
    """Offline HTTP stand-in: answers by URL; `down` URLs fail, `bodies` URLs return odd JSON."""

    def __init__(self, down=(), bodies=None):
        """Record which endpoints fail or answer with a replacement body; start an empty call log."""
        self.down = set(down)
        self.bodies = bodies or {}
        self.calls = []

    def get_json(self, url, params=None, headers=None):
        """Return canned JSON for KEV, EPSS, or NVD, or raise for a down endpoint."""
        self.calls.append((url, params, headers))
        if url in self.down:
            raise RuntimeError(f"{url} failed after 3 attempts")
        if url in self.bodies:
            return self.bodies[url]
        if url == KEV_URL:
            return KEV
        if url == EPSS_URL:
            return EPSS
        return nvd_record(NVD_SCORES[params["cveId"]])


@pytest.fixture
def fake_http():
    """Return the FakeHttp class so tests can build instances with chosen failures."""
    return FakeHttp
