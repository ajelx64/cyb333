# file: tests/conftest.py
"""Shared test fixtures: sample Nmap output and an offline stand-in for the HTTP client.

Tests never touch the network; FakeHttp answers NVD, EPSS, and KEV requests from fixed data.
"""

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def nmap_xml() -> str:
    """Return the sample Nmap XML: two open ports with vulners output, one closed port."""
    return (FIXTURES / "nmap_vulners.xml").read_text(encoding="utf-8")
