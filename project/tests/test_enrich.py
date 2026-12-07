# file: tests/test_enrich.py
"""Enrichment from KEV, EPSS, and NVD: happy path, dead source, caching, and key handling."""

from conftest import nvd_record

from vulntriage.enrich import KEV_URL, NVD_URL, Cache, enrich, nvd_cvss
from vulntriage.models import Finding


def no_sleep(_seconds):
    """Skip real waiting in tests."""


def findings():
    """Return one finding the fixtures know as KEV-listed and one they do not."""
    return [
        Finding(host="h", port=80, cve="CVE-2021-41773"),
        Finding(host="h", port=22, cve="CVE-2023-38408"),
    ]


def test_enrich_fills_all_sources(tmp_path, fake_http):
    """KEV, EPSS, and CVSS land on the right findings; missing EPSS flags incomplete."""
    out, status = enrich(findings(), Cache(tmp_path), fake_http(), sleep=no_sleep)
    apache, ssh = out
    assert (apache.kev, apache.kev_due_date, apache.epss, apache.cvss) == (True, "2021-11-17", 0.94, 7.5)
    assert (ssh.kev, ssh.epss, ssh.cvss) == (False, None, 9.8)
    assert apache.incomplete is False and ssh.incomplete is True
    assert status["kev"]["ok"] and status["epss"]["ok"] and status["nvd"]["ok"]
    assert status["kev"]["fetched_at"] and status["nvd"]["fetched_live"] == 2


def test_dead_source_marks_unknown_but_keeps_findings(tmp_path, fake_http):
    """A failed KEV download leaves kev unknown on every finding and reports the failure."""
    out, status = enrich(findings(), Cache(tmp_path), fake_http(down={KEV_URL}), sleep=no_sleep)
    assert len(out) == 2
    assert all(f.kev is None and f.incomplete for f in out)
    assert status["kev"]["ok"] is False


def test_second_run_uses_cache(tmp_path, fake_http):
    """A second run within the cache lifetimes makes no HTTP calls."""
    cache = Cache(tmp_path)
    enrich(findings(), cache, fake_http(), sleep=no_sleep)
    http = fake_http()
    _, status = enrich(findings(), cache, http, sleep=no_sleep)
    assert http.calls == []
    assert status["kev"]["origin"] == "cache" and status["nvd"]["from_cache"] == 2


def test_expired_cache_refetches(tmp_path, fake_http):
    """Cached KEV data older than one day is fetched again."""
    now = [1_000_000.0]
    cache = Cache(tmp_path, clock=lambda: now[0])
    enrich(findings(), cache, fake_http(), sleep=no_sleep)
    now[0] += 2 * 86400
    http = fake_http()
    enrich(findings(), cache, http, sleep=no_sleep)
    assert any(url == KEV_URL for url, _, _ in http.calls)


def test_nvd_key_sent_as_header_and_never_in_status(tmp_path, fake_http):
    """The NVD key travels only in the request header, never in recorded status."""
    http = fake_http()
    _, status = enrich(findings(), Cache(tmp_path), http, nvd_key="secret-key", sleep=no_sleep)
    nvd_headers = [h for url, _, h in http.calls if url == NVD_URL]
    assert nvd_headers and all(h == {"apiKey": "secret-key"} for h in nvd_headers)
    assert "secret-key" not in str(status)


def test_nvd_cvss_picks_available_version_and_handles_empty():
    """Any CVSS version present is used; an empty record yields unknown."""
    assert nvd_cvss(nvd_record(5.0, "cvssMetricV2")) == (5.0, "CVSS:3.1/AV:N")
    assert nvd_cvss({"vulnerabilities": []}) == (None, None)
