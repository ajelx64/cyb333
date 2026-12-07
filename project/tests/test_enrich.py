# file: tests/test_enrich.py
"""Enrichment from KEV, EPSS, and NVD: happy path, dead or malformed sources, caching, keys, retries."""

import stat

import pytest
import requests
from conftest import nvd_record

from vulntriage import enrich as enrich_module
from vulntriage.enrich import EPSS_URL, KEV_URL, NVD_URL, Cache, Http, enrich, nvd_cvss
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


# --- Added after the PR C review: damaged cache, malformed answers, unsafe IDs, pacing, retries ---


def test_corrupt_cache_file_is_a_miss_not_a_crash(tmp_path, fake_http):
    """A half-written cache file (for example after Ctrl-C) is ignored and fetched again."""
    cache = Cache(tmp_path)
    enrich(findings(), cache, fake_http(), sleep=no_sleep)
    (tmp_path / "kev" / "catalog.json").write_text('{"fetched_at": 1, "da', encoding="utf-8")
    http = fake_http()
    out, status = enrich(findings(), cache, http, sleep=no_sleep)
    assert status["kev"]["ok"] and out[0].kev is True
    assert any(url == KEV_URL for url, _, _ in http.calls)


def test_empty_kev_body_is_unknown_not_false(tmp_path, fake_http):
    """A 200 with no catalog leaves kev unknown, and the bad answer is not cached."""
    out, status = enrich(findings(), Cache(tmp_path), fake_http(bodies={KEV_URL: {}}), sleep=no_sleep)
    assert all(f.kev is None and f.incomplete for f in out)
    assert status["kev"]["ok"] is False
    assert not (tmp_path / "kev" / "catalog.json").exists()


def test_epss_failure_leaves_epss_unknown_and_uncached(tmp_path, fake_http):
    """A dead EPSS endpoint, or a body without a data list, is a failure and not "unscored"."""
    for http in (fake_http(down={EPSS_URL}), fake_http(bodies={EPSS_URL: {"status": "error"}})):
        out, status = enrich(findings(), Cache(tmp_path), http, sleep=no_sleep)
        assert status["epss"]["ok"] is False
        assert all(f.epss is None and f.incomplete for f in out)
        assert not (tmp_path / "epss").exists()


def test_malformed_cve_id_is_kept_but_never_looked_up(tmp_path, fake_http):
    """An ID such as ../../escaped stays in the results as incomplete and never becomes a path."""
    odd = Finding(host="h", port=443, cve="../../escaped")
    http = fake_http()
    out, _ = enrich([*findings(), odd], Cache(tmp_path / "cache"), http, sleep=no_sleep)
    assert out[-1] is odd and odd.incomplete and odd.kev is None
    assert all("escaped" not in str(params) for _, params, _ in http.calls)
    assert not list(tmp_path.parent.rglob("escaped*"))
    with pytest.raises(ValueError, match="unsafe cache key"):
        Cache(tmp_path).put("nvd", "../x", {})


def test_nvd_requests_are_paced_between_calls_only(tmp_path, fake_http):
    """NVD calls wait 6 s apart without a key and 0.6 s with one, never before the first."""
    waits = []
    enrich(findings(), Cache(tmp_path / "a"), fake_http(), sleep=waits.append)
    assert waits == [6.0]
    waits.clear()
    enrich(findings(), Cache(tmp_path / "b"), fake_http(), nvd_key="k", sleep=waits.append)
    assert waits == [0.6]


def test_nvd_cache_lasts_seven_days(tmp_path, fake_http):
    """NVD scores are reused for 7 days, while KEV and EPSS expire after 1 day."""
    now = [1_000_000.0]
    cache = Cache(tmp_path, clock=lambda: now[0])
    enrich(findings(), cache, fake_http(), sleep=no_sleep)
    now[0] += 6 * 86400
    http = fake_http()
    enrich(findings(), cache, http, sleep=no_sleep)
    assert not any(url == NVD_URL for url, _, _ in http.calls)
    now[0] += 2 * 86400
    http = fake_http()
    enrich(findings(), cache, http, sleep=no_sleep)
    assert any(url == NVD_URL for url, _, _ in http.calls)


def test_nvd_cvss_prefers_nvd_primary_score():
    """When a vendor (Secondary) score is listed first, NVD's own (Primary) score still wins."""
    entries = [
        {"type": "Secondary", "cvssData": {"baseScore": 5.3, "vectorString": "CNA"}},
        {"type": "Primary", "cvssData": {"baseScore": 9.8, "vectorString": "NVD"}},
    ]
    record = {"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": entries}}}]}
    assert nvd_cvss(record) == (9.8, "NVD")


def test_cache_files_are_private(tmp_path, fake_http):
    """Cache file names reveal which CVEs exist on the network, so they are owner-only (D12)."""
    enrich(findings(), Cache(tmp_path), fake_http(), sleep=no_sleep)
    files = list(tmp_path.rglob("*.json"))
    assert files and all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in files)
    assert all(stat.S_IMODE(d.stat().st_mode) == 0o700 for d in tmp_path.iterdir())


class FakeResponse:
    """Stand-in for requests.Response with a chosen status code."""

    def __init__(self, code):
        """Remember the status code to report."""
        self.status_code = code

    def raise_for_status(self):
        """Raise HTTPError for 4xx and 5xx codes, like requests does."""
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} error", response=self)

    def json(self):
        """Return a fixed body."""
        return {"ok": True}


def http_replaying(responses, monkeypatch):
    """Return (Http, waits): the session replays `responses` in order and sleeps are recorded."""
    waits = []
    monkeypatch.setattr(enrich_module.time, "sleep", waits.append)
    http = Http()
    queue = list(responses)

    def get(url, **kwargs):
        """Hand back the next scripted response, raising it if it is an exception."""
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    http._session.get = get
    return http, waits


def test_http_retries_network_errors_then_raises(monkeypatch):
    """Three attempts with 1 s and 2 s waits between them, then RuntimeError; no wait after the last."""
    down = requests.ConnectionError("down")
    http, waits = http_replaying([down, down, down], monkeypatch)
    with pytest.raises(RuntimeError, match="3 attempt"):
        http.get_json("https://example.invalid")
    assert waits == [1, 2]


def test_http_recovers_after_a_rate_limit(monkeypatch):
    """A 429 (too many requests) is retried, and the later success is returned."""
    http, waits = http_replaying([FakeResponse(429), FakeResponse(200)], monkeypatch)
    assert http.get_json("https://example.invalid") == {"ok": True}
    assert waits == [1]


def test_http_does_not_retry_not_found(monkeypatch):
    """A 404 will not fix itself, so it fails at once without waiting."""
    http, waits = http_replaying([FakeResponse(404)], monkeypatch)
    with pytest.raises(RuntimeError, match="1 attempt"):
        http.get_json("https://example.invalid")
    assert waits == []
