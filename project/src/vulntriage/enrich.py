# file: src/vulntriage/enrich.py
"""Add severity (NVD CVSS), exploit likelihood (FIRST EPSS), and known exploitation (CISA KEV).

Every HTTP call goes through Http: a timeout plus three retries with backoff. Results are
cached on disk so reports can be rebuilt offline and NVD's rate limit is respected. A source
that still fails leaves its fields as None ("unknown"); no finding is ever dropped, and the
failure is reported in the returned status. Called by cli.py.
Depends on: requests (inside Http only), models.Finding.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from .models import Finding

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DAY = 86400
TTL = {"nvd": 7 * DAY, "epss": DAY, "kev": DAY}  # seconds; matches the spec's cache lifetimes
NVD_DELAY_NO_KEY = 6.0  # NVD advises about one request every 6 seconds without an API key
NVD_DELAY_WITH_KEY = 0.6  # an API key raises the limit roughly tenfold
EPSS_BATCH = 100  # CVEs per EPSS request keeps the query string a safe length


class Http:
    """Minimal JSON GET client with a timeout and retries."""

    def __init__(self, timeout: float = 15.0):
        """Open a session; requests is imported here so offline stages never need it."""
        import requests

        self._session = requests.Session()
        self._session.headers["User-Agent"] = "vulntriage/0.1"
        self.timeout = timeout
        # Network errors, HTTP error codes, and bad JSON (ValueError) are retried; bugs are not.
        self._retryable = (requests.RequestException, ValueError)

    def get_json(self, url: str, params: dict | None = None, headers: dict | None = None) -> dict:
        """GET a URL and decode JSON; retry after 1, 2, and 4 seconds, then raise RuntimeError."""
        last: Exception | None = None
        for attempt in range(3):
            try:
                resp = self._session.get(url, params=params, headers=headers, timeout=self.timeout)
                resp.raise_for_status()
                return resp.json()
            except self._retryable as exc:
                last = exc
                time.sleep(2**attempt)
        raise RuntimeError(f"{url} failed after 3 attempts: {last}")


class Cache:
    """One JSON file per (source, key) under root, stamped with when it was fetched."""

    def __init__(self, root: Path, clock: Callable[[], float] = time.time):
        """Use `root` for storage; `clock` is injectable so tests can age entries."""
        self.root = root
        self.clock = clock

    def get(self, source: str, key: str) -> dict | None:
        """Return cached data if younger than the source's lifetime, else None."""
        path = self.root / source / f"{key}.json"
        if not path.exists():
            return None
        entry = json.loads(path.read_text(encoding="utf-8"))
        return entry["data"] if self.clock() - entry["fetched_at"] < TTL[source] else None

    def put(self, source: str, key: str, data: dict) -> None:
        """Store data stamped with the current time."""
        path = self.root / source / f"{key}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"fetched_at": self.clock(), "data": data}), encoding="utf-8")

    def fetched_at(self, source: str, key: str) -> str | None:
        """Return when an entry was fetched, as UTC ISO 8601, for the audit appendix."""
        path = self.root / source / f"{key}.json"
        if not path.exists():
            return None
        stamp = json.loads(path.read_text(encoding="utf-8"))["fetched_at"]
        return datetime.fromtimestamp(stamp, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def nvd_cvss(record: dict) -> tuple[float | None, str | None]:
    """Return (base score, vector) from an NVD record, preferring CVSS 3.1, else (None, None)."""
    vulns = record.get("vulnerabilities") or [{}]
    metrics = vulns[0].get("cve", {}).get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            data = metrics[key][0]["cvssData"]
            return data.get("baseScore"), data.get("vectorString")
    return None, None


def _load_kev(cache: Cache, http, status: dict) -> dict[str, dict] | None:
    """Return {cveID: KEV entry}, or None if the catalog is unavailable."""
    data = cache.get("kev", "catalog")
    origin = "cache" if data is not None else "live"
    if data is None:
        try:
            data = http.get_json(KEV_URL)
            cache.put("kev", "catalog", data)
        except RuntimeError as exc:
            status["kev"] = {"ok": False, "error": str(exc)}
            return None
    status["kev"] = {"ok": True, "origin": origin, "catalog_version": data.get("catalogVersion"),
                     "fetched_at": cache.fetched_at("kev", "catalog")}
    return {v["cveID"]: v for v in data.get("vulnerabilities", [])}


def _load_epss(cves: list[str], cache: Cache, http, status: dict) -> dict[str, tuple[float, float]]:
    """Return {cve: (probability, percentile)} for every CVE FIRST has scored."""
    # Step 1: take what the cache already has
    out: dict[str, tuple[float, float]] = {}
    todo: list[str] = []
    for cve in cves:
        hit = cache.get("epss", cve)
        if hit is None:
            todo.append(cve)
        elif hit.get("epss") is not None:
            out[cve] = (hit["epss"], hit["percentile"])
    # Step 2: fetch the rest in batches; CVEs FIRST does not score are cached as unscored
    failed = False
    for i in range(0, len(todo), EPSS_BATCH):
        batch = todo[i : i + EPSS_BATCH]
        try:
            rows = http.get_json(EPSS_URL, params={"cve": ",".join(batch)}).get("data", [])
        except RuntimeError:
            failed = True
            continue
        found = {r["cve"]: (float(r["epss"]), float(r["percentile"])) for r in rows}
        for cve in batch:
            epss, pct = found.get(cve, (None, None))
            cache.put("epss", cve, {"epss": epss, "percentile": pct})
            if epss is not None:
                out[cve] = (epss, pct)
    status["epss"] = {"ok": not failed, "from_cache": len(cves) - len(todo), "fetched_live": len(todo)}
    return out


def _load_nvd(cves: list[str], cache: Cache, http, nvd_key: str | None, sleep, status: dict) -> dict:
    """Return {cve: (score, vector)}; one request per uncached CVE, paced to NVD's limit."""
    out: dict[str, tuple[float, str | None]] = {}
    failures = live = 0
    headers = {"apiKey": nvd_key} if nvd_key else None
    delay = NVD_DELAY_WITH_KEY if nvd_key else NVD_DELAY_NO_KEY
    first_request = True
    for cve in cves:
        record = cache.get("nvd", cve)
        if record is None:
            if not first_request:
                sleep(delay)  # pause between live requests only, never before the first
            first_request = False
            live += 1
            try:
                record = http.get_json(NVD_URL, params={"cveId": cve}, headers=headers)
                cache.put("nvd", cve, record)
            except RuntimeError:
                failures += 1
                continue
        score, vector = nvd_cvss(record)
        if score is not None:
            out[cve] = (score, vector)
    # Only whether a key was used is recorded; the key itself never leaves this function.
    status["nvd"] = {"ok": failures == 0, "failed_lookups": failures, "from_cache": len(cves) - live,
                     "fetched_live": live, "api_key_used": bool(nvd_key)}
    return out


def enrich(findings: list[Finding], cache: Cache, http, nvd_key: str | None = None, sleep=None):
    """Fill KEV, EPSS, and CVSS fields in place; return (findings, per-source status).

    `sleep` defaults to time.sleep at call time, so tests can patch it.
    """
    sleep = sleep or time.sleep
    cves = sorted({f.cve for f in findings})
    status: dict[str, dict] = {}
    kev = _load_kev(cache, http, status)
    epss = _load_epss(cves, cache, http, status)
    nvd = _load_nvd(cves, cache, http, nvd_key, sleep, status)
    for f in findings:
        if kev is not None:
            entry = kev.get(f.cve)
            f.kev = entry is not None
            f.kev_due_date = entry.get("dueDate") if entry else None
        if f.cve in epss:
            f.epss, f.epss_percentile = epss[f.cve]
        if f.cve in nvd:
            f.cvss, f.cvss_vector = nvd[f.cve]
        f.incomplete = f.kev is None or f.epss is None or f.cvss is None
    return findings, status
