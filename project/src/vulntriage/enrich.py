# file: src/vulntriage/enrich.py
"""Add severity (NVD CVSS), exploit likelihood (FIRST EPSS), and known exploitation (CISA KEV).

Every HTTP call goes through Http: a timeout plus up to three attempts with backoff. Results are
cached on disk so reports can be rebuilt offline and NVD's rate limit is respected. A source
that fails, or answers with data in the wrong shape, leaves its fields as None ("unknown"); no
finding is ever dropped, and the failure is reported in the returned status. Called by cli.py.
Depends on: requests (inside Http only), models.Finding.
"""

from __future__ import annotations

import json
import os
import re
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
EPSS_BATCH = 100  # CVEs per EPSS request; also FIRST's default page size
ATTEMPTS = 3
# Only well-formed CVE IDs are looked up; anything else would also become a cache file name.
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
CACHE_KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*")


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
        """GET a URL and decode JSON; wait 1 s, then 2 s, between attempts, then raise RuntimeError."""
        last: Exception | None = None
        for attempt in range(ATTEMPTS):
            try:
                resp = self._session.get(url, params=params, headers=headers, timeout=self.timeout)
                resp.raise_for_status()
                return resp.json()
            except self._retryable as exc:
                last = exc
                code = getattr(getattr(exc, "response", None), "status_code", None)
                if code is not None and 400 <= code < 500 and code not in (403, 429):
                    break  # a client error such as 404 will not fix itself; 403/429 are rate limits
                if attempt < ATTEMPTS - 1:
                    time.sleep(2**attempt)
        raise RuntimeError(f"{url} failed after {attempt + 1} attempt(s): {last}")


class Cache:
    """One private JSON file per (source, key) under root, stamped with when it was fetched."""

    def __init__(self, root: Path, clock: Callable[[], float] = time.time):
        """Use `root` for storage; `clock` is injectable so tests can age entries."""
        self.root = root
        self.clock = clock

    def _path(self, source: str, key: str) -> Path:
        """Return the file for a key, refusing any key that could point outside the cache."""
        if not CACHE_KEY_RE.fullmatch(key):
            raise ValueError(f"unsafe cache key: {key!r}")
        return self.root / source / f"{key}.json"

    def _read(self, source: str, key: str) -> dict | None:
        """Return the stored entry, or None if it is missing or damaged (a damaged file is a miss)."""
        try:
            entry = json.loads(self._path(source, key).read_text(encoding="utf-8"))
            stamp, data = float(entry["fetched_at"]), entry["data"]
        except (OSError, ValueError, KeyError, TypeError):
            return None
        return {"fetched_at": stamp, "data": data}

    def get(self, source: str, key: str) -> dict | None:
        """Return cached data if younger than the source's lifetime, else None."""
        entry = self._read(source, key)
        if entry is None or self.clock() - entry["fetched_at"] >= TTL[source]:
            return None
        return entry["data"]

    def put(self, source: str, key: str, data: dict) -> None:
        """Store data stamped with the current time, privately (D12) and atomically."""
        path = self._path(source, key)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, 0o600)  # a leftover .tmp from an interrupted run keeps its old mode otherwise
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"fetched_at": self.clock(), "data": data}, fh)
        # Readers see the old file or the new one, never half of one, even after Ctrl-C.
        os.replace(tmp, path)

    def fetched_at(self, source: str, key: str) -> str | None:
        """Return when an entry was fetched, as UTC ISO 8601, for the audit appendix."""
        entry = self._read(source, key)
        if entry is None:
            return None
        return datetime.fromtimestamp(entry["fetched_at"], UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def nvd_cvss(record: dict) -> tuple[float | None, str | None]:
    """Return (base score, vector) from an NVD record, preferring CVSS 3.1, else (None, None).

    Within one CVSS version, NVD's own ("Primary") score is used over a vendor's ("Secondary").
    """
    try:
        vulns = record.get("vulnerabilities") or [{}]
        metrics = vulns[0].get("cve", {}).get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries:
                entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
                data = entry["cvssData"]
                return data.get("baseScore"), data.get("vectorString")
    except (AttributeError, IndexError, KeyError, TypeError):
        pass  # an unexpected record shape means the score is unknown, not a crash
    return None, None


def _kev_entries(data) -> list | None:
    """Return the catalog's entries, or None if the response is not a usable catalog."""
    vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    return vulns if isinstance(vulns, list) and vulns else None


def _load_kev(cache: Cache, http, status: dict) -> dict[str, dict] | None:
    """Return {cveID: KEV entry}, or None if the catalog is unavailable."""
    data = cache.get("kev", "catalog")
    origin = "cache"
    if _kev_entries(data) is None:
        origin = "live"
        try:
            data = http.get_json(KEV_URL)
        except RuntimeError as exc:
            status["kev"] = {"ok": False, "error": str(exc)}
            return None
        # A 200 with an empty or reshaped body must read as "unknown", never as "not exploited".
        if _kev_entries(data) is None:
            status["kev"] = {"ok": False, "error": "KEV response had no vulnerabilities list"}
            return None
        cache.put("kev", "catalog", data)
    status["kev"] = {"ok": True, "origin": origin, "catalog_version": data.get("catalogVersion"),
                     "fetched_at": cache.fetched_at("kev", "catalog")}
    return {v["cveID"]: v for v in _kev_entries(data) if isinstance(v, dict) and "cveID" in v}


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
            resp = http.get_json(EPSS_URL, params={"cve": ",".join(batch)})
            rows = resp.get("data") if isinstance(resp, dict) else None
            if not isinstance(rows, list):
                raise ValueError("EPSS response had no data list")
            found = {r["cve"]: (float(r["epss"]), float(r["percentile"])) for r in rows}
        except (RuntimeError, ValueError, KeyError, TypeError):
            failed = True  # nothing from this batch is cached, so the next run asks again
            continue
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
            except RuntimeError:
                failures += 1
                continue
            # An empty list is a real answer (no such CVE); a missing list is a broken response.
            if not isinstance(record, dict) or not isinstance(record.get("vulnerabilities"), list):
                failures += 1
                continue
            cache.put("nvd", cve, record)
        score, vector = nvd_cvss(record)
        if score is not None:
            out[cve] = (score, vector)
    # Only whether a key was used is recorded; the key itself never leaves this function.
    status["nvd"] = {"ok": failures == 0, "failed_lookups": failures, "from_cache": len(cves) - live,
                     "fetched_live": live, "api_key_used": bool(nvd_key)}
    return out


def enrich(findings: list[Finding], cache: Cache, http, nvd_key: str | None = None, sleep=None):
    """Fill KEV, EPSS, and CVSS fields in place; return (findings, per-source status).

    Findings whose CVE ID is malformed are kept but never looked up, so they stay incomplete.
    `sleep` defaults to time.sleep at call time, so tests can patch it.
    """
    sleep = sleep or time.sleep
    valid = {f.cve for f in findings if CVE_RE.fullmatch(f.cve)}
    cves = sorted(valid)
    status: dict[str, dict] = {}
    kev = _load_kev(cache, http, status)
    epss = _load_epss(cves, cache, http, status)
    nvd = _load_nvd(cves, cache, http, nvd_key, sleep, status)
    for f in findings:
        if kev is not None and f.cve in valid:
            entry = kev.get(f.cve)
            f.kev = entry is not None
            f.kev_due_date = entry.get("dueDate") if entry else None
        if f.cve in epss:
            f.epss, f.epss_percentile = epss[f.cve]
        if f.cve in nvd:
            f.cvss, f.cvss_vector = nvd[f.cve]
        f.incomplete = f.kev is None or f.epss is None or f.cvss is None
    return findings, status
