# file: src/vulntriage/models.py
"""Shared data model and JSON document I/O for every pipeline stage.

Each stage reads the previous stage's document and writes its own:
{"meta": {...}, "findings": [Finding, ...]}. Files are owner-only (0600) in owner-only
directories (0700) because they describe hosts and their weaknesses.
Used by: cli.py, enrich.py, score.py, report_data.py. Depends on: standard library only.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, fields
from pathlib import Path


@dataclass
class Finding:
    """One CVE on one host and port, filled in progressively by each stage.

    None means "unknown": the data was not available, which is different from False or 0.
    """

    host: str
    port: int
    protocol: str = "tcp"
    hostname: str = ""
    service: str = ""
    product: str = ""
    version: str = ""
    cve: str = ""
    cvss: float | None = None
    cvss_vector: str | None = None
    epss: float | None = None
    epss_percentile: float | None = None
    kev: bool | None = None
    kev_due_date: str | None = None
    tier: str | None = None
    incomplete: bool = False

    def key(self) -> tuple[str, int, str]:
        """Return the identity used to merge duplicates: host, port, and CVE."""
        return (self.host, self.port, self.cve)


def save_doc(path: Path, meta: dict, findings: list[Finding]) -> Path:
    """Write a stage document as JSON with owner-only permissions and return its path.

    The file is created as 0600 instead of being tightened after the write, so its contents
    are never readable by other users, even for a moment.
    """
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    payload = {"meta": meta, "findings": [asdict(f) for f in findings]}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    # The mode argument above only applies when the file is new; an existing file keeps its
    # old mode, so set it explicitly before writing.
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, indent=2))
    return path


def load_doc(path: Path) -> tuple[dict, list[Finding]]:
    """Read a stage document. Raises FileNotFoundError if the earlier stage has not run.

    Keys that Finding does not define are ignored, so documents from newer versions still load.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    names = {f.name for f in fields(Finding)}
    findings = [Finding(**{k: v for k, v in row.items() if k in names}) for row in data["findings"]]
    return data.get("meta", {}), findings
