# file: tests/test_models.py
"""Finding identity and the owner-only JSON document round trip."""

from vulntriage.models import Finding, load_doc, save_doc


def test_round_trip_and_owner_only_permissions(tmp_path):
    """A saved document loads back unchanged and is readable only by the owner."""
    path = tmp_path / "run" / "scan.json"
    finding = Finding(host="10.0.0.5", port=22, service="ssh", cve="CVE-2023-38408")
    save_doc(path, {"stage": "scan"}, [finding])
    meta, findings = load_doc(path)
    assert meta == {"stage": "scan"}
    assert findings == [finding]
    assert (path.stat().st_mode & 0o777) == 0o600
    assert (path.parent.stat().st_mode & 0o777) == 0o700


def test_key_identifies_duplicates():
    """Two findings with the same host, port, and CVE are the same finding."""
    a = Finding(host="h", port=80, cve="CVE-2024-0001")
    b = Finding(host="h", port=80, cve="CVE-2024-0001", service="http")
    assert a.key() == b.key()


def test_unknown_keys_are_ignored(tmp_path):
    """Documents from a newer version with extra keys still load."""
    path = tmp_path / "doc.json"
    path.write_text('{"meta": {}, "findings": [{"host": "h", "port": 1, "extra": true}]}', encoding="utf-8")
    _, findings = load_doc(path)
    assert findings == [Finding(host="h", port=1)]


def test_existing_file_is_tightened_to_owner_only(tmp_path):
    """Saving over an existing world-readable file leaves it owner-only (D12)."""
    path = tmp_path / "scan.json"
    path.write_text("old", encoding="utf-8")
    path.chmod(0o644)
    save_doc(path, {}, [])
    assert (path.stat().st_mode & 0o777) == 0o600
