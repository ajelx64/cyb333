# file: tests/test_scope.py
"""Scope enforcement: authorization, expiry, allowlist, and the /24 cap."""

import textwrap
from datetime import date

import pytest

from vulntriage.scope import ScopeError, check_target, load_scope

TODAY = date(2026, 12, 1)
VALID = """
[authorization]
owner = "Lab owner"
approved_by = "AJ"
reference = "TICKET-1"
expires = 2026-12-31

[targets]
hosts = ["127.0.0.1", "Lab-Server.local"]
networks = ["192.168.56.0/28"]
"""


def write(tmp_path, text):
    """Write a scope file and return its path."""
    path = tmp_path / "scope.toml"
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return path


def test_valid_scope_loads(tmp_path):
    """Hosts are normalized to lowercase and targets() lists hosts then networks."""
    scope = load_scope(write(tmp_path, VALID), today=TODAY)
    assert scope.hosts == ["127.0.0.1", "lab-server.local"]
    assert scope.targets() == ["127.0.0.1", "lab-server.local", "192.168.56.0/28"]


@pytest.mark.parametrize("target", ["127.0.0.1", "LAB-SERVER.local", "192.168.56.5", "192.168.56.0/28"])
def test_allowed_targets(tmp_path, target):
    """Listed hosts, addresses inside a listed network, and the network itself pass."""
    check_target(load_scope(write(tmp_path, VALID), today=TODAY), target)


@pytest.mark.parametrize("target", ["10.0.0.1", "192.168.56.16", "192.168.56.0/24", "example.com"])
def test_refused_targets(tmp_path, target):
    """Anything not listed, including a wider range around a listed one, is refused."""
    with pytest.raises(ScopeError):
        check_target(load_scope(write(tmp_path, VALID), today=TODAY), target)


def test_expired_authorization_refused(tmp_path):
    """An expiry date in the past refuses the whole scope."""
    with pytest.raises(ScopeError, match="expired"):
        load_scope(write(tmp_path, VALID), today=date(2027, 1, 1))


def test_missing_authorization_field_refused(tmp_path):
    """Every authorization field is required."""
    with pytest.raises(ScopeError, match="approved_by"):
        load_scope(write(tmp_path, VALID.replace('approved_by = "AJ"\n', "")), today=TODAY)


def test_network_larger_than_slash_24_refused(tmp_path):
    """A /16 is refused so a typo cannot become a large sweep."""
    with pytest.raises(ScopeError, match="larger than /24"):
        load_scope(write(tmp_path, VALID.replace("192.168.56.0/28", "10.0.0.0/16")), today=TODAY)


def test_missing_file_is_scope_error(tmp_path):
    """A missing scope file is a refusal, not a crash."""
    with pytest.raises(ScopeError, match="not found"):
        load_scope(tmp_path / "nope.toml", today=TODAY)


@pytest.mark.parametrize(
    "host", ["10.0.0.0/8", "10.0-255.0-255.1-254", "lab.local/16", "--script=http-brute"]
)
def test_host_that_is_not_one_address_or_name_refused(tmp_path, host):
    """Ranges and option-like strings are refused in hosts, so they cannot get past the /24 cap."""
    with pytest.raises(ScopeError, match="invalid host"):
        load_scope(write(tmp_path, VALID.replace('"127.0.0.1"', f'"{host}"')), today=TODAY)


def test_expires_with_a_time_is_compared_as_a_date(tmp_path):
    """TOML reads 2026-12-31T00:00:00 as a datetime; it must be checked like a date, not crash."""
    path = write(tmp_path, VALID.replace("expires = 2026-12-31", "expires = 2026-12-31T00:00:00"))
    load_scope(path, today=TODAY)
    with pytest.raises(ScopeError, match="expired"):
        load_scope(path, today=date(2027, 1, 1))





def test_scoring_table_checked_when_scope_loads(tmp_path):
    """Bad [scoring] values stop the run when the scope loads, before any scan starts."""
    good = load_scope(write(tmp_path, VALID + "\n[scoring]\nepss_threshold = 0.05\n"), today=TODAY)
    assert good.scoring == {"epss_threshold": 0.05}
    with pytest.raises(ScopeError, match="scoring"):
        load_scope(write(tmp_path, VALID + "\n[scoring]\nepss_threshold = 5\n"), today=TODAY)
