# file: src/vulntriage/scope.py
"""Load scope.toml and decide whether a target may be scanned.

Why it exists: vt can scan remote hosts, so authorization is enforced in code rather than
left to memory. Called by cli.py before any packet is sent. Depends on: standard library only.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from .score import Thresholds

REQUIRED_AUTH = ("owner", "approved_by", "reference", "expires")
# 256 addresses is a /24; larger ranges are refused so a typo cannot become a sweep.
MAX_NETWORK_ADDRESSES = 256

# One DNS name whose last label starts with a letter, so Nmap ranges such as 10.0-255.0.1 fail.
HOSTNAME_RE = re.compile(r"([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*[a-z]([a-z0-9-]*[a-z0-9])?")


class ScopeError(Exception):
    """The scope file is invalid or a target is not authorized (CLI exit code 2)."""


@dataclass
class Scope:
    """Validated contents of scope.toml."""

    authorization: dict
    hosts: list[str]
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]
    scoring: dict = field(default_factory=dict)

    def targets(self) -> list[str]:
        """Return every target to scan when none are named: hosts, then networks in CIDR form."""
        return [*self.hosts, *(str(n) for n in self.networks)]


def load_scope(path: Path, today: date | None = None) -> Scope:
    """Parse and validate scope.toml; raise ScopeError with the reason on any problem.

    `today` is injectable so tests can check expiry without depending on the calendar.
    """
    # Step 1: read and parse
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ScopeError(f"scope file not found: {path}") from None
    except tomllib.TOMLDecodeError as exc:
        raise ScopeError(f"scope file is not valid TOML: {exc}") from None

    # Step 2: authorization must be complete and unexpired
    auth = data.get("authorization", {})
    missing = [k for k in REQUIRED_AUTH if not auth.get(k)]
    if missing:
        raise ScopeError(f"authorization is missing: {', '.join(missing)}")
    expires = auth["expires"]
    if isinstance(expires, datetime):
        expires = expires.date()  # datetime is a subclass of date but cannot be compared to one
    if not isinstance(expires, date):
        raise ScopeError("authorization.expires must be a date such as 2026-12-31")
    if expires < (today or date.today()):
        raise ScopeError(f"authorization expired on {expires.isoformat()}")

    # Step 3: targets, with the network size cap
    targets = data.get("targets", {})
    hosts = [str(h).strip().lower() for h in targets.get("hosts", [])]
    for host in hosts:
        if not is_single_host(host):
            raise ScopeError(f"invalid host in scope: {host!r} (list ranges under networks)")
    networks = []
    for text in targets.get("networks", []):
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise ScopeError(f"invalid network in scope: {text!r}") from None
        if net.num_addresses > MAX_NETWORK_ADDRESSES:
            raise ScopeError(f"network {text} is larger than /24; narrow or split it")
        networks.append(net)
    if not hosts and not networks:
        raise ScopeError("scope lists no targets")
    # Step 4: scoring cut-offs are checked now, so a typo stops the run before any scan
    try:
        Thresholds.from_mapping(data.get("scoring"))
    except ValueError as exc:
        raise ScopeError(f"invalid [scoring] in scope: {exc}") from None
    return Scope(authorization=auth, hosts=hosts, networks=networks, scoring=data.get("scoring", {}))


def is_single_host(text: str) -> bool:
    """Return True for one IP address or one DNS name; ranges and option-like strings fail."""
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return HOSTNAME_RE.fullmatch(text) is not None
    return True


def check_target(scope: Scope, target: str) -> None:
    """Raise ScopeError unless the target is a listed host or sits inside a listed network.

    Hostnames are matched by name only; resolving them could map an allowed name to an
    address the scope never authorized.
    """
    name = target.strip().lower()
    if name in scope.hosts:
        return
    try:
        candidate = ipaddress.ip_network(name, strict=False)
    except ValueError:
        raise ScopeError(f"{target} is not in scope (hostnames must be listed by name)") from None
    if any(candidate.subnet_of(net) for net in scope.networks if net.version == candidate.version):
        return
    raise ScopeError(f"{target} is not in scope")

