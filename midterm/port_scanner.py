"""TCP connect port scanner for the CYB 333 midterm, Part 2.

Scans a list or range of TCP ports on an authorized target and reports each
port as open, closed, or filtered. It uses a full TCP connect (the same
three-way handshake a normal client makes), so it needs no root privileges.

Authorization is enforced in code. The assignment authorizes only this
machine (localhost / 127.0.0.1) and scanme.nmap.org, a host the Nmap Project
provides for scanner testing. Any other target is refused before a single
port is touched. Scans of scanme.nmap.org are also limited in size and
paced with a delay, to respect its "don't hammer it" usage guidelines.

Usage:
    python port_scanner.py 127.0.0.1 --ports common
    python port_scanner.py localhost --ports 1-1024
    python port_scanner.py scanme.nmap.org --ports 22,80,443
"""

import argparse
import ipaddress
import socket
import sys
import time
from datetime import datetime

# Hostnames the assignment authorizes. Loopback addresses (127.0.0.0/8, ::1) are also allowed.
AUTHORIZED_HOSTNAMES = {"localhost", "scanme.nmap.org"}
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080]

LOCAL_TIMEOUT = 0.3       # loopback answers in microseconds, so a short wait is enough
REMOTE_TIMEOUT = 1.0      # internet round trips need longer before calling a port filtered
LOCAL_DELAY = 0.01        # pause between attempts against this machine
REMOTE_MIN_DELAY = 0.5    # minimum pause between attempts against scanme.nmap.org
REMOTE_MAX_PORTS = 100    # cap on how many ports one remote scan may test


def log(message: str) -> None:
    """Print a timestamped line, so every screenshot carries its own verification time."""
    print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {message}", flush=True)


# ---------------------------------------------------------------- input validation

def parse_port(text: str) -> int:
    """Convert one port token to an int, rejecting anything outside 1-65535."""
    if not text.strip().isdigit():
        raise ValueError(f"invalid port {text.strip()!r}: ports must be whole numbers")
    port = int(text)
    if not 1 <= port <= 65535:
        raise ValueError(f"invalid port {port}: ports must be between 1 and 65535")
    return port


def parse_ports(spec: str) -> list[int]:
    """Turn a spec like "common", "22,80,443", "1-1024", or "20-25,80" into a sorted port list."""
    if spec.strip().lower() == "common":
        return list(COMMON_PORTS)

    ports: set[int] = set()  # a set drops duplicates such as "80,80" or overlapping ranges
    for part in spec.split(","):
        part = part.strip()
        if not part:
            raise ValueError("empty entry in the port list (check for a stray comma)")
        if "-" in part:
            start_text, _, end_text = part.partition("-")
            start, end = parse_port(start_text), parse_port(end_text)
            if start > end:
                raise ValueError(f"invalid range {part!r}: the start port is larger than the end port")
            ports.update(range(start, end + 1))  # +1 because range() excludes its end value
        else:
            ports.add(parse_port(part))
    return sorted(ports)


def is_local(ip: str) -> bool:
    """True when the address is a loopback address on this machine."""
    return ipaddress.ip_address(ip).is_loopback


def resolve_target(target: str) -> str:
    """Resolve the target to an IPv4 address and confirm it is authorized.

    Resolution happens first so a mistyped or nonexistent host gets a clear
    "cannot resolve" error. Resolving sends only a DNS query and touches no
    ports, so it is safe even for names that turn out to be unauthorized.
    """
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        raise ValueError(f"cannot resolve host {target!r}: it may not exist or DNS is unreachable") from None

    if target.lower() not in AUTHORIZED_HOSTNAMES and not is_local(ip):
        raise PermissionError(
            f"{target} ({ip}) is not an authorized target. "
            "This scanner only scans localhost/127.0.0.1 and scanme.nmap.org."
        )
    return ip


# ---------------------------------------------------------------- scanning

def scan_port(ip: str, port: int, timeout: float) -> str:
    """Attempt one TCP connection and classify the port as open, closed, or filtered."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((ip, port))
            return "open"        # handshake completed: a service is listening
        except ConnectionRefusedError:
            return "closed"      # host answered with a reset: reachable, nothing listening
        except TimeoutError:
            # No answer at all: usually a firewall dropping the packet. Under WSL's
            # mirrored networking, closed loopback ports also land here (see README).
            return "filtered"
        except OSError as exc:
            return f"error ({exc.strerror})"  # e.g. network unreachable


def service_name(port: int) -> str:
    """Look up the conventional service for a port, such as 22 -> ssh."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def scan(target: str, ip: str, ports: list[int], timeout: float, delay: float, show_closed: bool) -> dict[str, int]:
    """Scan each port in order, printing results as they arrive. Returns counts by state."""
    log(f"Starting scan of {target} ({ip}): {len(ports)} port(s), "
        f"timeout {timeout}s, delay {delay}s between attempts")
    print(f"{'PORT':<8}{'STATE':<12}SERVICE")

    counts: dict[str, int] = {}
    started = time.perf_counter()
    for index, port in enumerate(ports):
        state = scan_port(ip, port, timeout)
        counts[state] = counts.get(state, 0) + 1
        if state != "closed" or show_closed:
            print(f"{port:<8}{state:<12}{service_name(port)}", flush=True)
        if index < len(ports) - 1:
            time.sleep(delay)  # pacing between attempts, so the scan never floods the target

    elapsed = time.perf_counter() - started
    summary = ", ".join(f"{n} {state}" for state, n in sorted(counts.items()))
    log(f"Scan complete in {elapsed:.2f}s: {summary}")
    return counts


# ---------------------------------------------------------------- entry point

def main() -> int:
    parser = argparse.ArgumentParser(
        description="CYB 333 midterm TCP port scanner (localhost and scanme.nmap.org only)")
    parser.add_argument("target", help="localhost, 127.0.0.1, or scanme.nmap.org")
    parser.add_argument("-p", "--ports", default="common",
                        help='"common", a list like 22,80,443, or a range like 1-1024 (default: common)')
    parser.add_argument("-t", "--timeout", type=float, default=None,
                        help=f"seconds to wait per port (default {LOCAL_TIMEOUT} local, {REMOTE_TIMEOUT} remote)")
    parser.add_argument("-d", "--delay", type=float, default=None,
                        help=f"seconds between attempts (default {LOCAL_DELAY} local, {REMOTE_MIN_DELAY} remote)")
    parser.add_argument("--show-closed", action="store_true",
                        help="also list closed ports (always on for scans of 25 ports or fewer)")
    args = parser.parse_args()

    # Every validation error ends here with a readable message and exit code 2,
    # instead of a Python traceback.
    try:
        if args.timeout is not None and args.timeout <= 0:
            raise ValueError("timeout must be greater than 0")
        if args.delay is not None and args.delay < 0:
            raise ValueError("delay cannot be negative")
        ports = parse_ports(args.ports)
        ip = resolve_target(args.target)
    except (ValueError, PermissionError) as exc:
        log(f"ERROR: {exc}")
        return 2

    if is_local(ip):
        delay = LOCAL_DELAY if args.delay is None else args.delay
        timeout = LOCAL_TIMEOUT if args.timeout is None else args.timeout
    else:
        timeout = REMOTE_TIMEOUT if args.timeout is None else args.timeout
        # Scope rules for the remote test host: small scans, always paced.
        if len(ports) > REMOTE_MAX_PORTS:
            log(f"ERROR: {len(ports)} ports requested; scans of {args.target} are limited "
                f"to {REMOTE_MAX_PORTS} ports to respect its usage guidelines")
            return 2
        delay = max(REMOTE_MIN_DELAY, args.delay or 0.0)

    try:
        scan(args.target, ip, ports, timeout, delay,
             show_closed=args.show_closed or len(ports) <= 25)
    except KeyboardInterrupt:
        log("Scan interrupted by user")
        return 130
    return 0


# Run only when executed directly, so the functions can be imported (and tested) safely.
if __name__ == "__main__":
    sys.exit(main())
