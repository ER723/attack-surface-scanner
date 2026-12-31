"""Fast host discovery for CIDR ranges (no root needed).

A host counts as alive if ANY of these succeed:
  * a TCP connect succeeds, or is actively refused/reset (a RST proves a host
    answered, even though the port is closed; see `discover` for the case where
    everything resets);
  * the system `ping` reports a reply (skipped if `ping` is not installed).

Hosts that silently drop everything (strict firewalls) look dead, so
discovery only ever applies to addresses expanded from a CIDR. Anything named
explicitly (single IP, hostname, domain) is always scanned.
Conversely, a firewall that answers every address with a TCP reset (REJECT
with tcp-reset) makes dead addresses look alive; discovery then just scans more. Use --no-discovery
to scan every address in a range regardless.
"""
from __future__ import annotations

import concurrent.futures as cf
import platform
import socket
import subprocess  # nosec B404

DISCOVERY_PORTS = [80, 443, 22, 445, 135, 139, 3389, 8080, 21, 25, 53, 5900]


def tcp_state(ip: str, ports: list[int], timeout: float) -> str | None:
    """'open' if a connect succeeded, 'refused' if only resets came back,
    None if nothing answered."""
    refused = False
    for port in ports:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return "open"
        except (ConnectionRefusedError, ConnectionResetError):
            refused = True   # a RST: something answered, port is closed
        except OSError:
            continue         # timeout / unreachable: no answer on this port
    return "refused" if refused else None


def tcp_alive(ip: str, ports: list[int], timeout: float) -> bool:
    return tcp_state(ip, ports, timeout) is not None


def _ping_cmd(ip: str, timeout: float) -> list[str] | None:
    system = platform.system()
    if ":" in ip:
        return None  # IPv6: rely on TCP probes
    secs = max(1, round(timeout))
    if system == "Windows":
        return ["ping", "-n", "1", "-w", str(secs * 1000), ip]
    if system == "Darwin":
        return ["ping", "-c", "1", "-W", str(secs * 1000), ip]
    return ["ping", "-c", "1", "-W", str(secs), ip]


def icmp_alive(ip: str, timeout: float) -> bool:
    cmd = _ping_cmd(ip, timeout)
    if not cmd:
        return False
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout + 3,  # nosemgrep: dangerous-subprocess-use-audit  # nosec B603
                           check=False)
    except (OSError, subprocess.SubprocessError):
        return False  # ping missing or hung
    return r.returncode == 0


FLOOD_MIN_HOSTS = 16
FLOOD_RATIO = 0.9


def discover(ips: list[str], ports: list[int] | None = None,
             timeout: float = 0.5, threads: int = 256, icmp: bool = True,
             info: dict | None = None) -> list[str]:
    """Return the subset of `ips` that answered, in input order.

    Normally a TCP reset counts as "alive". But NAT engines (e.g. VirtualBox
    NAT) and some firewalls reset EVERY address, which would make the whole
    range look alive. If >= 90% of a range (16+ addresses) answers with
    resets only, resets are treated as uninformative and only addresses that
    accepted a connection or replied to ping count. `info['flood']` reports it.
    """
    ports = ports or DISCOVERY_PORTS
    info = info if info is not None else {}
    info["flood"] = False
    if not ips:
        return []
    workers = min(threads, len(ips))
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        states = list(ex.map(lambda ip: tcp_state(ip, ports, timeout), ips))
        refused = sum(1 for st in states if st == "refused")
        flood = len(ips) >= FLOOD_MIN_HOSTS and refused / len(ips) >= FLOOD_RATIO
        info["flood"] = flood

        def decide(pair) -> bool:
            ip, st = pair
            if st == "open":
                return True
            if st == "refused" and not flood:
                return True
            return icmp and icmp_alive(ip, timeout)   # None, or refused in flood

        flags = list(ex.map(decide, zip(ips, states, strict=False)))
    return [ip for ip, ok in zip(ips, flags, strict=False) if ok]
