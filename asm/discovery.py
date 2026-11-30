"""Fast host discovery for CIDR ranges (no root needed).

A host counts as alive if ANY of these succeed:
  * a TCP connect succeeds, or is actively refused/reset (a RST proves a host
    answered, even though the port is closed);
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
import subprocess

DISCOVERY_PORTS = [80, 443, 22, 445, 135, 139, 3389, 8080, 21, 25, 53, 5900]


def tcp_alive(ip: str, ports: list[int], timeout: float) -> bool:
    for port in ports:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except (ConnectionRefusedError, ConnectionResetError):
            return True      # got a RST: the host is up
        except OSError:
            continue         # timeout / unreachable: no answer on this port
    return False


def _ping_cmd(ip: str, timeout: float) -> list[str] | None:
    system = platform.system()
    if ":" in ip:
        return None  # IPv6: rely on TCP probes
    secs = max(1, int(round(timeout)))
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
        r = subprocess.run(cmd, capture_output=True, timeout=timeout + 3, check=False)
    except (OSError, subprocess.SubprocessError):
        return False  # ping missing or hung
    return r.returncode == 0


def is_alive(ip: str, ports: list[int], timeout: float, icmp: bool = True) -> bool:
    return tcp_alive(ip, ports, timeout) or (icmp and icmp_alive(ip, timeout))


def discover(ips: list[str], ports: list[int] | None = None,
             timeout: float = 0.5, threads: int = 256, icmp: bool = True
             ) -> list[str]:
    """Return the subset of `ips` that answered, in input order."""
    ports = ports or DISCOVERY_PORTS
    if not ips:
        return []
    with cf.ThreadPoolExecutor(max_workers=min(threads, len(ips))) as ex:
        flags = list(ex.map(lambda ip: is_alive(ip, ports, timeout, icmp), ips))
    return [ip for ip, ok in zip(ips, flags) if ok]
