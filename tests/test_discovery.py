import socket
import sys
import time

import pytest

from asm import discovery as D
from asm.scanner import Options, run_scan
from asm.scope import Scope



@pytest.fixture()
def listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(5)
    yield s.getsockname()[1]
    s.close()


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_open_port_means_alive(listener):
    assert D.tcp_state("127.0.0.1", [listener], 0.5) == "open"
    assert D.tcp_alive("127.0.0.1", [listener], 0.5)


def test_refused_means_alive_simulated(monkeypatch):
    """A reset proves a host answered. Simulated so it behaves the same on every OS."""
    def fake(addr, timeout=None):
        raise ConnectionRefusedError(111, "refused")
    monkeypatch.setattr(D.socket, "create_connection", fake)
    assert D.tcp_state("10.0.0.1", [80, 443], 0.1) == "refused"
    assert D.tcp_alive("10.0.0.1", [80], 0.1)


@pytest.mark.skipif(sys.platform == "win32",
                    reason="Windows retries SYNs to closed loopback ports for ~2s "
                           "instead of refusing at once")
def test_real_closed_port_is_refused():
    assert D.tcp_state("127.0.0.1", [_closed_port()], 0.5) == "refused"


def test_timeouts_and_unreachable_mean_dead(monkeypatch):
    def fake(addr, timeout=None):
        raise socket.timeout("timed out")
    monkeypatch.setattr(D.socket, "create_connection", fake)
    assert D.tcp_state("10.9.9.9", [80, 443], 0.1) is None
    assert not D.tcp_alive("10.9.9.9", [80, 443], 0.1)
    assert D.discover(["10.9.9.9"], [80], timeout=0.1, icmp=False) == []


def test_ping_command_per_platform(monkeypatch):
    for system, expect in [("Linux", ["ping", "-c", "1", "-W", "1", "10.0.0.1"]),
                           ("Darwin", ["ping", "-c", "1", "-W", "1000", "10.0.0.1"]),
                           ("Windows", ["ping", "-n", "1", "-w", "1000", "10.0.0.1"])]:
        monkeypatch.setattr(D.platform, "system", lambda s=system: s)
        assert D._ping_cmd("10.0.0.1", 0.5) == expect
    assert D._ping_cmd("::1", 0.5) is None


def test_missing_ping_binary_is_not_fatal(monkeypatch):
    def nope(*a, **k):
        raise FileNotFoundError("ping")
    monkeypatch.setattr(D.subprocess, "run", nope)
    assert D.icmp_alive("10.0.0.1", 0.5) is False


def test_discover_keeps_order_and_filters(monkeypatch):
    monkeypatch.setattr(D, "tcp_state",
                        lambda ip, p, t: "open" if ip.endswith(".5") else None)
    monkeypatch.setattr(D, "icmp_alive", lambda ip, t: False)
    info = {}
    assert D.discover(["10.0.0.9", "10.0.0.5", "10.0.1.5", "10.0.0.7"],
                      info=info) == ["10.0.0.5", "10.0.1.5"]
    assert info["flood"] is False


def test_few_resets_count_as_alive(monkeypatch):
    monkeypatch.setattr(D, "tcp_state", lambda ip, p, t: "refused" if ip == "10.0.0.3" else None)
    monkeypatch.setattr(D, "icmp_alive", lambda ip, t: False)
    ips = [f"10.0.0.{i}" for i in range(1, 21)]
    info = {}
    assert D.discover(ips, info=info) == ["10.0.0.3"]
    assert info["flood"] is False


def test_reset_flood_falls_back_to_open_or_ping(monkeypatch):
    # NAT-style network: every address resets; only .2 (gateway) pings, .7 is open
    monkeypatch.setattr(D, "tcp_state",
                        lambda ip, p, t: "open" if ip == "10.0.2.7" else "refused")
    monkeypatch.setattr(D, "icmp_alive", lambda ip, t: ip == "10.0.2.2")
    ips = [f"10.0.2.{i}" for i in range(1, 255)]
    info = {}
    assert D.discover(ips, info=info) == ["10.0.2.2", "10.0.2.7"]
    assert info["flood"] is True


def test_flood_needs_a_big_enough_range(monkeypatch):
    monkeypatch.setattr(D, "tcp_state", lambda ip, p, t: "refused")
    monkeypatch.setattr(D, "icmp_alive", lambda ip, t: False)
    ips = [f"10.0.0.{i}" for i in range(1, 9)]       # only 8 addresses
    info = {}
    assert D.discover(ips, info=info) == ips
    assert info["flood"] is False


def _stub_discovery(monkeypatch, alive):
    from asm import scanner
    monkeypatch.setattr(scanner.discovery, "discover",
                        lambda ips, ports, timeout, info=None: [i for i in ips if i in alive])


def test_scan_only_scans_live_cidr_hosts(monkeypatch):
    _stub_discovery(monkeypatch, {"10.0.0.2"})
    seen = []
    from asm import scanner
    monkeypatch.setattr(scanner.P, "scan_host",
                        lambda ip, *a, **k: seen.append(ip) or [])
    res = run_scan(Scope.parse(["10.0.0.0/29"]),
                   Options(ports=[80], subdomains=False)).to_dict()
    assert seen == ["10.0.0.2"] and res["hosts"] == ["10.0.0.2"]
    assert any("1 of 6 addresses" in n for n in res["notes"])


def test_no_discovery_scans_everything(monkeypatch):
    _stub_discovery(monkeypatch, set())
    seen = []
    from asm import scanner
    monkeypatch.setattr(scanner.P, "scan_host",
                        lambda ip, *a, **k: seen.append(ip) or [])
    res = run_scan(Scope.parse(["10.0.0.0/30"]),
                   Options(ports=[80], subdomains=False, discovery=False)).to_dict()
    assert sorted(seen) == ["10.0.0.1", "10.0.0.2"]
    assert not any("discovery" in n for n in res["notes"])


def test_explicitly_named_host_is_never_skipped(monkeypatch):
    _stub_discovery(monkeypatch, set())          # would skip everything
    seen = []
    from asm import scanner
    monkeypatch.setattr(scanner.P, "scan_host",
                        lambda ip, *a, **k: seen.append(ip) or [])
    run_scan(Scope.parse(["10.0.0.1"]), Options(ports=[80], subdomains=False))
    assert seen == ["10.0.0.1"]


def test_explicit_host_inside_cidr_is_never_skipped(monkeypatch):
    _stub_discovery(monkeypatch, set())
    seen = []
    from asm import scanner
    monkeypatch.setattr(scanner.P, "scan_host",
                        lambda ip, *a, **k: seen.append(ip) or [])
    run_scan(Scope.parse(["10.0.0.0/30", "10.0.0.2"]),
             Options(ports=[80], subdomains=False))
    assert seen == ["10.0.0.2"]


def test_live_host_in_cidr_is_scanned_for_real(listener):
    res = run_scan(Scope.parse(["127.0.0.1/32"]),
                   Options(ports=[listener], timeout=0.5, subdomains=False,
                           discovery_ports=[listener])).to_dict()
    assert res["hosts"] == ["127.0.0.1"]
    assert [p["port"] for p in res["open_ports"]] == [listener]


def test_scan_notes_reset_flood(monkeypatch):
    from asm import scanner
    def fake(ips, ports, timeout, info=None):
        info["flood"] = True
        return ["10.0.2.2"]
    monkeypatch.setattr(scanner.discovery, "discover", fake)
    monkeypatch.setattr(scanner.P, "scan_host", lambda ip, *a, **k: [])
    res = run_scan(Scope.parse(["10.0.2.0/24"]),
                   Options(ports=[80], subdomains=False)).to_dict()
    assert res["hosts"] == ["10.0.2.2"]
    assert any("TCP resets" in n for n in res["notes"])
