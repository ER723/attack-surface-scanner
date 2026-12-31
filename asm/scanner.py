"""Scan orchestration: scope -> discovery -> ports -> TLS/HTTP -> findings."""
from __future__ import annotations

import concurrent.futures as cf
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import discovery, dnsrecon, httpcheck, tlscheck
from . import ports as P
from .models import Finding, ScanResult
from .scope import Scope, resolve

log = logging.getLogger("asm")


@dataclass
class Options:
    ports: list[int] = field(default_factory=lambda: list(P.TOP_PORTS))
    timeout: float = 1.0
    threads: int = 100
    host_threads: int = 8
    delay: float = 0.0
    subdomains: bool = True
    wordlist: list[str] = field(default_factory=lambda: list(dnsrecon.BUILTIN_WORDS))
    http_paths: bool = True
    strict_ip_scope: bool = False  # only scan resolved IPs that are in scope
    local: bool = False            # also audit the local system
    network: bool = True           # False => host audit only
    ignore_rules: list = field(default_factory=list)  # asm.ignore.Rule
    discovery: bool = True         # skip dead addresses inside CIDR ranges
    discovery_ports: list[int] = field(default_factory=lambda: list(discovery.DISCOVERY_PORTS))
    discovery_timeout: float = 0.5


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run_scan(scope: Scope | None, opt: Options) -> ScanResult:
    res = ScanResult(started=_now(),
                     scope=scope.all_entries() if scope else ["(local system)"])
    if opt.local:
        from . import hostaudit
        res.system, host_findings = hostaudit.audit_local()
        res.findings += host_findings
    if not opt.network or scope is None:
        return _finish(res, opt)
    targets: dict[str, list[str]] = {}   # name -> ips

    # ---- 1. Discovery ------------------------------------------------
    for seed in scope.seed_targets():
        ips = resolve(seed)
        if not ips:
            res.errors.append(f"could not resolve {seed}")
            continue
        targets[seed] = ips

    for d in scope.domains:
        if d == "localhost":
            continue
        res.findings += dnsrecon.check_domain(d)
        if opt.subdomains:
            subs = dnsrecon.enumerate_subdomains(d, opt.wordlist)
            for fq, ips in subs.items():
                if scope.contains_host(fq):
                    targets.setdefault(fq, ips)
                    res.subdomains.append(fq)
                    t = dnsrecon.check_takeover(fq)
                    if t:
                        res.findings.append(t)
            # CNAME check is irrelevant for names that don't resolve, but
            # dangling CNAMEs *don't* resolve, so probe wordlist misses too.
    res.subdomains = sorted(set(res.subdomains))

    # ---- 2. Collapse names to unique IPs, honouring strict scope -------
    ip_to_names: dict[str, list[str]] = {}
    for name, ips in targets.items():
        for ip in ips:
            if opt.strict_ip_scope and not scope.contains_ip(ip):
                res.errors.append(f"skipped {ip} ({name}): outside IP scope")
                continue
            ip_to_names.setdefault(ip, []).append(name)
    # ---- 2b. Host discovery: only for addresses that came from a CIDR ----
    if opt.discovery and scope.networks:
        explicit = set(scope.hosts)
        candidates = [ip for ip, names in ip_to_names.items()
                      if names == [ip] and ip not in explicit
                      and any(_in_net(ip, n) for n in scope.networks)]
        if candidates:
            info: dict = {}
            alive = set(discovery.discover(
                candidates, opt.discovery_ports, opt.discovery_timeout, info=info))
            for ip in candidates:
                if ip not in alive:
                    del ip_to_names[ip]
            if info.get("flood"):
                res.notes.append(
                    "nearly every address answered with TCP resets (typical of NAT "
                    "or proxy networks such as VirtualBox NAT), so resets were "
                    "ignored: only addresses that accepted a connection or "
                    "replied to ping were counted as alive")
            res.notes.append(
                f"host discovery: {len(alive)} of {len(candidates)} addresses "
                f"in CIDR ranges responded; the rest were skipped "
                f"(use --no-discovery to scan every address)")
    res.hosts = sorted(ip_to_names)

    # ---- 3. Per-host port scan + service checks -------------------------
    def scan_one(ip: str):
        names = ip_to_names[ip]
        hostname = next((n for n in names if not _is_ip(n)), None)
        found = P.scan_host(ip, opt.ports, opt.timeout, opt.threads, opt.delay)
        fnd: list[Finding] = []
        for op in found:
            fnd += P.port_findings(op)
            if op.port in P.TLS_PORTS:
                fnd += tlscheck.check_tls(ip, op.port, hostname)
                if op.port in (443, 8443):
                    fnd += httpcheck.check_http(ip, op.port, True, hostname,
                                                paths=opt.http_paths)
            elif op.port in P.HTTP_PORTS or op.banner.startswith("HTTP/"):
                fnd += httpcheck.check_http(ip, op.port, False, hostname,
                                            paths=opt.http_paths)
        return found, fnd

    with cf.ThreadPoolExecutor(max_workers=opt.host_threads) as ex:
        futs = {ex.submit(scan_one, ip): ip for ip in ip_to_names}
        for fut in cf.as_completed(futs):
            ip = futs[fut]
            try:
                found, fnd = fut.result()
                res.open_ports += found
                res.findings += fnd
                log.info("%s: %d open ports", ip, len(found))
            except Exception as e:  # keep scanning other hosts
                res.errors.append(f"{ip}: {e!r}")

    res.open_ports.sort(key=lambda p: (p.host, p.port))
    return _finish(res, opt)


def _finish(res: ScanResult, opt: Options) -> ScanResult:
    res.findings = _dedupe(res.findings)
    if opt.ignore_rules:
        from . import ignore
        res.findings, res.suppressed, notes = ignore.apply(
            res.findings, opt.ignore_rules)
        res.notes += notes
    res.finished = _now()
    return res


def _dedupe(findings: list[Finding]) -> list[Finding]:
    uniq: dict[tuple, Finding] = {}
    for f in findings:
        uniq.setdefault((f.check, f.target), f)
    return list(uniq.values())


def _in_net(ip: str, net) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def _is_ip(s: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False
