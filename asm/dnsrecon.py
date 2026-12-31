"""DNS discovery and email/DNS hygiene checks.

Uses `dnspython` when installed (richer record types, zone-transfer test);
falls back to the standard library resolver (A/AAAA only) otherwise.
"""
from __future__ import annotations

import concurrent.futures as cf
import logging
import socket

from .models import Finding

log = logging.getLogger("asm")

try:  # optional dependency
    import dns.exception
    import dns.query
    import dns.resolver
    import dns.zone
    HAVE_DNSPYTHON = True
except Exception:  # pragma: no cover
    HAVE_DNSPYTHON = False

BUILTIN_WORDS = ["www", "mail", "smtp", "imap", "pop", "ftp", "sftp", "ns1", "ns2", "vpn", "remote", "dev", "test", "staging", "stage", "qa", "uat", "api", "app", "portal", "admin", "intranet", "internal", "git", "gitlab", "jenkins", "ci", "build", "grafana", "kibana", "prometheus", "monitor", "status", "jira", "wiki", "docs", "help", "support", "shop", "store", "blog", "cdn", "static", "assets", "media", "img", "auth", "sso", "login", "id", "owa", "webmail", "autodiscover", "db", "sql", "mysql", "postgres", "redis", "mongo", "elastic", "backup", "old", "new", "beta", "demo", "sandbox", "proxy", "gateway", "fw", "firewall", "rdp", "ssh", "bastion", "jump", "files", "share", "cloud", "s3", "dashboard", "console", "crm", "erp", "hr", "m", "mobile", "secure"]


def _lookup_a(name: str) -> list[str]:
    try:
        return sorted({str(i[4][0]) for i in socket.getaddrinfo(
            name, None, proto=socket.IPPROTO_TCP)})
    except socket.gaierror:
        return []


def _wildcard_ips(domain: str) -> set[str]:
    return set(_lookup_a(f"zz-nonexistent-{abs(hash(domain)) % 10**8}.{domain}"))


def enumerate_subdomains(domain: str, words: list[str], threads: int = 50
                         ) -> dict[str, list[str]]:
    """Brute-force subdomains, filtering wildcard DNS responses."""
    wild = _wildcard_ips(domain)
    found: dict[str, list[str]] = {}

    def probe(w: str):
        fqdn = f"{w}.{domain}"
        ips = _lookup_a(fqdn)
        if ips and not (wild and set(ips) <= wild):
            return fqdn, ips
        return None

    with cf.ThreadPoolExecutor(max_workers=threads) as ex:
        for r in ex.map(probe, words):
            if r:
                found[r[0]] = r[1]
    return found


def _txt(resolver, name: str) -> list[str]:
    try:
        ans = resolver.resolve(name, "TXT")
        return [b"".join(r.strings).decode("utf-8", "replace") for r in ans]
    except Exception:
        return []


def check_domain(domain: str, timeout: float = 5.0) -> list[Finding]:
    """Email-auth and DNS posture checks for an apex domain."""
    f: list[Finding] = []
    if not HAVE_DNSPYTHON:
        return f
    res = dns.resolver.Resolver()
    res.lifetime = timeout

    txts = _txt(res, domain)
    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    if not spf:
        f.append(Finding("dns.spf.missing", "medium", domain,
                         "No SPF record",
                         "Domain can be spoofed in email more easily.",
                         "Publish an SPF TXT record ending in -all or ~all."))
    else:
        rec = spf[0].lower()
        if rec.endswith("+all") or " +all" in rec:
            f.append(Finding("dns.spf.permissive", "high", domain,
                             "SPF allows any sender (+all)", spf[0],
                             "Use -all or ~all."))
        elif "?all" in rec:
            f.append(Finding("dns.spf.neutral", "low", domain,
                             "SPF is neutral (?all)", spf[0],
                             "Use -all or ~all."))

    dmarc = _txt(res, f"_dmarc.{domain}")
    dmarc = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
    if not dmarc:
        f.append(Finding("dns.dmarc.missing", "medium", domain,
                         "No DMARC record", "",
                         "Publish _dmarc TXT with p=quarantine or p=reject."))
    elif "p=none" in dmarc[0].lower().replace(" ", ""):
        f.append(Finding("dns.dmarc.monitor_only", "low", domain,
                         "DMARC policy is p=none", dmarc[0],
                         "Move to p=quarantine/reject once reports are clean."))

    # Zone transfer attempt against authoritative NS (read-only AXFR request)
    try:
        for ns in res.resolve(domain, "NS"):
            nsname = str(ns.target).rstrip(".")
            for ip in _lookup_a(nsname)[:2]:
                try:
                    z = dns.zone.from_xfr(dns.query.xfr(ip, domain, lifetime=timeout))
                    f.append(Finding(
                        "dns.axfr.open", "high", f"{domain}@{nsname}",
                        "DNS zone transfer (AXFR) allowed",
                        f"{len(z.nodes)} names disclosed.",
                        "Restrict AXFR to secondary nameservers.",
                        {"nameserver": nsname}))
                    break
                except (dns.exception.DNSException, OSError, EOFError, ValueError):
                    continue  # refused / timed out / not a zone: expected
    except (dns.exception.DNSException, OSError):
        log.debug("NS lookup for %s failed; skipping AXFR test", domain)
    return f


def check_takeover(sub: str) -> Finding | None:
    """Dangling CNAME heuristic: CNAME to a 3rd-party host that no longer resolves."""
    if not HAVE_DNSPYTHON:
        return None
    try:
        ans = dns.resolver.resolve(sub, "CNAME", lifetime=5)
    except Exception:
        return None
    target = str(ans[0].target).rstrip(".")
    if _lookup_a(target):
        return None
    return Finding("dns.dangling_cname", "high", sub,
                   "Dangling CNAME (possible subdomain takeover)",
                   f"{sub} -> {target}, which does not resolve.",
                   "Remove the CNAME or reclaim the target resource.",
                   {"cname": target})
