"""Scope handling and authorization guard.

The scanner only touches targets that are explicitly listed in scope.
Targets outside private/loopback space additionally require an explicit
--authorized acknowledgement so the tool is not casually pointed at
systems the operator does not own or have permission to test.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field

MAX_CIDR_HOSTS = 4096
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)


class ScopeError(ValueError):
    pass


@dataclass
class Scope:
    domains: list[str] = field(default_factory=list)
    networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)  # single IPs / hostnames

    @classmethod
    def parse(cls, entries: list[str]) -> Scope:
        s = cls()
        for raw in entries:
            e = raw.strip()
            if not e or e.startswith("#"):
                continue
            e = e.split("#", 1)[0].strip()
            try:
                if "/" in e:
                    net = ipaddress.ip_network(e, strict=False)
                    if net.num_addresses > MAX_CIDR_HOSTS:
                        raise ScopeError(
                            f"{e}: too large (max {MAX_CIDR_HOSTS} addresses)")
                    s.networks.append(net)
                    continue
                ipaddress.ip_address(e)
                s.hosts.append(e)
            except ScopeError:
                raise
            except ValueError as exc:
                if e.startswith("*."):
                    e = e[2:]
                if not _DOMAIN_RE.match(e) and e != "localhost":
                    raise ScopeError(f"invalid scope entry: {raw!r}") from exc
                s.domains.append(e.lower())
        if not (s.domains or s.networks or s.hosts):
            raise ScopeError("scope is empty")
        return s

    @classmethod
    def from_file(cls, path: str) -> Scope:
        with open(path, encoding="utf-8") as fh:  # NOSONAR - path is an operator-supplied CLI argument, not untrusted input
            return cls.parse(fh.read().splitlines())

    # ---- membership -------------------------------------------------
    def contains_host(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        for d in self.domains:
            if host == d or host.endswith("." + d):
                return True
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return host in self.hosts
        return host in self.hosts or any(ip in n for n in self.networks)

    def contains_ip(self, ip: str) -> bool:
        return self.contains_host(ip)

    def seed_targets(self) -> list[str]:
        """Explicit starting points: IPs from networks, hosts and apex domains."""
        out: list[str] = []
        for n in self.networks:
            hosts = list(n.hosts()) or list(n)
            out.extend(str(h) for h in hosts)
        out.extend(self.hosts)
        out.extend(self.domains)
        seen, uniq = set(), []
        for t in out:
            if t not in seen:
                seen.add(t)
                uniq.append(t)
        return uniq

    def all_entries(self) -> list[str]:
        return ([str(n) for n in self.networks] + self.hosts + self.domains)

    def needs_authorization(self) -> bool:
        """True if any entry is publicly routable (or a domain)."""
        if self.domains:
            for d in self.domains:
                if d != "localhost":
                    return True
        for n in self.networks:
            if not (n.is_private or n.is_loopback or n.is_link_local):
                return True
        for h in self.hosts:
            try:
                ip = ipaddress.ip_address(h)
            except ValueError:
                return True
            if not (ip.is_private or ip.is_loopback or ip.is_link_local):
                return True
        return False


def resolve(host: str) -> list[str]:
    """Resolve host to unique IPs (v4+v6); empty on failure."""
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    return sorted({str(i[4][0]) for i in infos})
