"""TCP connect port scanning, banner grabbing and risky-service findings.

Only full TCP connects are used (no raw packets, no root needed), and
concurrency plus per-host rate are bounded.
"""
from __future__ import annotations

import concurrent.futures as cf
import socket
import time

from .models import Finding, OpenPort

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465,
    587, 631, 993, 995, 1433, 1521, 1723, 2049, 2375, 2376, 3000, 3306, 3389,
    5000, 5432, 5601, 5672, 5900, 5985, 5986, 6379, 6443, 7001, 8000, 8008,
    8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300, 10250, 11211, 15672,
    27017, 50000,
]

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    587: "submission", 631: "ipp", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 1723: "pptp", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
    3000: "http-alt", 3306: "mysql", 3389: "rdp", 5000: "http-alt",
    5432: "postgres", 5601: "kibana", 5672: "amqp", 5900: "vnc",
    5985: "winrm", 5986: "winrm-tls", 6379: "redis", 6443: "k8s-api",
    7001: "weblogic", 8000: "http-alt", 8008: "http-alt", 8080: "http-proxy",
    8081: "http-alt", 8443: "https-alt", 8888: "http-alt", 9000: "http-alt",
    9090: "http-alt", 9200: "elasticsearch", 9300: "elasticsearch-node",
    10250: "kubelet", 11211: "memcached", 15672: "rabbitmq-mgmt",
    27017: "mongodb", 50000: "db2",
}

HTTP_PORTS = {80, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8888, 9000, 9090,
              9200, 15672}
TLS_PORTS = {443, 465, 636, 993, 995, 2376, 5986, 6443, 8443}

# port -> (severity, title, remediation). Exposure of these to untrusted
# networks is rarely intended.
RISKY = {
    23: ("high", "Telnet exposed (cleartext remote shell)", "Disable; use SSH."),
    21: ("medium", "FTP exposed (cleartext credentials)", "Use SFTP/FTPS."),
    445: ("high", "SMB exposed", "Block at the perimeter; patch; require signing."),
    139: ("medium", "NetBIOS exposed", "Block at the perimeter."),
    135: ("medium", "MS-RPC exposed", "Block at the perimeter."),
    3389: ("high", "RDP exposed", "Place behind VPN/RD Gateway with MFA and NLA."),
    5900: ("high", "VNC exposed", "Tunnel via VPN/SSH; require strong auth."),
    5985: ("medium", "WinRM (HTTP) exposed", "Restrict to management network."),
    1433: ("high", "MSSQL exposed", "Restrict database ports to app tier."),
    1521: ("high", "Oracle DB exposed", "Restrict database ports to app tier."),
    3306: ("high", "MySQL exposed", "Restrict database ports to app tier."),
    5432: ("high", "PostgreSQL exposed", "Restrict database ports to app tier."),
    27017: ("high", "MongoDB exposed", "Bind to localhost/private; enable auth."),
    6379: ("high", "Redis exposed", "Bind to private interface; enable AUTH/ACLs."),
    11211: ("high", "Memcached exposed", "Bind to localhost; disable UDP."),
    9200: ("high", "Elasticsearch exposed", "Enable security; restrict network access."),
    9300: ("high", "Elasticsearch transport exposed", "Restrict network access."),
    5601: ("medium", "Kibana exposed", "Put behind authentication/VPN."),
    2375: ("critical", "Docker API exposed without TLS",
           "Never expose; use TLS client auth or SSH."),
    10250: ("high", "Kubelet API exposed", "Require authn/authz; restrict network."),
    6443: ("low", "Kubernetes API server exposed", "Restrict by source IP."),
    2049: ("medium", "NFS exposed", "Restrict exports and network access."),
    111: ("medium", "rpcbind exposed", "Block at the perimeter."),
    161: ("medium", "SNMP exposed", "Use SNMPv3; restrict by source."),
    5672: ("medium", "AMQP exposed", "Restrict to application network."),
    15672: ("medium", "RabbitMQ management exposed", "Restrict and change defaults."),
    389: ("medium", "LDAP (cleartext) exposed", "Use LDAPS/StartTLS; restrict."),
    1723: ("medium", "PPTP VPN exposed", "PPTP is broken; migrate to modern VPN."),
    7001: ("medium", "WebLogic port exposed", "Restrict admin consoles."),
}

PROBES = {  # light, benign protocol nudges for banner capture
    80: b"HEAD / HTTP/1.0\r\n\r\n", 8080: b"HEAD / HTTP/1.0\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\n\r\n", 8888: b"HEAD / HTTP/1.0\r\n\r\n",
    6379: b"PING\r\n",
}


def parse_ports(spec: str) -> list[int]:
    if spec in ("top", ""):
        return list(TOP_PORTS)
    if spec == "all":
        return list(range(1, 65536))
    ports: set[int] = set()
    for raw_part in spec.split(","):
        part = raw_part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            lo, hi = int(a), int(b)
            if lo < 1 or hi > 65535:  # check before expanding: '1-999999999999' must not eat memory
                raise ValueError(f"invalid ports: {part}")
            ports.update(range(lo, hi + 1))
        elif part:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"invalid ports: {bad}")
    return sorted(ports)


def _grab_banner(sock: socket.socket, port: int, timeout: float) -> str:
    sock.settimeout(timeout)
    try:
        probe = PROBES.get(port)
        if probe:
            sock.sendall(probe)
        data = sock.recv(256)
        return data.decode("latin-1", "replace").strip().replace("\r", "")[:200]
    except OSError:
        return ""


def scan_port(host: str, port: int, timeout: float, banner: bool = True
              ) -> OpenPort | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            b = ""
            if banner and port not in TLS_PORTS:
                b = _grab_banner(s, port, min(timeout, 1.5))
            return OpenPort(host, port, SERVICE_NAMES.get(port, "unknown"), b)
    except OSError:
        return None


def scan_host(host: str, ports: list[int], timeout: float = 1.0,
              threads: int = 100, delay: float = 0.0) -> list[OpenPort]:
    def one(p: int):
        if delay:
            time.sleep(delay)  # nosemgrep: arbitrary-sleep  (user-set --delay throttle)
        return scan_port(host, p, timeout)

    with cf.ThreadPoolExecutor(max_workers=threads) as ex:
        return sorted((r for r in ex.map(one, ports) if r),
                      key=lambda r: r.port)


def port_findings(op: OpenPort) -> list[Finding]:
    out: list[Finding] = []
    tgt = f"{op.host}:{op.port}"
    risk = RISKY.get(op.port)
    if risk:
        sev, title, rem = risk
        out.append(Finding(f"port.risky.{op.service}", sev, tgt, title,
                           f"Port {op.port}/{op.service} is reachable.", rem,
                           {"banner": op.banner}))
    b = op.banner.lower()
    if op.port == 6379 and b.startswith("+pong"):
        out.append(Finding("redis.unauthenticated", "critical", tgt,
                           "Redis responds without authentication",
                           "PING returned +PONG with no AUTH.",
                           "Enable requirepass/ACLs; bind to private interface."))
    if b.startswith("ssh-1.") or "ssh-1.99" in b:
        out.append(Finding("ssh.protocol1", "high", tgt,
                           "SSH protocol 1 supported", op.banner,
                           "Disable SSHv1."))
    if op.banner and any(k in b for k in ("openssh_4", "openssh_5", "openssh_6")):
        out.append(Finding("ssh.old_version", "medium", tgt,
                           "Outdated OpenSSH version", op.banner,
                           "Upgrade OpenSSH."))
    if op.banner and not risk:
        out.append(Finding("banner.disclosure", "info", tgt,
                           "Service banner disclosed", op.banner,
                           "Consider suppressing version details."))
    return out
