"""Shared data models."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    check: str            # stable identifier, e.g. "tls.expired"
    severity: str         # one of SEVERITIES
    target: str           # host or host:port
    title: str
    detail: str = ""
    remediation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Stable id used for diffing scans (ignores volatile evidence)."""
        raw = f"{self.check}|{self.target}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d


@dataclass
class OpenPort:
    host: str
    port: int
    service: str = "unknown"
    banner: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    started: str = ""
    finished: str = ""
    scope: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    subdomains: list[str] = field(default_factory=list)
    open_ports: list[OpenPort] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    system: dict[str, Any] = field(default_factory=dict)
    suppressed: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "started": self.started,
            "finished": self.finished,
            "scope": self.scope,
            "hosts": self.hosts,
            "subdomains": self.subdomains,
            "open_ports": [p.to_dict() for p in self.open_ports],
            "findings": [f.to_dict() for f in sorted(
                self.findings, key=lambda f: -SEV_RANK[f.severity])],
            "errors": self.errors,
            "system": self.system,
            "suppressed": [f.to_dict() for f in self.suppressed],
            "notes": self.notes,
        }
