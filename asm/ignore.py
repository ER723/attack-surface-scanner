"""Ignore (accepted-risk) file support.

One rule per line; '#' starts a comment; shell-style quoting is allowed:

    <check-glob> [<target-glob>] [until=YYYY-MM-DD]

Examples:
    host.ssh.x11                                       # all hosts, any target
    host.sudo.nopasswd *:/etc/sudoers.d/kali-grant-root:*
    tls.self_signed 10.0.0.5:8443 until=2027-03-31     # review date

A rule with `until=` stops suppressing after that date, so accepted risks
resurface for review. Suppressed findings are not dropped silently: they are
listed separately in the report and never count toward --fail-on.
"""
from __future__ import annotations

import fnmatch
import shlex
from dataclasses import dataclass
from datetime import date

from .models import Finding


class IgnoreError(ValueError):
    pass


@dataclass
class Rule:
    check: str
    target: str = "*"
    until: date | None = None
    line: int = 0

    def expired(self, today: date) -> bool:
        return self.until is not None and today > self.until

    def matches(self, f: Finding) -> bool:
        return (fnmatch.fnmatchcase(f.check, self.check)
                and fnmatch.fnmatchcase(f.target, self.target))

    def __str__(self) -> str:
        u = f" until={self.until.isoformat()}" if self.until else ""
        return f"{self.check} {self.target}{u}"


def parse(text: str) -> list[Rule]:
    rules: list[Rule] = []
    for n, raw in enumerate(text.splitlines(), 1):
        try:
            parts = shlex.split(raw, comments=True)
        except ValueError as e:
            raise IgnoreError(f"line {n}: {e}") from None
        if not parts:
            continue
        until = None
        plain = []
        for p in parts:
            if p.startswith("until="):
                try:
                    until = date.fromisoformat(p[6:])
                except ValueError:
                    raise IgnoreError(
                        f"line {n}: bad date {p[6:]!r} (use YYYY-MM-DD)") from None
            else:
                plain.append(p)
        if not 1 <= len(plain) <= 2:
            raise IgnoreError(
                f"line {n}: expected '<check-glob> [<target-glob>] [until=DATE]'")
        rules.append(Rule(plain[0], plain[1] if len(plain) == 2 else "*", until, n))
    return rules


def load(path: str) -> list[Rule]:
    try:
        with open(path, encoding="utf-8") as fh:  # NOSONAR - path is an operator-supplied CLI argument, not untrusted input
            return parse(fh.read())
    except OSError as e:
        raise IgnoreError(f"cannot read ignore file: {e}") from None


def apply(findings: list[Finding], rules: list[Rule], today: date | None = None
          ) -> tuple[list[Finding], list[Finding], list[str]]:
    """-> (kept, suppressed, notes)"""
    today = today or date.today()
    active = [r for r in rules if not r.expired(today)]
    notes = [f"ignore rule expired, no longer suppressing (line {r.line}): {r}"
             for r in rules if r.expired(today)]
    kept, suppressed = [], []
    used: set[int] = set()
    for f in findings:
        hit = next((r for r in active if r.matches(f)), None)
        if hit:
            suppressed.append(f)
            used.add(id(hit))
        else:
            kept.append(f)
    notes += [f"ignore rule matched nothing (line {r.line}): {r}"
              for r in active if id(r) not in used]
    return kept, suppressed, notes
