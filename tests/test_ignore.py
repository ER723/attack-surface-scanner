import json
from datetime import date

import pytest

from asm import ignore
from asm.cli import main
from asm.models import Finding


def F(check, target):
    return Finding(check, "high", target, check)


def test_parse_and_match():
    rules = ignore.parse("""
# comment
host.ssh.x11
host.sudo.nopasswd *:/etc/sudoers.d/kali-*:*   # trailing comment
tls.* "10.0.0.5:8443" until=2027-03-31
""")
    assert [r.check for r in rules] == ["host.ssh.x11", "host.sudo.nopasswd", "tls.*"]
    assert rules[2].until == date(2027, 3, 31) and rules[2].line == 5
    kept, sup, notes = ignore.apply(
        [F("host.ssh.x11", "a:sshd_config"),
         F("host.sudo.nopasswd", "a:/etc/sudoers.d/kali-grant-root:%g"),
         F("host.sudo.nopasswd", "a:/etc/sudoers:bob"),
         F("tls.expired", "10.0.0.5:8443"),
         F("tls.expired", "10.0.0.6:8443")], rules, date(2026, 11, 30))
    assert [f.target for f in kept] == ["a:/etc/sudoers:bob", "10.0.0.6:8443"]
    assert len(sup) == 3 and notes == []


def test_expired_rule_resurfaces_and_unused_rule_noted():
    rules = ignore.parse("host.ssh.x11 * until=2026-01-01\nno.such.check\n")
    kept, sup, notes = ignore.apply([F("host.ssh.x11", "a:x")], rules,
                                    date(2026, 11, 30))
    assert len(kept) == 1 and sup == []
    assert any("expired" in n for n in notes)
    assert any("matched nothing" in n for n in notes)


@pytest.mark.parametrize("bad", ["a b c", "x until=31-12-2026", 'x "unterminated'])
def test_bad_syntax(bad):
    with pytest.raises(ignore.IgnoreError):
        ignore.parse(bad)


def test_cli_ignore_end_to_end(tmp_path, capsys):
    ign = tmp_path / "ign.txt"
    ign.write_text("*\n")  # suppress everything
    out = tmp_path / "out"
    assert main(["--local-only", "--ignore", str(ign), "-o", str(out), "-f", "json",
                 "--fail-on", "info"]) == 0
    res = json.loads((out / "latest.json").read_text())
    assert res["findings"] == []
    assert main(["--local-only", "--ignore", str(tmp_path / "missing"),
                 "-o", str(out)]) == 64
