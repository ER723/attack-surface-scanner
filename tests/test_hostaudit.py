import os
import sys
from datetime import date

import pytest

from asm import hostaudit as H

posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX file modes do not exist on Windows")


def test_parse_ss_and_exposure():
    out = ("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n"
           "tcp LISTEN 0 128 127.0.0.1:6379 0.0.0.0:*\n"
           "tcp LISTEN 0 128 [::]:3306 [::]:*\n"
           "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n")
    socks = H.parse_ss(out)
    assert ("tcp", "0.0.0.0", 22, "sshd") in socks
    f = H.check_listeners("h", socks)
    checks = {(x.check, x.target) for x in f}
    assert ("host.listen.exposed.mysql", "h:3306/tcp") in checks
    assert not any("6379" in t for _, t in checks)   # loopback-only Redis is fine


def test_parse_proc_net():
    txt = ("  sl local_address rem_address st\n"
           "   0: 0100007F:18EB 00000000:0000 0A 0\n"
           "   1: 00000000:0016 00000000:0000 0A 0\n"
           "   2: 00000000:0050 00000000:0000 01 0\n")
    s = H.parse_proc_net(txt)
    assert ("tcp", "127.0.0.1", 6379, "") in s
    assert ("tcp", "0.0.0.0", 22, "") in s
    assert len(s) == 2


def test_sshd_first_match_wins(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("PermitRootLogin yes\nPasswordAuthentication no\n"
                    "PermitEmptyPasswords yes\n")
    f = H.check_sshd("h", str(main), str(tmp_path / "none"))
    c = {x.check for x in f}
    assert {"host.ssh.root_login", "host.ssh.empty_passwords"} <= c
    assert "host.ssh.password_auth" not in c


@posix_only
def test_accounts(tmp_path):
    pw = tmp_path / "passwd"
    pw.write_text("root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/:/bin/sh\n")
    sh = tmp_path / "shadow"
    sh.write_text("root:$6$x:1:::::\nbob::1:::::\n")
    os.chmod(sh, 0o644)
    f = H.check_accounts("h", str(pw), str(sh))
    c = {x.check for x in f}
    assert c == {"host.account.extra_uid0", "host.shadow.world_readable",
                 "host.account.empty_password"}
    assert all("$6$" not in x.detail + x.title for x in f)  # never leak hashes


def test_sudoers(tmp_path):
    p = tmp_path / "s"
    p.write_text("# c\nDefaults env_reset\nalice ALL=(ALL) NOPASSWD: ALL\n"
                 "bob ALL=(ALL) NOPASSWD: /usr/bin/uptime\n")
    f = H.check_sudoers("h", [str(p)])
    assert sorted(x.severity for x in f) == ["high", "low"]


@posix_only
def test_suid_and_world_writable(tmp_path):
    d = tmp_path / "bin"
    d.mkdir()
    a = d / "python3"; a.write_text("x"); os.chmod(a, 0o4755)
    b = d / "tool"; b.write_text("x"); os.chmod(b, 0o4755)
    c = d / "ww"; c.write_text("x"); os.chmod(c, 0o666)
    f = H.check_suid("h", roots=(str(d),))
    assert {x.check for x in f} == {"host.suid.dangerous", "host.suid.nonstandard"}
    w = H.check_world_writable("h", roots=(str(d),))
    assert [x.target for x in w] == [f"h:{c}"]


@posix_only
def test_ssh_key_perms(tmp_path):
    home = tmp_path / "u"; (home / ".ssh").mkdir(parents=True)
    k = home / ".ssh" / "id_rsa"
    k.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nabc")
    os.chmod(k, 0o644)
    assert H.check_ssh_keys("h", [str(home)])[0].check == "host.sshkey.permissive"
    os.chmod(k, 0o600)
    assert not H.check_ssh_keys("h", [str(home)])


def test_os_eol():
    old = {"ID": "ubuntu", "VERSION_ID": "18.04", "PRETTY_NAME": "Ubuntu 18.04"}
    assert H.check_os_eol("h", old, date(2026, 11, 30))[0].check == "host.os.eol"
    assert not H.check_os_eol("h", {"ID": "ubuntu", "VERSION_ID": "24.04"})


def test_local_only_cli(tmp_path):
    from asm.cli import main
    assert main(["--local-only", "-o", str(tmp_path), "-f", "json"]) == 0
    assert (tmp_path / "latest.json").exists()
    assert main([]) == 64


# ---------------- Windows (logic tested with canned command output) ----------
NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       900
  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1200
  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING       4000
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    10.0.0.5:50000         1.2.3.4:443            ESTABLISHED     77
"""


def test_parse_netstat_tasklist():
    names = H.parse_tasklist('"svchost.exe","900","Services","0","9,000 K"\n'
                             '"System","4","Services","0","100 K"\n')
    assert names["900"] == "svchost.exe"
    s = H.parse_netstat(NETSTAT, names)
    assert ("tcp", "0.0.0.0", 135, "svchost.exe") in s
    assert ("tcp", "[::]", 445, "System") in s
    assert len(s) == 4
    f = {x.check for x in H.check_listeners("h", s)}
    assert "host.listen.exposed.rdp" in f and "host.listen.exposed.smb" in f
    assert not any("5432" in x.target for x in H.check_listeners("h", s))


def test_reg_parsers():
    t = "HKEY\\x\n    fDenyTSConnections    REG_DWORD    0x0\n"
    assert H.parse_reg_dword(t, "fDenyTSConnections") == 0
    assert H.parse_reg_sz("    AutoAdminLogon    REG_SZ    1\n", "AutoAdminLogon") == "1"
    assert H.parse_reg_dword("", "x") is None


def test_unquoted_service_path():
    assert H.unquoted_service_path(r"C:\Program Files\App\svc.exe -k run")
    assert not H.unquoted_service_path(r'"C:\Program Files\App\svc.exe" -k run')
    assert not H.unquoted_service_path(r"C:\Windows\System32\svchost.exe -k netsvcs")


def test_windows_eol():
    assert H.check_windows_eol("h", "10", 19045, date(2026, 11, 30))
    assert not H.check_windows_eol("h", "10", 22631, date(2026, 11, 30))
    assert not H.check_windows_eol("h", "11", 26100)
    assert H.check_windows_eol("h", "2012ServerR2", None)


def test_check_windows_with_canned_output(monkeypatch):
    def fake_run(cmd, timeout=20.0):
        j = " ".join(cmd)
        if cmd[0] == "netsh":
            return ("Domain Profile Settings:\n----\nState                                 ON\n\n"
                    "Public Profile Settings:\n----\nState                                 OFF\n")
        if "Get-MpComputerStatus" in j:
            return '{"AntivirusEnabled":true,"RealTimeProtectionEnabled":false,"AntivirusSignatureAge":30}'
        if cmd[0] == "reg":
            val = cmd[4]
            if val == "fDenyTSConnections":
                return "    fDenyTSConnections    REG_DWORD    0x0\n"
            if val == "UserAuthentication":
                return "    UserAuthentication    REG_DWORD    0x0\n"
            if val == "EnableLUA":
                return "    EnableLUA    REG_DWORD    0x0\n"
            if val == "AutoAdminLogon":
                return "    AutoAdminLogon    REG_SZ    1\n"
            if val == "DefaultPassword":
                return "    DefaultPassword    REG_SZ    hunter2\n"
        if "Get-SmbServerConfiguration" in j:
            return '{"EnableSMB1Protocol":true,"RequireSecuritySignature":false}'
        if "Get-LocalUser" in j:
            return ('[{"Name":"Guest","Enabled":true,"PasswordRequired":false},'
                    '{"Name":"bob","Enabled":true,"PasswordRequired":true}]')
        if cmd[0] == "manage-bde":
            return "Protection Status:    Protection Off\n"
        if "Win32_Service" in j:
            return '[{"Name":"Bad","PathName":"C:\\\\Program Files\\\\X\\\\x.exe"}]'
        if "Get-HotFix" in j:
            return "2025-01-01\n"
        return ""
    monkeypatch.setattr(H, "_run", fake_run)
    f = H.check_windows("h")
    checks = {x.check for x in f}
    assert {"host.firewall.off", "host.defender.realtime_off",
            "host.defender.stale_signatures", "host.rdp.no_nla", "host.uac.disabled",
            "host.autologon", "host.smb.v1", "host.smb.signing_optional",
            "host.account.guest_enabled", "host.account.no_password_required",
            "host.bitlocker.off", "host.service.unquoted_path",
            "host.updates.stale"} <= checks
    assert next(x for x in f if x.check == "host.autologon").severity == "high"
    assert all("hunter2" not in x.title + x.detail for x in f)  # never leak secrets


# ---------------- regression: unreadable paths must not crash the audit -------
def test_unreadable_dirs_do_not_crash(monkeypatch):
    real = os.listdir

    def deny(path):
        if str(path).startswith(("/etc/sudoers.d", "/etc/cron", "/etc/ssh")):
            raise PermissionError(13, "denied", path)
        return real(path)

    monkeypatch.setattr(os, "listdir", deny)
    assert H.check_sudoers("h") is not None
    assert H.check_cron("h") is not None
    assert H.check_sshd("h", "/nonexistent", "/etc/ssh/sshd_config.d") == []


def test_one_failing_check_becomes_info_finding(monkeypatch):
    def boom(host):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(H, "check_listeners", boom)
    _, findings = H.audit_local()
    failed = [x for x in findings if x.check == "host.check_failed"]
    assert failed and failed[0].severity == "info"
    assert "kaboom" in failed[0].detail


def test_sudo_classification():
    c = H.classify_sudo_nopasswd
    assert c("ALL") == "high"
    assert c("/usr/sbin/openvas") == "low"
    assert c("/usr/bin/uptime, /usr/bin/who") == "low"
    assert c("/bin/bash") == "medium"            # shell
    assert c("/usr/bin/vim /etc/x") == "medium"  # editor can spawn a shell
    assert c("/usr/bin/systemctl restart *") == "medium"  # wildcard + risky
    assert c("/usr/bin/tail -f /var/log/*") == "medium"   # wildcard
    assert c("/usr/bin/uptime, ALL") == "high"


def test_parse_tasklist_ignores_nul_bytes():
    # Found by the fuzz harness: csv.reader raised on NUL under Python 3.9/3.10.
    assert H.parse_tasklist('"a.exe",\x00"1"\n"b.exe","2"\n') == {"1": "a.exe", "2": "b.exe"}
