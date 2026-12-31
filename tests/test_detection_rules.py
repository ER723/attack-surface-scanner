"""Detection-rule tests.

Each rule gets a positive fixture (the rule must fire) and, where it is
cheap, a negative fixture (a healthy configuration must stay silent).  A
meta-test at the bottom fails if a rule ID is added to the source without a
test that mentions it, so rules cannot silently go untested.

All fixtures are mocked: no network, no real system state, any OS.
"""
from __future__ import annotations

import os
import re
import ssl
import stat
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asm import dnsrecon, httpcheck, tlscheck
from asm import hostaudit as H
from asm import ports as P
from asm.models import OpenPort

posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX file modes do not exist on Windows")
needs_dnspython = pytest.mark.skipif(
    not dnsrecon.HAVE_DNSPYTHON, reason="dnspython not installed")


def ids(findings):
    return {f.check for f in findings}


# ---------------------------------------------------------------- DNS

class _FakeResolver:
    """Stands in for dns.resolver.Resolver; answers TXT from a table."""
    txt: dict[str, list[str]] = {}

    def __init__(self):
        self.lifetime = None

    def resolve(self, name, rtype):
        if rtype == "TXT" and name in self.txt:
            return [SimpleNamespace(strings=[v.encode()]) for v in self.txt[name]]
        raise dnsrecon.dns.resolver.NXDOMAIN()


def _dns(monkeypatch, table):
    _FakeResolver.txt = table
    monkeypatch.setattr(dnsrecon.dns.resolver, "Resolver", _FakeResolver)


@needs_dnspython
def test_dns_spf_and_dmarc_missing(monkeypatch):
    _dns(monkeypatch, {})
    assert {"dns.spf.missing", "dns.dmarc.missing"} <= ids(
        dnsrecon.check_domain("example.test"))


@needs_dnspython
@pytest.mark.parametrize("spf,rule", [
    ("v=spf1 +all", "dns.spf.permissive"),
    ("v=spf1 include:_spf.example.net ?all", "dns.spf.neutral"),
])
def test_dns_spf_weak(monkeypatch, spf, rule):
    _dns(monkeypatch, {"example.test": [spf],
                       "_dmarc.example.test": ["v=DMARC1; p=reject"]})
    assert rule in ids(dnsrecon.check_domain("example.test"))


@needs_dnspython
def test_dns_dmarc_monitor_only_and_clean_domain(monkeypatch):
    _dns(monkeypatch, {"example.test": ["v=spf1 -all"],
                       "_dmarc.example.test": ["v=DMARC1; p=none"]})
    assert "dns.dmarc.monitor_only" in ids(dnsrecon.check_domain("example.test"))
    _dns(monkeypatch, {"example.test": ["v=spf1 -all"],
                       "_dmarc.example.test": ["v=DMARC1; p=reject"]})
    assert dnsrecon.check_domain("example.test") == []   # healthy: silent


@needs_dnspython
def test_dns_dangling_cname(monkeypatch):
    answer = [SimpleNamespace(target="gone.example.net.")]
    monkeypatch.setattr(dnsrecon.dns.resolver, "resolve",
                        lambda *a, **k: answer)
    monkeypatch.setattr(dnsrecon, "_lookup_a", lambda n: [])
    assert dnsrecon.check_takeover("app.example.test").check == "dns.dangling_cname"
    monkeypatch.setattr(dnsrecon, "_lookup_a", lambda n: ["192.0.2.1"])
    assert dnsrecon.check_takeover("app.example.test") is None


@needs_dnspython
def test_dns_axfr_open(monkeypatch):
    class NS(_FakeResolver):
        def resolve(self, name, rtype):
            if rtype == "NS":
                return [SimpleNamespace(target="ns1.example.test.")]
            return super().resolve(name, rtype)
    NS.txt = {"example.test": ["v=spf1 -all"],
              "_dmarc.example.test": ["v=DMARC1; p=reject"]}
    monkeypatch.setattr(dnsrecon.dns.resolver, "Resolver", NS)
    monkeypatch.setattr(dnsrecon, "_lookup_a", lambda n: ["192.0.2.53"])
    monkeypatch.setattr(dnsrecon.dns.query, "xfr", lambda *a, **k: iter(()))
    monkeypatch.setattr(dnsrecon.dns.zone, "from_xfr",
                        lambda xfr: SimpleNamespace(nodes={"a": 1, "b": 2}))
    assert "dns.axfr.open" in ids(dnsrecon.check_domain("example.test"))

    def refused(*a, **k):
        raise dnsrecon.dns.exception.FormError("refused")
    monkeypatch.setattr(dnsrecon.dns.zone, "from_xfr", refused)
    assert "dns.axfr.open" not in ids(dnsrecon.check_domain("example.test"))


# --------------------------------------------------------------- HTTP

def _fake_http(monkeypatch, status=200, headers=None, body="", trace=200):
    def req(host, port, tls, method, path, timeout, host_header):
        if method == "TRACE":
            return trace, {}, ""
        if path == "/":
            return status, dict(headers or {}), body
        return 404, {}, ""
    monkeypatch.setattr(httpcheck, "_request", req)


def test_http_cleartext_without_redirect_and_clickjacking(monkeypatch):
    _fake_http(monkeypatch, trace=405)
    got = ids(httpcheck.check_http("h", 80, False, paths=False))
    assert {"http.no_https_redirect", "http.header.clickjacking"} <= got


def test_http_redirect_to_https_is_clean(monkeypatch):
    _fake_http(monkeypatch, 301, {"location": "https://h/",
                                  "x-frame-options": "DENY"}, trace=405)
    got = ids(httpcheck.check_http("h", 80, False, paths=False))
    assert "http.no_https_redirect" not in got
    assert "http.header.clickjacking" not in got


def test_http_cookie_flags_cover_every_cookie(monkeypatch):
    # Regression: repeated Set-Cookie headers used to overwrite each other,
    # so only the last cookie was ever inspected.
    jar = "good=1; Secure; HttpOnly\nbad=2; Path=/"
    _fake_http(monkeypatch, headers={"set-cookie": jar}, trace=405)
    got = {f.check: f for f in httpcheck.check_http("h", 443, True, paths=False)}
    assert "bad" in got["http.cookie.insecure"].detail
    assert "good" not in got["http.cookie.insecure"].detail
    assert "bad" in got["http.cookie.no_httponly"].detail


def test_http_directory_listing_and_trace(monkeypatch):
    _fake_http(monkeypatch, body="<title>Index of /backup</title>", trace=200)
    got = ids(httpcheck.check_http("h", 80, False, paths=False))
    assert {"http.directory_listing", "http.trace_enabled"} <= got


def test_request_keeps_repeated_set_cookie(monkeypatch):
    class Resp:
        status = 200
        def getheaders(self):
            return [("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"), ("Server", "x")]
        def read(self, n):
            return b""
    class Conn:
        def __init__(self, *a, **k): pass
        def request(self, *a, **k): pass
        def getresponse(self): return Resp()
        def close(self): pass
    monkeypatch.setattr(httpcheck.http.client, "HTTPConnection", Conn)
    _, hdr, _ = httpcheck._request("h", 80, False, "GET", "/", 1.0, None)
    assert hdr["set-cookie"].split("\n") == ["a=1", "b=2"]


# ---------------------------------------------------------------- TLS

def _stamp(dt: datetime) -> str:
    months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    return f"{months[dt.month - 1]} {dt.day:2d} {dt:%H:%M:%S} {dt.year} GMT"


def _tls(monkeypatch, verify_error=None, cert=None, cipher="TLS_AES_256_GCM_SHA384"):
    calls = {"n": 0}

    def fake_connect(host, port, timeout, ctx, sni):
        calls["n"] += 1
        if calls["n"] == 1:                       # unverified inspection handshake
            return "TLSv1.3", (cipher, "TLSv1.3", 256), None, b""
        if verify_error:
            err = ssl.SSLCertVerificationError(1, "certificate verify failed")
            err.verify_message = verify_error
            raise err
        return "TLSv1.3", (cipher, "TLSv1.3", 256), cert, b""
    monkeypatch.setattr(tlscheck, "_connect", fake_connect)
    monkeypatch.setattr(tlscheck, "_supports", lambda *a, **k: False)


@pytest.mark.parametrize("message,rule", [
    ("self-signed certificate", "tls.self_signed"),
    ("certificate has expired", "tls.expired"),
    ("Hostname mismatch, certificate is not valid for 'h'", "tls.hostname_mismatch"),
    ("unable to get local issuer certificate", "tls.untrusted"),
])
def test_tls_verification_failures(monkeypatch, message, rule):
    _tls(monkeypatch, verify_error=message)
    assert rule in ids(tlscheck.check_tls("h.test", 443))


@pytest.mark.parametrize("days,rule", [(5, "tls.expiring_soon"), (20, "tls.expiring")])
def test_tls_expiry_horizon(monkeypatch, days, rule):
    end = datetime.now(timezone.utc) + timedelta(days=days, hours=1)
    _tls(monkeypatch, cert={"notAfter": _stamp(end)})
    assert rule in ids(tlscheck.check_tls("h.test", 443))


def test_tls_long_lived_cert_and_strong_cipher_are_clean(monkeypatch):
    end = datetime.now(timezone.utc) + timedelta(days=200)
    _tls(monkeypatch, cert={"notAfter": _stamp(end)})
    assert tlscheck.check_tls("h.test", 443) == []


def test_tls_weak_cipher(monkeypatch):
    _tls(monkeypatch, cipher="RC4-SHA")
    assert "tls.weak_cipher" in ids(tlscheck.check_tls("h.test", 443))


# -------------------------------------------------------------- ports

@pytest.mark.parametrize("port,banner,rule", [
    (6379, "+PONG", "redis.unauthenticated"),
    (22, "SSH-1.5-old", "ssh.protocol1"),
    (22, "SSH-2.0-OpenSSH_5.3", "ssh.old_version"),
    (8081, "Apache/2.4.1", "banner.disclosure"),
])
def test_port_rules(port, banner, rule):
    assert rule in ids(P.port_findings(OpenPort("h", port, "svc", banner)))


def test_port_modern_ssh_is_not_flagged_old():
    got = ids(P.port_findings(OpenPort("h", 22, "ssh", "SSH-2.0-OpenSSH_9.6")))
    assert not got & {"ssh.protocol1", "ssh.old_version"}


# --------------------------------------------------------- host: SSH

def test_sshd_protocol1(tmp_path):
    cfg = tmp_path / "sshd_config"
    cfg.write_text("Protocol 1\nPasswordAuthentication no\n")
    got = ids(H.check_sshd("h", str(cfg), str(tmp_path / "none.d")))
    assert "host.ssh.protocol1" in got


def test_sshd_hardened_config_is_clean(tmp_path):
    cfg = tmp_path / "sshd_config"
    cfg.write_text("PermitRootLogin no\nPasswordAuthentication no\nX11Forwarding no\n")
    assert H.check_sshd("h", str(cfg), str(tmp_path / "none.d")) == []


# -------------------------------------------------- host: Linux checks

def _fake_read(table):
    return lambda path: table.get(path, "")


def test_linux_hardening_kernel_settings(monkeypatch):
    monkeypatch.setattr(H, "_read", _fake_read({
        "/proc/sys/kernel/randomize_va_space": "0\n",
        "/proc/sys/net/ipv4/conf/all/accept_redirects": "1\n"}))
    assert {"host.kernel.aslr", "host.net.accept_redirects"} <= ids(
        H.check_linux_hardening("h"))
    monkeypatch.setattr(H, "_read", _fake_read({
        "/proc/sys/kernel/randomize_va_space": "2\n",
        "/proc/sys/net/ipv4/conf/all/accept_redirects": "0\n"}))
    assert not ids(H.check_linux_hardening("h")) & {
        "host.kernel.aslr", "host.net.accept_redirects"}


def test_docker_socket_world_writable(monkeypatch):
    real_exists, real_stat = os.path.exists, os.stat
    sock = "/var/run/docker.sock"
    monkeypatch.setattr(os.path, "exists",
                        lambda p: True if p == sock else real_exists(p))
    monkeypatch.setattr(os, "stat", lambda p, *a, **k: SimpleNamespace(
        st_mode=stat.S_IFSOCK | 0o666) if p == sock else real_stat(p, *a, **k))
    monkeypatch.setattr(H, "_read", _fake_read({}))
    assert "host.docker.sock_world_writable" in ids(H.check_linux_hardening("h"))


def test_cron_world_writable(monkeypatch):
    monkeypatch.setattr(H, "_listdir", lambda d: ["job"] if d == "/etc/cron.d" else [])
    monkeypatch.setattr(os, "lstat", lambda p: SimpleNamespace(
        st_mode=stat.S_IFREG | 0o666))
    assert "host.cron.world_writable" in ids(H.check_cron("h"))
    monkeypatch.setattr(os, "lstat", lambda p: SimpleNamespace(
        st_mode=stat.S_IFREG | 0o644))
    assert H.check_cron("h") == []


@posix_only
def test_world_writable_system_file(tmp_path):
    bad = tmp_path / "bad.conf"
    bad.write_text("x")
    os.chmod(bad, 0o666)
    ok = tmp_path / "ok.conf"
    ok.write_text("x")
    os.chmod(ok, 0o644)
    f = H.check_world_writable("h", roots=(str(tmp_path),))
    assert [x.target for x in f] == [f"h:{bad}"]
    assert f[0].check == "host.perm.world_writable"


def test_linux_firewall_none_and_active(monkeypatch):
    monkeypatch.setattr(H, "_is_root", lambda: True)
    monkeypatch.setattr(H, "_run", lambda cmd, timeout=20.0: "")
    assert "host.firewall.none" in ids(H.check_linux_firewall("h"))
    monkeypatch.setattr(H, "_run", lambda cmd, timeout=20.0:
                        "Status: active" if cmd[0] == "ufw" else "")
    assert H.check_linux_firewall("h") == []


def test_security_updates_pending(monkeypatch):
    monkeypatch.setattr(H.platform, "system", lambda: "Linux")
    monkeypatch.setattr(H, "_read", _fake_read({"/etc/os-release": "ID=ubuntu\n"}))
    apt = "\n".join(f"pkg{i}/jammy-security 1.{i} amd64" for i in range(3))
    monkeypatch.setattr(H, "_run", lambda cmd, timeout=20.0: apt)
    got = H.check_pending_updates("h")
    assert [f.check for f in got] == ["host.updates.security_pending"]
    monkeypatch.setattr(H, "_run", lambda cmd, timeout=20.0: "pkg/jammy-updates 1 amd64")
    assert H.check_pending_updates("h") == []


# ------------------------------------------------------- host: macOS

def test_macos_protections_disabled(monkeypatch):
    out = {"csrutil": "System Integrity Protection status: disabled.",
           "spctl": "assessments disabled",
           "fdesetup": "FileVault is Off.",
           "/usr/libexec/ApplicationFirewall/socketfilterfw": "Firewall is disabled. (State = 0)"}
    monkeypatch.setattr(H, "_run", lambda cmd, timeout=20.0: out.get(cmd[0], ""))
    assert ids(H.check_macos("h")) == {
        "host.macos.sip_disabled", "host.macos.gatekeeper_disabled",
        "host.macos.filevault_off", "host.macos.firewall_off"}


def test_macos_protections_enabled_is_clean(monkeypatch):
    out = {"csrutil": "System Integrity Protection status: enabled.",
           "spctl": "assessments enabled",
           "fdesetup": "FileVault is On.",
           "/usr/libexec/ApplicationFirewall/socketfilterfw": "Firewall is enabled. (State = 1)"}
    monkeypatch.setattr(H, "_run", lambda cmd, timeout=20.0: out.get(cmd[0], ""))
    assert H.check_macos("h") == []


# ----------------------------------------------------- host: Windows

def test_windows_defender_and_rdp(monkeypatch):
    reg = {"fDenyTSConnections": "    fDenyTSConnections    REG_DWORD    0x0",
           "UserAuthentication": "    UserAuthentication    REG_DWORD    0x1"}
    monkeypatch.setattr(H, "_run", lambda cmd, timeout=20.0: "")
    monkeypatch.setattr(H, "_reg", lambda key, value: reg.get(value, ""))
    monkeypatch.setattr(H, "_ps_json", lambda script: (
        [{"AntivirusEnabled": False}] if "Get-MpComputerStatus" in script else []))
    got = ids(H.check_windows("h"))
    assert {"host.defender.disabled", "host.rdp.enabled"} <= got
    assert "host.rdp.no_nla" not in got          # NLA on: only an info finding


# ----------------------------------------------- host: audit framing

def _stub_audit(monkeypatch, system, root):
    monkeypatch.setattr(H, "system_info", lambda: {
        "hostname": "h", "system": system, "release": "1", "machine": "x",
        "root": root})
    monkeypatch.setattr(H, "check_listeners", lambda host, *a: [])
    monkeypatch.setattr(H, "check_ssh_keys", lambda host, *a: [])


def test_audit_unsupported_os_and_limited_visibility(monkeypatch):
    _stub_audit(monkeypatch, "Plan9", root=False)
    _, f = H.audit_local()
    assert {"host.unsupported", "host.limited_visibility"} <= ids(f)


def test_audit_as_root_has_no_limited_visibility_note(monkeypatch):
    _stub_audit(monkeypatch, "Plan9", root=True)
    _, f = H.audit_local()
    assert "host.limited_visibility" not in ids(f)


def test_listener_exposed_generic_service():
    socks = [("tcp", "0.0.0.0", 9999, "custom")]
    assert "host.listen.exposed" in ids(H.check_listeners("h", socks))
    assert H.check_listeners("h", [("tcp", "127.0.0.1", 9999, "custom")]) == []


# ---------------------------------------------------------- meta-test

def test_every_static_rule_id_is_exercised_by_a_test():
    """Add a rule to the source without a test and this fails."""
    root = Path(__file__).resolve().parent.parent
    declared = set()
    for src in (root / "asm").glob("*.py"):
        declared |= set(re.findall(r'Finding\(\s*"([a-z0-9_.]+)"', src.read_text("utf-8")))
    assert len(declared) > 50, "rule discovery regex stopped matching"
    tests = "\n".join(p.read_text("utf-8") for p in (root / "tests").glob("test_*.py"))
    untested = sorted(r for r in declared if f'"{r}"' not in tests)
    assert not untested, f"rules without a test: {untested}"
