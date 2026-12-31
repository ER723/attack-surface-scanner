import http.server
import json
import socket
import threading

import pytest

from asm import ports as P
from asm import report
from asm.cli import main
from asm.scanner import Options, run_scan
from asm.scope import Scope, ScopeError


# ---------------- scope ----------------
def test_scope_parse_and_membership():
    s = Scope.parse(["10.0.0.0/30", "# c", "example.com", "*.corp.test", "8.8.8.8"])
    assert s.contains_host("10.0.0.2")
    assert not s.contains_host("10.0.1.2")
    assert s.contains_host("a.b.example.com")
    assert not s.contains_host("evilexample.com")
    assert s.contains_host("x.corp.test")
    assert s.needs_authorization()


def test_scope_private_no_auth_needed():
    assert not Scope.parse(["192.168.1.0/24", "127.0.0.1"]).needs_authorization()


def test_scope_rejects_garbage_and_huge():
    with pytest.raises(ScopeError):
        Scope.parse(["not a host!"])
    with pytest.raises(ScopeError):
        Scope.parse(["10.0.0.0/8"])
    with pytest.raises(ScopeError):
        Scope.parse(["# only comment"])


def test_cli_refuses_public_without_authorization(capsys):
    assert main(["-t", "example.com"]) == 77


# ---------------- ports ----------------
def test_parse_ports():
    assert P.parse_ports("22,80,100-102") == [22, 80, 100, 101, 102]
    with pytest.raises(ValueError):
        P.parse_ports("70000")


# ---------------- diff / reports ----------------
def _res(findings, ports=(), subs=()):
    return {"started": "a", "finished": "b", "scope": ["x"], "hosts": [],
            "subdomains": list(subs), "errors": [],
            "open_ports": [{"host": h, "port": p, "service": "s", "banner": ""}
                           for h, p in ports],
            "findings": findings}


def _f(check, sev="low", target="h:1"):
    from asm.models import Finding
    return Finding(check, sev, target, check).to_dict()


def test_diff_and_renderers():
    old = _res([_f("a"), _f("b")], [("h", 1)])
    new = _res([_f("b"), _f("c", "high")], [("h", 1), ("h", 2)], ["s.x"])
    d = report.diff_scans(old, new)
    assert [f["check"] for f in d["new_findings"]] == ["c"]
    assert [f["check"] for f in d["resolved_findings"]] == ["a"]
    assert d["new_ports"] == ["h:2"]
    assert d["new_subdomains"] == ["s.x"]
    assert "NEW" in report.to_markdown(new, d)
    assert "<table>" in report.to_html(new, d)
    assert json.loads(report.to_sarif(new))["version"] == "2.1.0"
    assert report.worst_severity(new) == 3


# ---------------- end-to-end against local test servers ----------------
class _H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/.git/HEAD":
            body = b"ref: refs/heads/main\n"
            self.send_response(200)
        elif self.path == "/":
            body = b"<html>ok</html>"
            self.send_response(200)
            self.send_header("Server", "Apache/2.2.15")
            self.send_header("Set-Cookie", "sid=1")
        else:
            body = b"nope"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture()
def servers():
    http_port = _free_port()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", http_port), _H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    # fake open Telnet-ish listener
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", 0))
    ls.listen(5)
    tel_port = ls.getsockname()[1]

    def serve():
        while True:
            try:
                c, _ = ls.accept()
                c.sendall(b"SSH-1.99-OpenSSH_5.3\r\n")
                c.close()
            except OSError:
                return
    threading.Thread(target=serve, daemon=True).start()
    yield http_port, tel_port
    httpd.shutdown()
    ls.close()


def test_end_to_end_scan(servers):
    http_port, banner_port = servers
    # HTTP_PORTS only covers well-known ports, so make the scanner treat the
    # local server as HTTP via its banner by registering it.
    P.HTTP_PORTS.add(http_port)
    scope = Scope.parse(["127.0.0.1"])
    res = run_scan(scope, Options(ports=[http_port, banner_port], timeout=1,
                                  subdomains=False)).to_dict()
    assert {p["port"] for p in res["open_ports"]} == {http_port, banner_port}
    checks = {f["check"] for f in res["findings"]}
    assert "http.exposed/.git/HEAD" in checks
    assert "http.version_disclosure" in checks
    assert "ssh.protocol1" in checks
    assert "ssh.old_version" in checks
    assert "http.cookie.no_httponly" in checks


def test_diff_does_not_call_suppressed_findings_resolved():
    old = _res([_f("a"), _f("b")])
    new = _res([_f("b")])
    new["suppressed"] = [_f("a")]          # still present, just accepted now
    d = report.diff_scans(old, new)
    assert d["resolved_findings"] == []
    new["suppressed"] = []                 # genuinely gone -> resolved
    assert [f["check"] for f in report.diff_scans(old, new)["resolved_findings"]] == ["a"]


def test_parse_ports_rejects_huge_range_without_expanding():
    # Found by the fuzz harness: a huge range used to be expanded in memory before validation.
    with pytest.raises(ValueError):
        P.parse_ports("1-999999999999")
    with pytest.raises(ValueError):
        P.parse_ports("0-80")
