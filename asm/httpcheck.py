"""HTTP(S) exposure checks.

All requests are plain, single GETs/HEADs with a clear User-Agent. We only
look at status codes and a few bytes of body to confirm that sensitive
resources are publicly reachable; nothing is exploited or brute-forced.
"""
from __future__ import annotations

import http.client
import re
import ssl

from .models import Finding

UA = "asm-scanner/1.0 (+authorized security assessment)"

SEC_HEADERS = {
    "strict-transport-security": ("medium", "Missing HSTS header",
                                  "Add Strict-Transport-Security."),
    "content-security-policy": ("low", "Missing Content-Security-Policy",
                                "Define a restrictive CSP."),
    "x-content-type-options": ("low", "Missing X-Content-Type-Options",
                               "Set 'nosniff'."),
}

# path, validator(status, body_snippet) -> bool, severity, title
SENSITIVE_PATHS = [
    ("/.git/HEAD", lambda s, b: s == 200 and b.startswith("ref:"),
     "high", "Exposed .git repository"),
    ("/.env", lambda s, b: s == 200 and re.search(r"^[A-Z_]{3,}=", b, re.M),
     "critical", "Exposed .env file"),
    ("/.svn/entries", lambda s, b: s == 200 and len(b) > 0,
     "high", "Exposed .svn metadata"),
    ("/server-status", lambda s, b: s == 200 and "Apache" in b,
     "medium", "Apache server-status exposed"),
    ("/phpinfo.php", lambda s, b: s == 200 and "phpinfo()" in b,
     "medium", "phpinfo() exposed"),
    ("/actuator/env", lambda s, b: s == 200 and "propertySources" in b,
     "high", "Spring Boot actuator /env exposed"),
    ("/actuator/health", lambda s, b: s == 200 and '"status"' in b,
     "info", "Spring Boot actuator health exposed"),
    ("/wp-login.php", lambda s, b: s == 200 and "wp-submit" in b,
     "info", "WordPress login page exposed"),
    ("/.DS_Store", lambda s, b: s == 200 and b.startswith("\x00\x00\x00\x01Bud1"),
     "low", "Exposed .DS_Store"),
    ("/backup.zip", lambda s, b: s == 200 and b.startswith("PK"),
     "high", "Backup archive exposed"),
    ("/robots.txt", lambda s, b: False, "info", ""),  # placeholder, skipped
    ("/swagger-ui/", lambda s, b: s == 200 and "swagger" in b.lower(),
     "low", "Swagger UI exposed"),
    ("/v2/_catalog", lambda s, b: s == 200 and "repositories" in b,
     "high", "Docker registry catalog exposed"),
]

TECH_SIGNS = [
    ("x-powered-by", None), ("server", None), ("x-aspnet-version", None),
    ("x-generator", None),
]


def _request(host: str, port: int, tls: bool, method: str, path: str,
             timeout: float, host_header: str | None):
    conn: http.client.HTTPConnection
    if tls:
        ctx = ssl.create_default_context()  # NOSONAR - intentional: unverified handshake to inspect the target's certificate
        ctx.check_hostname = False  # NOSONAR - intentional: the scanner inspects whatever certificate a target presents
        ctx.verify_mode = ssl.CERT_NONE  # NOSONAR - intentional: the scanner inspects whatever certificate a target presents
        # Deliberately unverified: this probes whatever the target presents.
        conn = http.client.HTTPSConnection(  # nosemgrep: httpsconnection-detected
            host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, headers={
            "User-Agent": UA, "Host": host_header or host, "Accept": "*/*",
            "Connection": "close"})
        r = conn.getresponse()
        body = r.read(2048).decode("latin-1", "replace") if method == "GET" else ""
        hdrs: dict[str, str] = {}
        for name, v in r.getheaders():
            k = name.lower()
            # Repeatable headers (Set-Cookie) must not overwrite each other.
            hdrs[k] = f"{hdrs[k]}\n{v}" if k in hdrs and k == "set-cookie" else v
        return r.status, hdrs, body
    finally:
        conn.close()


def check_http(host: str, port: int, tls: bool, hostname: str | None = None,
               timeout: float = 5.0, paths: bool = True) -> list[Finding]:
    tgt = f"{host}:{port}"
    out: list[Finding] = []
    try:
        status, hdr, body = _request(host, port, tls, "GET", "/", timeout, hostname)
    except (OSError, http.client.HTTPException):
        return out

    # Cleartext HTTP serving content (not just redirecting to HTTPS)
    if not tls:
        loc = hdr.get("location", "")
        if not (300 <= status < 400 and loc.lower().startswith("https://")):
            out.append(Finding("http.no_https_redirect", "low", tgt,
                               "HTTP does not redirect to HTTPS",
                               f"GET / returned {status}.",
                               "Redirect all HTTP traffic to HTTPS."))
    else:
        for h, (sev, title, rem) in SEC_HEADERS.items():
            if h not in hdr:
                out.append(Finding(f"http.header.{h}", sev, tgt, title, "", rem))
    if "x-frame-options" not in hdr and "frame-ancestors" not in hdr.get(
            "content-security-policy", ""):
        out.append(Finding("http.header.clickjacking", "low", tgt,
                           "No clickjacking protection",
                           "Neither X-Frame-Options nor CSP frame-ancestors set.",
                           "Set X-Frame-Options: DENY or CSP frame-ancestors."))

    for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        v = hdr.get(h)
        if v and re.search(r"\d{1,9}\.\d", v):
            out.append(Finding("http.version_disclosure", "info", tgt,
                               f"Version disclosed in {h} header", v,
                               "Remove version details from response headers.",
                               {"header": h, "value": v}))

    cookies = [c for c in hdr.get("set-cookie", "").split("\n") if c.strip()]
    no_secure = [c.split("=", 1)[0] for c in cookies if "secure" not in c.lower()]
    no_httponly = [c.split("=", 1)[0] for c in cookies if "httponly" not in c.lower()]
    if tls and no_secure:
        out.append(Finding("http.cookie.insecure", "low", tgt,
                           "Cookie missing Secure flag", ", ".join(no_secure),
                           "Set the Secure attribute."))
    if no_httponly:
        out.append(Finding("http.cookie.no_httponly", "low", tgt,
                           "Cookie missing HttpOnly flag", ", ".join(no_httponly),
                           "Set the HttpOnly attribute."))

    if body and "index of /" in body.lower():
        out.append(Finding("http.directory_listing", "medium", tgt,
                           "Directory listing enabled", "",
                           "Disable autoindex."))

    if paths:
        # A catch-all server returning 200 for everything would cause false
        # positives; probe a random path first and skip if it's a soft-404.
        try:
            s404, _, _body = _request(host, port, tls, "GET",
                                     "/asm-nonexistent-7f3a9c", timeout, hostname)
        except (OSError, http.client.HTTPException):
            s404 = 404
        catch_all = s404 == 200
        for path, check, sev, title in SENSITIVE_PATHS:
            if not title:
                continue
            if catch_all and sev != "info":
                continue
            try:
                s, _, b = _request(host, port, tls, "GET", path, timeout, hostname)
            except (OSError, http.client.HTTPException):
                continue
            if check(s, b):
                out.append(Finding(f"http.exposed{path}", sev, f"{tgt}{path}",
                                   title, f"GET {path} returned {s}.",
                                   "Remove or restrict access to this resource."))

    # TRACE method enabled
    try:
        s, _, _ = _request(host, port, tls, "TRACE", "/", timeout, hostname)
        if s == 200:
            out.append(Finding("http.trace_enabled", "low", tgt,
                               "HTTP TRACE method enabled", "",
                               "Disable TRACE."))
    except (OSError, http.client.HTTPException):
        pass
    return out
