"""TLS configuration checks: certificate validity and protocol support."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from .models import Finding


def _connect(host: str, port: int, timeout: float, ctx: ssl.SSLContext,
             sni: str | None):
    with socket.create_connection((host, port), timeout=timeout) as raw, \
            ctx.wrap_socket(raw, server_hostname=sni) as s:
        return s.version(), s.cipher(), s.getpeercert(), s.getpeercert(True)


def _supports(host: str, port: int, timeout: float, version: ssl.TLSVersion,
              sni: str | None) -> bool:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # NOSONAR - intentional: unverified handshake to inspect the target's certificate
    ctx.check_hostname = False  # NOSONAR - intentional: the scanner inspects whatever certificate a target presents
    ctx.verify_mode = ssl.CERT_NONE  # NOSONAR - intentional: the scanner inspects whatever certificate a target presents
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
        # Needed to probe whether a server still accepts legacy TLS (detection only).
        ctx.set_ciphers("ALL:@SECLEVEL=0")  # nosemgrep: no-set-ciphers  # NOSONAR - intentional: probes whether legacy TLS is still accepted
    except (ssl.SSLError, ValueError):
        return False  # local OpenSSL cannot test this version
    try:
        _connect(host, port, timeout, ctx, sni)
        return True
    except (OSError, ssl.SSLError):
        return False


def check_tls(host: str, port: int, sni: str | None = None,
              timeout: float = 5.0) -> list[Finding]:
    tgt = f"{host}:{port}"
    sni = sni or (None if _is_ip(host) else host)
    out: list[Finding] = []

    # 1) Handshake without verification, to inspect whatever is presented.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # NOSONAR - intentional: unverified handshake to inspect the target's certificate
    ctx.check_hostname = False  # NOSONAR - intentional: the scanner inspects whatever certificate a target presents
    ctx.verify_mode = ssl.CERT_NONE  # NOSONAR - intentional: the scanner inspects whatever certificate a target presents
    try:
        _ver, cipher, _, _der = _connect(host, port, timeout, ctx, sni)
    except (OSError, ssl.SSLError):
        return out

    # 2) Validate against the system trust store.
    vctx = ssl.create_default_context()
    cert = None
    try:
        _, _, cert, _ = _connect(host, port, timeout, vctx, sni or host)
    except ssl.SSLCertVerificationError as e:
        reason = (e.verify_message or str(e)).lower()
        if "expired" in reason:
            out.append(Finding("tls.expired", "high", tgt,
                               "TLS certificate expired", str(e),
                               "Renew the certificate."))
        elif "self" in reason and "signed" in reason:
            out.append(Finding("tls.self_signed", "medium", tgt,
                               "Self-signed TLS certificate", str(e),
                               "Use a certificate from a trusted CA."))
        elif "hostname" in reason or "doesn't match" in reason or "match" in reason:
            out.append(Finding("tls.hostname_mismatch", "medium", tgt,
                               "Certificate does not match hostname", str(e),
                               "Issue a certificate covering this name."))
        else:
            out.append(Finding("tls.untrusted", "medium", tgt,
                               "TLS certificate not trusted", str(e),
                               "Install a full chain from a trusted CA."))
    except (OSError, ssl.SSLError):
        pass

    # 3) Expiry horizon (needs parsed cert; only available when verified).
    if cert:
        try:
            exp = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            if days < 0:
                pass  # reported above
            elif days <= 14:
                out.append(Finding("tls.expiring_soon", "high", tgt,
                                   f"Certificate expires in {days} days",
                                   cert["notAfter"], "Renew the certificate.",
                                   {"days": days}))
            elif days <= 30:
                out.append(Finding("tls.expiring", "medium", tgt,
                                   f"Certificate expires in {days} days",
                                   cert["notAfter"], "Renew the certificate.",
                                   {"days": days}))
        except (KeyError, ValueError):
            pass

    # 4) Legacy protocol support.
    legacy = [("TLSv1.0", ssl.TLSVersion.TLSv1, "high"),
              ("TLSv1.1", ssl.TLSVersion.TLSv1_1, "medium")]
    for name, v, sev in legacy:
        if _supports(host, port, timeout, v, sni):
            out.append(Finding(f"tls.legacy.{name.lower()}", sev, tgt,
                               f"{name} supported",
                               f"Server accepts deprecated {name}.",
                               "Disable TLS 1.0/1.1; require TLS 1.2+."))
    if cipher and any(w in cipher[0] for w in ("RC4", "3DES", "NULL", "EXPORT", "DES-CBC")):
        out.append(Finding("tls.weak_cipher", "high", tgt,
                           "Weak cipher negotiated", cipher[0],
                           "Remove weak cipher suites."))
    return out


def _is_ip(h: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, h)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, h)
        return True
    except OSError:
        return False
