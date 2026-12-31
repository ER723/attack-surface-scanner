"""Local system (host) audit for Linux, macOS and Windows.

Strictly read-only: it inspects configuration, permissions and listening
sockets on the machine it runs on. It never prints password hashes or key
material, and never modifies anything. Checks that need root are skipped
when not root, and a single info finding records the reduced visibility.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import platform
import re
import socket
import stat
import subprocess  # nosec B404
from datetime import date

from . import ports as P
from .models import Finding

# --------------------------------------------------------------- helpers

def _run(cmd: list[str], timeout: float = 20.0) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,  # nosemgrep: dangerous-subprocess-use-audit  # nosec B603
                           check=False)
        return r.stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _listdir(path: str) -> list[str]:
    """os.listdir that returns [] when the directory is missing or unreadable."""
    try:
        return os.listdir(path)
    except OSError:
        return []


def _is_root() -> bool:
    """Root on POSIX, elevated Administrator on Windows."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def system_info() -> dict:
    info = {"hostname": socket.gethostname(), "system": platform.system(),
            "release": platform.release(), "machine": platform.machine(),
            "root": _is_root()}
    if info["system"] == "Linux":
        osr = parse_os_release(_read("/etc/os-release"))
        info["distro"] = osr.get("PRETTY_NAME", "")
    elif info["system"] == "Darwin":
        info["distro"] = "macOS " + platform.mac_ver()[0]
    elif info["system"] == "Windows":
        info["distro"] = f"Windows {platform.release()} ({platform.version()})"
    return info


def parse_os_release(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


# --------------------------------------------------------- listening ports

def _addr_exposed(addr: str) -> bool:
    a = addr.strip("[]").split("%")[0]
    if a in ("*", ""):
        return True
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return True
    return not ip.is_loopback


def parse_ss(text: str) -> list[tuple[str, str, int, str]]:
    """-> (proto, addr, port, process)"""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] not in ("tcp", "udp"):
            continue
        local = parts[4]
        if ":" not in local:
            continue
        addr, port = local.rsplit(":", 1)
        if not port.isdigit():
            continue
        m = re.search(r'users:\(\("([^"]+)"', line)
        out.append((parts[0], addr, int(port), m.group(1) if m else ""))
    return out


def parse_lsof(text: str) -> list[tuple[str, str, int, str]]:
    out = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        name = " ".join(parts[8:]).split(" (")[0]
        if ":" not in name:
            continue
        addr, port = name.rsplit(":", 1)
        if port.isdigit():
            out.append(("tcp", addr, int(port), parts[0]))
    return out


def _hex_ip(h: str) -> str:
    raw = bytes.fromhex(h)
    if len(raw) == 4:
        return socket.inet_ntoa(raw[::-1])
    words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
    return socket.inet_ntop(socket.AF_INET6, b"".join(words))


def parse_proc_net(text: str, proto: str = "tcp") -> list[tuple[str, str, int, str]]:
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 4:
            continue
        if proto == "tcp" and f[3] != "0A":   # LISTEN only
            continue
        h, p = f[1].split(":")
        out.append((proto, _hex_ip(h), int(p, 16), ""))
    return out


def listening_sockets() -> list[tuple[str, str, int, str]]:
    system = platform.system()
    if system == "Windows":
        return parse_netstat(_run(["netstat", "-ano", "-p", "TCP"]),
                             parse_tasklist(_run(["tasklist", "/fo", "csv", "/nh"])))
    if system == "Darwin":
        return parse_lsof(_run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"]))
    out = parse_ss(_run(["ss", "-H", "-tulnp"]))
    if out:
        return out
    return (parse_proc_net(_read("/proc/net/tcp"), "tcp")
            + parse_proc_net(_read("/proc/net/tcp6"), "tcp"))


def check_listeners(host: str, socks=None) -> list[Finding]:
    f: list[Finding] = []
    socks = listening_sockets() if socks is None else socks
    seen = set()
    for proto, addr, port, proc in socks:
        if (proto, addr, port) in seen:
            continue
        seen.add((proto, addr, port))
        exposed = _addr_exposed(addr)
        tgt = f"{host}:{port}/{proto}"
        svc = P.SERVICE_NAMES.get(port, "unknown")
        risk = P.RISKY.get(port)
        if exposed and risk:
            sev, title, rem = risk
            f.append(Finding(
                f"host.listen.exposed.{svc}", sev, tgt,
                f"{title} (listening on {addr or '*'})",
                f"Process: {proc or 'unknown'}. Bound to a non-loopback address.",
                rem + f" Or bind {svc} to 127.0.0.1.",
                {"address": addr, "process": proc}))
        elif exposed and port not in (22, 80, 443, 53, 123, 68, 5353):
            f.append(Finding(
                "host.listen.exposed", "info", tgt,
                f"Service listening on all interfaces: {proc or svc}",
                f"{addr}:{port}", "Confirm this service must be reachable remotely.",
                {"address": addr, "process": proc}))
    return f


# ------------------------------------------------------------ SSH server

def parse_sshd_config(text: str) -> dict[str, str]:
    """First occurrence wins (sshd semantics); keys lower-cased."""
    cfg: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            cfg.setdefault(parts[0].lower(), parts[1].strip().lower())
    return cfg


def check_sshd(host: str, main="/etc/ssh/sshd_config",
               dropin_dir="/etc/ssh/sshd_config.d") -> list[Finding]:
    text = ""
    for n in sorted(_listdir(dropin_dir)):  # drop-ins are included first
        if n.endswith(".conf"):
            text += _read(os.path.join(dropin_dir, n)) + "\n"
    text += _read(main)
    if not text.strip():
        return []
    c = parse_sshd_config(text)
    f: list[Finding] = []
    t = f"{host}:sshd_config"
    if c.get("permitrootlogin") in ("yes",):
        f.append(Finding("host.ssh.root_login", "high", t,
                         "SSH permits direct root login", "PermitRootLogin yes",
                         "Set PermitRootLogin no (or prohibit-password)."))
    if c.get("permitemptypasswords") == "yes":
        f.append(Finding("host.ssh.empty_passwords", "critical", t,
                         "SSH permits empty passwords", "PermitEmptyPasswords yes",
                         "Set PermitEmptyPasswords no."))
    if c.get("passwordauthentication", "yes") == "yes":
        f.append(Finding("host.ssh.password_auth", "low", t,
                         "SSH password authentication enabled",
                         "Key-based auth resists brute force better.",
                         "Set PasswordAuthentication no once keys are deployed."))
    if c.get("protocol") == "1":
        f.append(Finding("host.ssh.protocol1", "high", t, "SSH protocol 1 enabled",
                         "", "Remove 'Protocol 1'."))
    if c.get("x11forwarding") == "yes":
        f.append(Finding("host.ssh.x11", "low", t, "SSH X11 forwarding enabled",
                         "", "Set X11Forwarding no unless required."))
    return f


# -------------------------------------------------------------- accounts

def check_accounts(host: str, accounts_file: str = "/etc/passwd",
                   shadow_file: str = "/etc/shadow") -> list[Finding]:
    f: list[Finding] = []
    for line in _read(accounts_file).splitlines():
        p = line.split(":")
        if len(p) >= 3 and p[2] == "0" and p[0] != "root":
            f.append(Finding("host.account.extra_uid0", "critical",
                             f"{host}:user/{p[0]}",
                             f"Non-root account with UID 0: {p[0]}", "",
                             "Remove or change the UID of this account."))
    try:
        mode = stat.S_IMODE(os.stat(shadow_file).st_mode)
        if mode & 0o004:
            f.append(Finding("host.shadow.world_readable", "critical",
                             f"{host}:{shadow_file}", "/etc/shadow is world-readable",
                             f"mode {oct(mode)}", "chmod 640 (root:shadow) or 600."))
    except OSError:
        pass
    for line in _read(shadow_file).splitlines():  # only readable as root
        p = line.split(":")
        if len(p) >= 2 and p[1] == "":
            f.append(Finding("host.account.empty_password", "critical",
                             f"{host}:user/{p[0]}",
                             f"Account has an empty password: {p[0]}", "",
                             "Set a password or lock the account (passwd -l)."))
    return f


def classify_sudo_nopasswd(commands: str) -> str:
    """Severity for the command list that follows 'NOPASSWD:' in a sudoers rule.

    ALL                                   -> high
    wildcard, shell/interpreter/editor,
    or a command that can run others      -> medium
    specific, non-wildcard commands only  -> low
    """
    risky = DANGEROUS_SUID | {"sudoedit", "systemctl", "su", "chmod", "chown",
                              "mount", "apt", "apt-get", "dpkg", "pip", "pip3",
                              "make", "ssh", "scp", "ftp", "git", "openssl"}
    sev = "low"
    for raw_cmd in commands.split(","):
        cmd = raw_cmd.strip()
        if not cmd:
            continue
        if cmd.split()[0].lstrip("!") == "ALL":
            return "high"
        exe = cmd.split()[0]
        if "*" in cmd or os.path.basename(exe) in risky:
            sev = "medium"
    return sev


def check_sudoers(host: str, paths=None) -> list[Finding]:
    f: list[Finding] = []
    paths = paths or ["/etc/sudoers"] + [
        os.path.join("/etc/sudoers.d", n) for n in sorted(_listdir("/etc/sudoers.d"))]
    for p in paths:
        for line in _read(p).splitlines():
            s = line.split("#", 1)[0].strip()
            if "NOPASSWD" in s and not s.startswith("Defaults"):
                who = s.split()[0]
                cmds = s.split("NOPASSWD", 1)[1].lstrip(": ")
                sev = classify_sudo_nopasswd(cmds)
                if sev == "low":
                    title = f"Passwordless sudo for {who}, limited to specific commands"
                    rem = "Confirm the listed commands cannot be used to gain a shell."
                else:
                    title = f"Passwordless sudo for {who}"
                    rem = "Require a password or restrict to specific, non-shell commands."
                f.append(Finding("host.sudo.nopasswd", sev, f"{host}:{p}:{who}",
                                 title, s[:120], rem))
    return f


# ---------------------------------------------------- filesystem hygiene

DANGEROUS_SUID = {
    "bash", "sh", "dash", "zsh", "ksh", "csh", "python", "python2", "python3",
    "perl", "ruby", "node", "php", "lua", "find", "vim", "vi", "nano", "less",
    "more", "awk", "gawk", "nmap", "cp", "mv", "env", "tar", "gdb", "strace",
    "docker", "tee", "dd", "xxd", "base64", "rsync", "wget", "curl", "zip",
}
KNOWN_SUID_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/lib",
                   "/usr/libexec", "/System", "/Applications", "/Library")


def check_suid(host: str, roots=("/usr/bin", "/usr/sbin", "/bin", "/sbin",
                                 "/usr/local", "/opt"), limit=50000
               ) -> list[Finding]:
    f: list[Finding] = []
    n = 0
    for root in roots:
        for dp, _, files in os.walk(root, followlinks=False):
            for name in files:
                n += 1
                if n > limit:
                    return f
                path = os.path.join(dp, name)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o6000:
                    continue
                if name in DANGEROUS_SUID:
                    f.append(Finding("host.suid.dangerous", "high", f"{host}:{path}",
                                     f"SUID/SGID on a general-purpose binary: {name}",
                                     "Can usually be abused for privilege escalation.",
                                     "chmod u-s,g-s on this file unless intentional."))
                elif not path.startswith(KNOWN_SUID_DIRS):
                    f.append(Finding("host.suid.nonstandard", "medium",
                                     f"{host}:{path}",
                                     "SUID/SGID binary in a non-standard location",
                                     "", "Verify it is expected; remove the bit if not."))
    return f


def check_world_writable(host: str, roots=("/etc", "/usr/bin", "/usr/sbin",
                                           "/bin", "/sbin", "/usr/local/bin"),
                         limit=50000) -> list[Finding]:
    f: list[Finding] = []
    n = 0
    for root in roots:
        for dp, _, files in os.walk(root, followlinks=False):
            for name in files:
                n += 1
                if n > limit:
                    return f
                path = os.path.join(dp, name)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & 0o002:
                    f.append(Finding("host.perm.world_writable", "high",
                                     f"{host}:{path}",
                                     "World-writable system file",
                                     f"mode {oct(stat.S_IMODE(st.st_mode))}",
                                     "chmod o-w; investigate for tampering."))
    return f


def check_ssh_keys(host: str, homes=None) -> list[Finding]:
    f: list[Finding] = []
    if homes is None:
        homes = [os.path.expanduser("~")]
        if os.path.isdir("/home") and os.access("/home", os.R_OK):
            homes += [os.path.join("/home", d) for d in _listdir("/home")]
        if _is_root():
            homes.append("/root")
    for h in dict.fromkeys(homes):
        d = os.path.join(h, ".ssh")
        for n in _listdir(d):
            p = os.path.join(d, n)
            if n.endswith(".pub") or n in ("known_hosts", "config", "authorized_keys"):
                continue
            try:
                if not stat.S_ISREG(os.lstat(p).st_mode):
                    continue
                head = _read(p)[:64]
                mode = stat.S_IMODE(os.stat(p).st_mode)
            except OSError:
                continue
            if "PRIVATE KEY" in head and mode & 0o077:
                f.append(Finding("host.sshkey.permissive", "high", f"{host}:{p}",
                                 "SSH private key readable by other users",
                                 f"mode {oct(mode)}", "chmod 600."))
    return f


def check_cron(host: str) -> list[Finding]:
    f: list[Finding] = []
    for root in ("/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
                 "/etc/cron.weekly", "/etc/cron.monthly"):
        for n in _listdir(root):
            p = os.path.join(root, n)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_mode & 0o002:
                f.append(Finding("host.cron.world_writable", "high", f"{host}:{p}",
                                 "World-writable cron job",
                                 "Any user could run code as the job's owner.",
                                 "chmod o-w."))
    return f


# ----------------------------------------------------------- OS hardening

EOL_LINUX = {  # (ID, VERSION_ID) -> EOL date (static table; see README)
    ("ubuntu", "16.04"): date(2021, 4, 30), ("ubuntu", "18.04"): date(2023, 5, 31),
    ("ubuntu", "20.04"): date(2025, 5, 31),
    ("debian", "8"): date(2018, 6, 17), ("debian", "9"): date(2020, 7, 6),
    ("debian", "10"): date(2022, 9, 10),
    ("centos", "6"): date(2020, 11, 30), ("centos", "7"): date(2024, 6, 30),
    ("centos", "8"): date(2021, 12, 31),
    ("rhel", "6"): date(2020, 11, 30), ("rhel", "7"): date(2024, 6, 30),
    ("fedora", "37"): date(2023, 12, 5), ("fedora", "38"): date(2024, 5, 21),
}


def check_os_eol(host: str, osr: dict | None = None, today: date | None = None
                 ) -> list[Finding]:
    osr = osr if osr is not None else parse_os_release(_read("/etc/os-release"))
    key = (osr.get("ID", "").lower(), osr.get("VERSION_ID", ""))
    eol = EOL_LINUX.get(key)
    if eol and eol < (today or date.today()):
        return [Finding("host.os.eol", "high", f"{host}:os",
                        f"Operating system is end-of-life: {osr.get('PRETTY_NAME', key)}",
                        f"Standard support ended {eol.isoformat()}.",
                        "Upgrade to a supported release or enrol in extended support.")]
    return []


def check_linux_hardening(host: str) -> list[Finding]:
    f: list[Finding] = []
    aslr = _read("/proc/sys/kernel/randomize_va_space").strip()
    if aslr and aslr != "2":
        f.append(Finding("host.kernel.aslr", "medium", f"{host}:kernel",
                         "ASLR not fully enabled", f"randomize_va_space={aslr}",
                         "sysctl -w kernel.randomize_va_space=2"))
    if _read("/proc/sys/net/ipv4/conf/all/accept_redirects").strip() == "1":
        f.append(Finding("host.net.accept_redirects", "low", f"{host}:kernel",
                         "ICMP redirects accepted", "",
                         "sysctl -w net.ipv4.conf.all.accept_redirects=0"))
    try:
        if os.path.exists("/var/run/docker.sock"):
            mode = stat.S_IMODE(os.stat("/var/run/docker.sock").st_mode)
            if mode & 0o002:
                f.append(Finding("host.docker.sock_world_writable", "critical",
                                 f"{host}:/var/run/docker.sock",
                                 "Docker socket is world-writable",
                                 f"mode {oct(mode)}",
                                 "chmod 660; world access equals root."))
    except OSError:
        pass
    return f


def check_linux_firewall(host: str) -> list[Finding]:
    ufw = _run(["ufw", "status"])
    if "Status: active" in ufw:
        return []
    fw = _run(["firewall-cmd", "--state"])
    if fw.strip() == "running":
        return []
    ipt = _run(["iptables", "-S"]) if _is_root() else ""
    nft = _run(["nft", "list", "ruleset"]) if _is_root() else ""
    if not _is_root():
        return []  # cannot tell reliably without root
    drop_rules = any(("DROP" in ln or "REJECT" in ln) for ln in ipt.splitlines()
                     if ln.startswith("-A")) or ("drop" in nft or "reject" in nft)
    policy_drop = "-P INPUT DROP" in ipt
    if not (drop_rules or policy_drop):
        return [Finding("host.firewall.none", "medium", f"{host}:firewall",
                        "No active host firewall rules detected", "",
                        "Enable ufw/firewalld/nftables with a default-deny inbound policy.")]
    return []


def check_pending_updates(host: str) -> list[Finding]:
    system = platform.system()
    if system != "Linux":
        return []
    osr = parse_os_release(_read("/etc/os-release"))
    ident = (osr.get("ID", "") + " " + osr.get("ID_LIKE", "")).lower()
    count = None
    if "debian" in ident or "ubuntu" in ident:
        out = _run(["apt", "list", "--upgradable"], timeout=30)
        count = sum(1 for ln in out.splitlines() if "-security" in ln)
    elif any(k in ident for k in ("rhel", "fedora", "centos")):
        out = _run(["dnf", "-q", "updateinfo", "list", "security"], timeout=60)
        count = sum(1 for ln in out.splitlines() if ln.strip())
    if count:
        sev = "high" if count >= 10 else "medium"
        return [Finding("host.updates.security_pending", sev, f"{host}:packages",
                        f"{count} security updates pending (per local package cache)",
                        "Based on the locally cached package index.",
                        "Apply updates (apt upgrade / dnf update --security).")]
    return []


def check_macos(host: str) -> list[Finding]:
    f: list[Finding] = []
    sip = _run(["csrutil", "status"])
    if "disabled" in sip.lower():
        f.append(Finding("host.macos.sip_disabled", "high", f"{host}:SIP",
                         "System Integrity Protection is disabled", sip.strip(),
                         "Re-enable SIP from Recovery: csrutil enable"))
    if "disabled" in _run(["spctl", "--status"]).lower():
        f.append(Finding("host.macos.gatekeeper_disabled", "medium",
                         f"{host}:Gatekeeper", "Gatekeeper is disabled", "",
                         "sudo spctl --master-enable"))
    fde = _run(["fdesetup", "status"])
    if "FileVault is Off" in fde:
        f.append(Finding("host.macos.filevault_off", "medium", f"{host}:disk",
                         "FileVault disk encryption is off", "",
                         "Enable FileVault in System Settings."))
    fw = _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    if "disabled" in fw.lower():
        f.append(Finding("host.macos.firewall_off", "medium", f"{host}:firewall",
                         "Application firewall is off", "",
                         "Enable it in Network > Firewall."))
    return f


# ------------------------------------------------------------- Windows

def parse_netstat(text: str, pid_names: dict[str, str] | None = None
                  ) -> list[tuple[str, str, int, str]]:
    """Parse `netstat -ano -p TCP` LISTENING rows -> (proto, addr, port, proc)."""
    pid_names = pid_names or {}
    out = []
    for line in text.splitlines():
        p = line.split()
        if len(p) >= 5 and p[0].upper() == "TCP" and p[3].upper() == "LISTENING":
            addr, _, port = p[1].rpartition(":")
            if port.isdigit():
                out.append(("tcp", addr, int(port), pid_names.get(p[4], "")))
    return out


def parse_tasklist(text: str) -> dict[str, str]:
    """`tasklist /fo csv /nh` -> {pid: image name}"""
    import csv
    names = {}
    # Python < 3.11 raises csv.Error on NUL bytes; they are never valid here.
    for row in csv.reader(text.replace("\x00", "").splitlines()):
        if len(row) >= 2:
            names[row[1]] = row[0]
    return names


def parse_reg_dword(text: str, name: str) -> int | None:
    m = re.search(rf"^\s*{re.escape(name)}\s+REG_DWORD\s+(0x[0-9a-fA-F]+|\d+)\s*$",
                  text, re.M | re.I)
    return int(m.group(1), 0) if m else None


def parse_reg_sz(text: str, name: str) -> str | None:
    m = re.search(rf"^\s*{re.escape(name)}\s+REG_\w+\s+(.*?)\s*$", text, re.M | re.I)
    return m.group(1) if m else None


def _reg(key: str, value: str) -> str:
    return _run(["reg", "query", key, "/v", value])


def _ps_json(script: str) -> list[dict]:
    out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
               timeout=60).strip()
    if not out:
        return []
    try:
        data = json.loads(out)
    except ValueError:
        return []
    return data if isinstance(data, list) else [data]


def unquoted_service_path(path: str) -> bool:
    """True if an executable path contains spaces and is not quoted."""
    path = (path or "").strip()
    if not path or path.startswith('"'):
        return False
    m = re.match(r"^(.*?\.exe)\b", path, re.I)
    exe = m.group(1) if m else path.split(" -")[0].split(" /")[0]
    return " " in exe and not exe.lower().startswith("\\\\")


def check_windows_eol(host: str, release: str, build: int | None,
                      today: date | None = None) -> list[Finding]:
    today = today or date.today()
    eol = None
    name = f"Windows {release}"
    if release in ("XP", "Vista", "7", "8", "8.1", "2008", "2008Server",
                   "2008ServerR2", "2012Server", "2012ServerR2", "2003Server"):
        eol = "already out of support"
    elif release == "10" and (build is None or build < 22000):
        name = "Windows 10"
        if today > date(2025, 10, 14):
            eol = "support ended 2025-10-14 (unless enrolled in Extended Security Updates)"
    if eol:
        return [Finding("host.os.eol", "high", f"{host}:os",
                        f"Operating system is end-of-life: {name}", eol,
                        "Upgrade to a supported Windows release or enrol in ESU.")]
    return []


def check_windows(host: str) -> list[Finding]:
    f: list[Finding] = []

    # Firewall profiles
    fw = _run(["netsh", "advfirewall", "show", "allprofiles", "state"])
    prof = None
    for line in fw.splitlines():
        m = re.match(r"^(\w+) Profile Settings", line.strip())
        if m:
            prof = m.group(1)
        elif prof and line.strip().upper().startswith("STATE") and "OFF" in line.upper():
            f.append(Finding("host.firewall.off", "high", f"{host}:firewall/{prof}",
                             f"Windows Firewall is OFF for the {prof} profile", "",
                             "netsh advfirewall set allprofiles state on"))

    # Defender
    for d in _ps_json("Get-MpComputerStatus | Select-Object AntivirusEnabled,"
                      "RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json"):
        if d.get("AntivirusEnabled") is False:
            f.append(Finding("host.defender.disabled", "high", f"{host}:defender",
                             "Microsoft Defender antivirus is disabled", "",
                             "Re-enable Defender or confirm another AV is active."))
        elif d.get("RealTimeProtectionEnabled") is False:
            f.append(Finding("host.defender.realtime_off", "high", f"{host}:defender",
                             "Defender real-time protection is off", "",
                             "Turn on real-time protection."))
        age = d.get("AntivirusSignatureAge")
        if isinstance(age, int) and age > 7:
            f.append(Finding("host.defender.stale_signatures", "medium",
                             f"{host}:defender",
                             f"Antivirus signatures are {age} days old", "",
                             "Update Defender signatures."))

    # Remote Desktop, UAC, autologon
    ts = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server"
    if parse_reg_dword(_reg(ts, "fDenyTSConnections"), "fDenyTSConnections") == 0:
        nla = parse_reg_dword(_reg(ts + r"\WinStations\RDP-Tcp", "UserAuthentication"),
                              "UserAuthentication")
        if nla == 0:
            f.append(Finding("host.rdp.no_nla", "high", f"{host}:rdp",
                             "Remote Desktop enabled without Network Level Authentication",
                             "", "Require NLA for Remote Desktop."))
        else:
            f.append(Finding("host.rdp.enabled", "info", f"{host}:rdp",
                             "Remote Desktop is enabled", "",
                             "Limit access by VPN/firewall and enforce MFA."))
    pol = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    if parse_reg_dword(_reg(pol, "EnableLUA"), "EnableLUA") == 0:
        f.append(Finding("host.uac.disabled", "high", f"{host}:uac",
                         "User Account Control is disabled", "",
                         "Set EnableLUA to 1 and reboot."))
    wl = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    if parse_reg_sz(_reg(wl, "AutoAdminLogon"), "AutoAdminLogon") == "1":
        has_pw = parse_reg_sz(_reg(wl, "DefaultPassword"), "DefaultPassword") is not None
        f.append(Finding("host.autologon", "high" if has_pw else "medium",
                         f"{host}:winlogon",
                         "Automatic logon is enabled" +
                         (" with a stored cleartext password" if has_pw else ""),
                         "", "Disable AutoAdminLogon and remove DefaultPassword."))

    # SMB
    for d in _ps_json("Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,"
                      "RequireSecuritySignature | ConvertTo-Json"):
        if d.get("EnableSMB1Protocol") is True:
            f.append(Finding("host.smb.v1", "high", f"{host}:smb",
                             "SMBv1 is enabled", "Legacy protocol with known wormable flaws.",
                             "Set-SmbServerConfiguration -EnableSMB1Protocol $false"))
        if d.get("RequireSecuritySignature") is False:
            f.append(Finding("host.smb.signing_optional", "medium", f"{host}:smb",
                             "SMB signing is not required", "",
                             "Set-SmbServerConfiguration -RequireSecuritySignature $true"))

    # Local accounts
    for u in _ps_json("Get-LocalUser | Select-Object Name,Enabled,PasswordRequired "
                      "| ConvertTo-Json"):
        name, en = u.get("Name", "?"), u.get("Enabled")
        if en and name.lower() == "guest":
            f.append(Finding("host.account.guest_enabled", "medium",
                             f"{host}:user/{name}", "Guest account is enabled", "",
                             "net user guest /active:no"))
        if en and u.get("PasswordRequired") is False:
            f.append(Finding("host.account.no_password_required", "high",
                             f"{host}:user/{name}",
                             f"Account does not require a password: {name}", "",
                             "Require a password: Set-LocalUser -PasswordNeverExpires ... / net user"))

    # Disk encryption
    bl = _run(["manage-bde", "-status", "C:"])
    if "Protection Off" in bl or "Fully Decrypted" in bl:
        f.append(Finding("host.bitlocker.off", "medium", f"{host}:disk/C:",
                         "BitLocker is not protecting the system drive", "",
                         "Enable BitLocker (or other full-disk encryption)."))

    # Unquoted service paths (privilege escalation precondition)
    for svc in _ps_json("Get-CimInstance Win32_Service | Select-Object Name,PathName "
                        "| ConvertTo-Json"):
        if unquoted_service_path(svc.get("PathName") or ""):
            f.append(Finding("host.service.unquoted_path", "medium",
                             f"{host}:service/{svc.get('Name')}",
                             f"Service has an unquoted path with spaces: {svc.get('Name')}",
                             (svc.get("PathName") or "")[:150],
                             "Quote the ImagePath; ensure parent dirs are not user-writable."))

    # Patch recency
    out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                "Get-HotFix | ForEach-Object { $_.InstalledOn.ToString('yyyy-MM-dd') } "
                "| Sort-Object -Descending | Select-Object -First 1"], timeout=60).strip()
    try:
        last = date.fromisoformat(out.splitlines()[-1].strip())
        age = (date.today() - last).days
        if age > 90:
            f.append(Finding("host.updates.stale", "high" if age > 180 else "medium",
                             f"{host}:updates",
                             f"Latest installed hotfix is {age} days old",
                             f"Last hotfix installed {last.isoformat()}.",
                             "Run Windows Update."))
    except (ValueError, IndexError):
        pass
    return f


# ------------------------------------------------------------ entrypoint

def _safe(host: str, fn, *args) -> list[Finding]:
    """Run one check; a crash in it becomes an info finding, not a failed audit."""
    try:
        return fn(host, *args)
    except Exception as e:  # one bad check must not abort the audit
        return [Finding("host.check_failed", "info", f"{host}:{fn.__name__}",
                        f"Host check could not complete: {fn.__name__}",
                        f"{type(e).__name__}: {e}",
                        "Re-run with elevated privileges or report the error.")]


def audit_local() -> tuple[dict, list[Finding]]:
    info = system_info()
    host = info["hostname"]
    f: list[Finding] = []
    f += _safe(host, check_listeners)
    if info["system"] != "Windows":
        f += _safe(host, check_ssh_keys)
    if info["system"] == "Linux":
        f += _safe(host, check_sshd)
        f += _safe(host, check_accounts)
        f += _safe(host, check_sudoers)
        f += _safe(host, check_suid)
        f += _safe(host, check_world_writable)
        f += _safe(host, check_cron)
        f += _safe(host, check_os_eol)
        f += _safe(host, check_linux_hardening)
        f += _safe(host, check_linux_firewall)
        f += _safe(host, check_pending_updates)
    elif info["system"] == "Darwin":
        f += _safe(host, check_sshd)
        f += _safe(host, check_macos)
        f += _safe(host, check_suid)
    elif info["system"] == "Windows":
        f += _safe(host, check_sshd, os.path.join(
            os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "ssh", "sshd_config"),
            os.path.join(os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "ssh",
                         "sshd_config.d"))
        build = None
        with contextlib.suppress(IndexError, ValueError):
            build = int(platform.version().split(".")[2])
        f += check_windows_eol(host, platform.release(), build)
        f += _safe(host, check_windows)
    else:
        f.append(Finding("host.unsupported", "info", host,
                         f"Host audit not implemented for {info['system']}"))
    if not info["root"]:
        f.append(Finding("host.limited_visibility", "info", host,
                         "Host audit ran without root",
                         "Root/Administrator-only checks (shadow, sudoers, firewall rules, SMB, BitLocker) may be incomplete.",
                         "Re-run with sudo (Linux/macOS) or an elevated prompt (Windows)."))
    return info, f
