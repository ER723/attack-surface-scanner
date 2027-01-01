# asm-scanner

[![CI](https://img.shields.io/github/actions/workflow/status/ER723/attack-surface-scanner/ci.yml?branch=main&label=CI&logo=github)](https://github.com/ER723/attack-surface-scanner/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Detection Rule Tests](https://img.shields.io/github/actions/workflow/status/ER723/attack-surface-scanner/detection-rules.yml?branch=main&label=Detection%20Rule%20Tests&logo=github)](https://github.com/ER723/attack-surface-scanner/actions/workflows/detection-rules.yml)
[![Fuzzing](https://img.shields.io/github/actions/workflow/status/ER723/attack-surface-scanner/fuzzing.yml?branch=main&label=Fuzzing&logo=github)](https://github.com/ER723/attack-surface-scanner/actions/workflows/fuzzing.yml)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![Bandit](https://img.shields.io/github/actions/workflow/status/ER723/attack-surface-scanner/bandit.yml?branch=main&label=Bandit&logo=github)](https://github.com/ER723/attack-surface-scanner/actions/workflows/bandit.yml)
[![Semgrep](https://img.shields.io/github/actions/workflow/status/ER723/attack-surface-scanner/semgrep.yml?branch=main&label=Semgrep&logo=semgrep)](https://github.com/ER723/attack-surface-scanner/actions/workflows/semgrep.yml)
[![Gitleaks](https://img.shields.io/github/actions/workflow/status/ER723/attack-surface-scanner/gitleaks.yml?branch=main&label=Gitleaks&logo=github)](https://github.com/ER723/attack-surface-scanner/actions/workflows/gitleaks.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/ER723/attack-surface-scanner/codeql.yml?branch=main&label=CodeQL&logo=github)](https://github.com/ER723/attack-surface-scanner/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/ER723/attack-surface-scanner?label=OpenSSF%20Scorecard&logo=openssf)](https://scorecard.dev/viewer/?uri=github.com/ER723/attack-surface-scanner)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19114/badge)](https://www.bestpractices.dev/projects/19114)
[![PyPI](https://img.shields.io/pypi/v/asm-scanner?label=PyPI)](https://pypi.org/project/asm-scanner/)
[![Dependabot](https://img.shields.io/badge/Dependabot-enabled-025e8c?logo=dependabot)](https://github.com/ER723/attack-surface-scanner/security/dependabot)
[![Quality gate status](https://sonarqube.us/api/project_badges/measure?project=ER723_attack-surface-scanner&metric=alert_status)](https://sonarqube.us/summary/new_code?id=ER723_attack-surface-scanner)
[![RepoGrade](https://www.repo-grade.com/api/badge/er723/attack-surface-scanner?v=3)](https://www.repo-grade.com/report/er723/attack-surface-scanner)

Find and track exposure on networks and systems you own: DNS, ports, TLS and HTTP checks, plus a read-only host audit for Linux, macOS and Windows. Built for defenders, to inventory exposed services, spot misconfigurations and see what changed since the last scan. Pure Python standard library (optional dnspython for richer DNS checks), no root required.

> **Use only on systems you own or have written permission to test.**
> The scanner enforces an explicit scope, refuses public targets unless you
> pass `--authorized`, and uses only full TCP connects and single benign HTTP
> requests (no exploitation, no credential guessing, no fuzzing).
> See [SECURITY.md](SECURITY.md) for the responsible-use policy.

## What it does

| Stage | Checks |
|---|---|
| Scope | Explicit allow-list of domains / IPs / CIDRs (max 4096 addresses per CIDR); subdomains outside scope are never scanned |
| DNS | Subdomain discovery (wordlist, wildcard-aware), SPF / DMARC posture, AXFR zone-transfer exposure, dangling CNAME (takeover) detection |
| Ports | Concurrent TCP connect scan, banner grabbing, risky-service findings (Telnet, SMB, RDP, VNC, DBs, Redis, Elasticsearch, Docker API, kubelet, ...), unauthenticated Redis, SSHv1 / old OpenSSH |
| TLS | Expired / self-signed / untrusted / hostname-mismatch certs, near-expiry, TLS 1.0/1.1 support, weak ciphers |
| HTTP | Missing HSTS / CSP / nosniff / clickjacking protection, version disclosure, insecure cookies, directory listing, TRACE, exposed `.git`, `.env`, actuator, phpinfo, backups, registry catalog (soft-404 aware) |
| Host (system) | Linux/macOS/Windows, read-only: listening sockets bound beyond loopback (risky ones flagged), sshd config, extra UID 0 / empty-password accounts, `/etc/shadow` perms, passwordless sudo, dangerous SUID/SGID binaries, world-writable system files and cron jobs, SSH private-key perms, end-of-life OS, pending security updates, host firewall, ASLR, Docker socket; macOS SIP / Gatekeeper / FileVault / firewall; Windows firewall profiles, Defender state, RDP/NLA, UAC, autologon, SMBv1/signing, guest and no-password accounts, BitLocker, unquoted service paths, EOL Windows, stale hotfixes |
| Monitoring | Diff against previous scan (new / resolved findings, new ports, new subdomains), `--watch` mode, `--fail-on` for CI gates |
| Reports | JSON, Markdown, HTML, SARIF 2.1.0 (for GitHub code scanning) |

## Install & use

```bash
pip install .            # or: pip install ".[dns]" for AXFR/SPF/DMARC/CNAME checks
asm -t 192.168.56.0/24                       # private ranges need no flag
asm -s scope.txt --authorized -f json,md,html,sarif
asm -t lab.example --authorized --delay 0.05 --host-threads 2   # gentler
asm -s scope.txt --authorized --watch 60 --fail-on high         # continuous
```

Network + system together, or the system alone:

```bash
sudo asm --local -t 192.168.56.0/24     # audit this machine and scan the network
sudo asm --local-only                    # host audit only (run as root for full coverage)
asm --local-only                         # Windows: run from an elevated (Administrator) prompt
```

Without installing: `python -m asm ...` from the repo root.

Key options: `-p top|all|22,80,8000-8100`, `--timeout`, `--threads`,
`--host-threads`, `--delay`, `-w wordlist.txt`, `--no-subdomains`,
`--no-http-paths`, `--strict-ip-scope`, `--baseline prev.json`.
Exit codes: `0` ok, `2` findings at/above `--fail-on`, `64` bad input,
`77` authorization flag required.

Each run writes `report-<timestamp>.*` plus `latest.json` into the output
directory; `latest.json` is the default baseline for the next run.

## Accepted risks (ignore file)

Known, accepted findings can be suppressed with `--ignore accepted.txt`:

```text
# <check-glob> [<target-glob>] [until=YYYY-MM-DD]
host.ssh.x11
host.sudo.nopasswd  *:/etc/sudoers.d/kali-grant-root:*
host.net.accept_redirects  *  until=2027-06-30
```

Globs are shell-style. Suppressed findings are listed separately in the report
(never silently lost) and do not count toward `--fail-on`. A rule with
`until=` stops applying after that date so the risk resurfaces for review, and
the report notes rules that expired or matched nothing. See
`examples/ignore.example.txt`.

Passwordless-sudo findings are graded by what the rule allows: `ALL` is high;
wildcards, shells, editors and other command-runners are medium; a short list of
specific commands is low.

## Host discovery

For CIDR ranges the scanner first finds which addresses are alive (TCP connect
or reset on common ports, plus the system `ping` when present; no root needed)
and fully scans only those. A /24 with a few live hosts drops from tens of
seconds to a few. Addresses you name explicitly (single IPs, hostnames, domains)
are never skipped. Options: `--no-discovery`, `--discovery-ports`,
`--discovery-timeout`. Hosts that drop all probes look dead, so use
`--no-discovery` for strictly firewalled ranges; if nearly every address in a
range answers with a TCP reset (VirtualBox NAT does this), resets are ignored
and only addresses that accept a connection or reply to ping count as alive.

## Notes & limitations

- The host audit inspects only the machine it runs on. To audit another
  machine, run the tool on it (it has no dependencies). Remote authenticated
  scanning over SSH is not implemented.
- Host checks that need root (shadow, sudoers, firewall rules) are skipped
  without it, and an info finding says so. Password hashes and key material
  are never read into reports.
- The Windows checks use built-in `netstat`, `netsh`, `reg`, `manage-bde` and PowerShell (no installs). They are unit-tested against sample command output but have not yet been run on a real Windows machine; CI runs the suite on Windows and macOS.
- The end-of-life table is static and covers common Linux releases only.
- Pending-update counts rely on the local package cache (`apt`/`dnf`).

- Domain scopes scan whatever IPs the names resolve to (CDNs and shared hosts
  included). Use `--strict-ip-scope` with an explicit IP/CIDR scope to prevent
  touching third-party addresses.
- TLS legacy-protocol tests depend on the local OpenSSL build allowing those
  versions; if not, they are silently skipped.
- This is a detector, not a vulnerability exploiter: findings are exposure and
  misconfiguration indicators that should be verified.
- IPv6 is resolved and scanned for names; CIDR expansion is IPv4/IPv6-aware.

## Development

```bash
pip install -r requirements-test.txt && pytest -q
```

## Quality & security checks

Every push runs these (each has its own badge above):

| Check | What it covers |
|---|---|
| `ci` | Unit tests on Linux, macOS and Windows, Python 3.11 and 3.12 |
| `detection rules` | One positive and (mostly) one negative fixture per detection rule, plus a meta-test that fails if a rule ID has no test |
| `ruff` | Lint, plus `mypy` type checking |
| `bandit` | Python security linter |
| `semgrep` | Static analysis (`p/python`, `p/security-audit`), SARIF uploaded to code scanning |
| `gitleaks` | Secret scan over the whole git history (fake test fixtures are allow-listed in `.gitleaks.toml`) |
| `scorecard` | OpenSSF Scorecard supply-chain posture |
| CodeQL, Dependabot | Enabled in the repository's security settings |

Findings that are intentional for a scanner (probing legacy TLS, an unverified
handshake to inspect a target's certificate, `ping`/`ip` subprocess calls with
fixed arguments) carry an inline `# nosemgrep` / `# nosec` comment saying why.

Run the same checks locally:

```bash
pip install -r requirements-test.txt -r requirements-lint.txt
pytest -q && ruff check . && mypy && bandit -r asm -c pyproject.toml
```

## License

MIT
