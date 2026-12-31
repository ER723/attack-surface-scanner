# Security Policy

## Responsible use

asm-scanner is a defensive tool for finding exposures in systems and networks
that **you own or have explicit, written permission to assess**.

- Do not scan third-party systems, networks or domains without authorization.
  Unauthorized scanning can be illegal and can disrupt services, even when the
  probes are gentle.
- Keep your scope file limited to what you are authorized to test. The scanner
  refuses public targets unless you pass `--authorized`; that flag is your
  confirmation that you have permission, not a way around it.
- Use `--delay`, `--host-threads` and `--timeout` to keep load low on fragile or
  production systems, and agree on testing windows with the system owner.
- Treat reports as sensitive. They describe weaknesses in real systems, so
  store and share them only with people who need them.
- Findings are exposure and misconfiguration indicators, not proof of
  exploitability. Verify before acting, and fix issues rather than exploiting
  them.

## What the tool does and does not do

It performs full TCP connects, single benign HTTP requests, DNS lookups and
read-only checks of the local system. It does not exploit vulnerabilities, guess
or crack credentials, fuzz services, or modify the systems it inspects. The host
audit never reads password hashes or key material into reports.

The software is provided "as is" under the MIT license, without warranty. You
are responsible for how you use it.

## Reporting a vulnerability in asm-scanner

Please report security problems privately rather than in a public issue. Use
GitHub's **Report a vulnerability** option on the repository's **Security** tab,
or go straight to the private form:
<https://github.com/ER723/attack-surface-scanner/security/advisories/new>
Include the version, what you found, and steps to reproduce.

You can expect an acknowledgement within a few days. Fixes are made on the
`main` branch, and only the latest release is supported.
