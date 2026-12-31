# Contributing

Thanks for helping improve asm-scanner. This is a defensive tool: please only
propose changes that keep it that way (no exploitation, no credential guessing).
Please follow the [Code of Conduct](CODE_OF_CONDUCT.md). See [SECURITY.md](SECURITY.md) for the responsible-use policy and how to report
a vulnerability privately.

## Ways to contribute

- **Report a bug or a false positive/negative** using the bug report issue template.
- **Suggest a check, option or report format** using the feature request template.
- **Improve the docs**, examples and tests.
- **Add or tune a detection rule** (see the testing rules below).

Security problems in the scanner itself go through private reporting, not a
public issue (see [SECURITY.md](SECURITY.md)).

## Getting started

1. Fork the repository on GitHub and clone your fork:
   `git clone https://github.com/<your-username>/attack-surface-scanner.git`
2. Create a branch for your change: `git switch -c short-descriptive-name`
3. Install the development environment (see Setup below), make your change,
   and run the checks.
4. Push the branch to your fork and open a pull request against `main`.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-test.txt -r requirements-lint.txt
```

## Running tests

```bash
pytest -q                                   # the whole suite
pytest -q tests/test_detection_rules.py     # only the detection rules
pytest -q -k sudo                           # tests matching a keyword
pytest -q --cov=asm --cov-report=term       # with coverage
```

Tests never touch the network or the real system: system commands, sockets
and files are mocked, so the suite runs the same on Linux, macOS and Windows
and needs no root. Tests that depend on POSIX file modes are skipped on
Windows.

## Before you open a pull request

```bash
pytest -q
ruff check .
mypy
bandit -r asm -c pyproject.toml
```

- Python 3.9+ must keep working (the CI matrix runs 3.9 and 3.12 on Linux,
  macOS and Windows).
- The scanner uses only the standard library; `dnspython` is optional. Please
  don't add runtime dependencies without discussing it first.
- A new detection rule needs a positive and a negative test in
  `tests/test_detection_rules.py`. A meta-test fails if a rule has no test.
- Reports must never contain secrets or password hashes.
- Intentional findings from static analysers (for example the unverified TLS
  handshake used to inspect certificates) carry an inline comment saying why.
  Please do the same rather than disabling a rule globally.

## Code style

- Formatting and linting are enforced by `ruff` (rules and line length are in
  `pyproject.toml`); run `ruff check .` before pushing.
- Follow PEP 8 conventions; `ruff` checks them.
- Use type hints on new functions; `mypy` must stay clean.
- Keep code compatible with Python 3.9 (use `from __future__ import annotations`
  for modern type syntax).
- Prefer small, pure parsing functions that can be tested without root or a
  network; mock system calls in tests.

## Commit messages

Write a short imperative summary line (for example `Add TLS 1.0 detection test`),
then a blank line and, if needed, a few sentences on what changed and why.
One logical change per commit makes review easier.

## Pull requests

Keep them focused, describe what changed and why, and mention how you tested it.

## Review process

Continuous integration must pass (tests on Linux, macOS and Windows, lint, type
check, security scans). A maintainer will review your pull request and may ask
for changes; once it is approved it is merged into `main`.
