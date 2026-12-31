# Contributing

Thanks for helping improve asm-scanner. This is a defensive tool: please only
propose changes that keep it that way (no exploitation, no credential guessing).
Please follow the [Code of Conduct](CODE_OF_CONDUCT.md). See [SECURITY.md](SECURITY.md) for the responsible-use policy and how to report
a vulnerability privately.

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
- Use type hints on new functions; `mypy` must stay clean.
- Keep code compatible with Python 3.9 (use `from __future__ import annotations`
  for modern type syntax).
- Prefer small, pure parsing functions that can be tested without root or a
  network; mock system calls in tests.

## Pull requests

Keep them focused, describe what changed and why, and mention how you tested it.
