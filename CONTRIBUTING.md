# Contributing

Thanks for helping improve asm-scanner. This is a defensive tool: please only
propose changes that keep it that way (no exploitation, no credential guessing).
See [SECURITY.md](SECURITY.md) for the responsible-use policy and how to report
a vulnerability privately.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-test.txt -r requirements-lint.txt
```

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

## Pull requests

Keep them focused, describe what changed and why, and mention how you tested it.
