"""Fuzz harness for the text parsers (Atheris / libFuzzer).

Run locally:  pip install atheris && PYTHONPATH=. python fuzz/fuzz_parsers.py
The parsers must never raise anything except ValueError on hostile input.
`fuzz_one` is plain Python, so tests/test_fuzz_smoke.py can call it without Atheris.
"""
from __future__ import annotations

import contextlib
import sys

from asm import hostaudit, ignore, ports

PARSERS = (
    hostaudit.parse_os_release,
    hostaudit.parse_ss,
    hostaudit.parse_lsof,
    hostaudit.parse_proc_net,
    hostaudit.parse_sshd_config,
    hostaudit.parse_netstat,
    hostaudit.parse_tasklist,
    ignore.parse,
    ports.parse_ports,
)


def fuzz_one(data: bytes) -> None:
    text = data.decode("utf-8", errors="replace")
    for parser in PARSERS:
        # Rejecting malformed input with ValueError is fine; anything else is a bug.
        with contextlib.suppress(ValueError):
            parser(text)
    hostaudit.parse_reg_dword(text, "Value")
    hostaudit.parse_reg_sz(text, "Value")


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, fuzz_one)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
