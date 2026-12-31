"""Smoke-run the fuzz harness with random bytes so it cannot rot (no Atheris needed)."""
import pathlib
import random
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "fuzz"))
import fuzz_parsers


def test_fuzz_harness_survives_random_input():
    rng = random.Random(1234)  # noqa: S311 - deterministic test data, not security
    for _ in range(300):
        fuzz_parsers.fuzz_one(rng.randbytes(rng.randint(0, 400)))
    for text in (b"", b"\x00" * 50, b"1:2:3\n" * 30, b"LISTEN 0 128 *:22 users:((\"x\",pid=1))"):
        fuzz_parsers.fuzz_one(text)
