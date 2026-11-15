"""The PHP analyzer reads attacker-controlled files: damaged source must never make it raise."""

import random
from pathlib import Path

import pytest

from webforensics.codeloc.php_sqli import find_sql_injections

REPO = Path(__file__).resolve().parents[2]
SOURCES = sorted(
    path for path in (REPO / "benchmark" / "scenarios").rglob("*.php")
    if 0 < path.stat().st_size < 60_000
)[:40]
PUNCTUATION = b"();=.$'\"{}[]"


def damaged(data: bytes, rng: random.Random) -> bytes:
    """Cut the file short, drop a span, or insert one stray punctuation byte."""
    at = rng.randrange(len(data))
    kind = rng.randrange(3)
    if kind == 0:
        return data[:at]
    if kind == 1:
        return data[:at] + data[at + rng.randrange(1, 40):]
    return data[:at] + bytes([rng.choice(PUNCTUATION)]) + data[at:]


def test_sources_exist() -> None:
    assert SOURCES, "no PHP sources found under benchmark/scenarios"


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: p.relative_to(REPO).as_posix())
def test_damaged_php_never_raises(path: Path) -> None:
    data = path.read_bytes()
    rng = random.Random(path.name)
    for _ in range(15):
        find_sql_injections(damaged(data, rng))
