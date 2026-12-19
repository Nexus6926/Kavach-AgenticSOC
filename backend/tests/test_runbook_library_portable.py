"""Shipped runbooks must be environment-agnostic (portability guard).

The product ships to many customers, so a runbook in the library must never hardcode
one environment's specifics -- an IP literal, a demo/sample hostname, or a sample
account. (The incident this guards against: the LSASS runbook's early drafts named this
project's demo range; the live version was generalized, and this test stops a future
edit from re-leaking lab specifics into a shipped runbook.)

Runbooks address hosts and users through template variables (``{{entity.host}}`` etc.)
or generic language, never a literal. This test fails loudly -- naming the file, line
and offending token -- if a shipped library runbook breaks that rule.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_LIBRARY = Path(__file__).resolve().parents[1] / "app" / "runbooks" / "library"

# Any hardcoded private IPv4 address (RFC1918). A runbook must not pin an environment's
# addressing; it uses template variables or generic language instead.
_PRIVATE_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)

# Distinctive identifiers from this project's demo/sample environment. They belong in
# demo fixtures, never in a shipped runbook. Only distinctive proper nouns are listed,
# so ordinary English in runbook prose is never matched.
_SAMPLE_ENV_TOKENS = [
    "galactic", "hoth", "coruscant", "mustafar", "tatooine", "deathstar",
    "domainadmin", "darth", "vader", "palpatine", "skywalker",
]
_SAMPLE_ENV = re.compile(r"\b(" + "|".join(_SAMPLE_ENV_TOKENS) + r")\b", re.IGNORECASE)


def _library_files() -> list[Path]:
    return sorted(_LIBRARY.glob("*.md"))


def _scan(path: Path, pattern: re.Pattern[str]) -> list[str]:
    hits: list[str] = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        for m in pattern.finditer(line):
            hits.append(f"{path.name}:{n}: {m.group(0)!r}")
    return hits


def test_library_directory_is_present() -> None:
    assert _library_files(), f"no runbook library found under {_LIBRARY}"


@pytest.mark.parametrize("path", _library_files(), ids=lambda p: p.name)
def test_runbook_has_no_hardcoded_ip(path: Path) -> None:
    offenders = _scan(path, _PRIVATE_IP)
    assert not offenders, (
        "Shipped runbooks must not hardcode an environment's IP addresses "
        "(use template variables or generic language):\n  " + "\n  ".join(offenders)
    )


@pytest.mark.parametrize("path", _library_files(), ids=lambda p: p.name)
def test_runbook_has_no_sample_environment_tokens(path: Path) -> None:
    offenders = _scan(path, _SAMPLE_ENV)
    assert not offenders, (
        "Shipped runbooks must be environment-agnostic; a demo/sample identifier leaked "
        "into a shipped runbook:\n  " + "\n  ".join(offenders)
    )


def test_guard_patterns_actually_match() -> None:
    """The guard is only useful if its patterns fire -- pin that they do, so a future
    refactor cannot silently neuter the check into a no-op that passes on anything."""
    assert _PRIVATE_IP.search("reachable at 10.2.10.10 on the DC")
    assert _PRIVATE_IP.search("192.168.1.5")
    assert not _PRIVATE_IP.search("8.8.8.8")  # public IPs are not the concern
    assert _SAMPLE_ENV.search("the dump ran on hoth")
    assert _SAMPLE_ENV.search("galactic.empire\\domainadmin")
    assert not _SAMPLE_ENV.search("the domain controller and member server")
