"""A guardrail on the model's free text before it is stored or shown (item 11).

The verdict a model returns (evidence summaries, the recommended action, the
reproduce query, its reasoning) is written onto the case, the audit trail and the
Console, and later cases read it back as precedent. Text there is the model's, but
it is shaped by attacker-controlled logs, so three things are removed first:

1. **Secrets the model echoed from evidence**: the redaction rules the audit log and
   data export already use (bearer tokens, ``sk-`` keys, private keys, Basic/Digest
   credentials, ``user:pass@`` in URLs) plus credential shapes common in logs
   (``password=...`` / ``"api_key": "..."`` assignments, AWS access key ids, GitHub
   tokens, JWTs). Each becomes ``[REDACTED]``.
2. **Forged prompt markers and hidden characters**, through the single prompt
   normaliser, so stored text can never close a fence early when a later prompt
   renders it back (#9), nor hide control characters in the Console.
3. **Unbounded length**: each field is capped.

Pure and deterministic. It never changes the verdict or confidence, so ``decide()``
sees exactly what it saw before (#3).
"""

from __future__ import annotations

import re
from typing import Any

from ..audit.changes import redact_text
from .prompts import neutralise_markers

_REDACTED = "[REDACTED]"

# ``password=Summer2024``, ``api_key: abc``, ``"client_secret": "xyz"`` -> keep the
# name, drop the value. The name must be a credential word; the value at least 4
# characters, so prose such as "password spraying" is untouched.
_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    (?P<name>["']?\b(?:password|passwd|pwd|passphrase|secret|client_secret|api[_-]?key|
        access[_-]?key|secret[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token|
        refresh[_-]?token|token)["']?)
    (?P<sep>\s*[:=]\s*)
    (?P<quote>["']?)
    (?P<value>[^\s"',;&]{4,})
    """
)
_EXTRA_SECRET_PATTERNS = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),                     # AWS access key id
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),                     # GitHub token
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),  # JWT
)

#: Per-field caps (characters).
EVIDENCE_MAX = 2000
ACTION_MAX = 4000
QUERY_MAX = 4000
REASONING_MAX = 20000


def guard_model_text(value: Any, max_chars: int) -> str:
    """``value`` as safe stored text: secrets redacted, markers neutralised, capped."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    text, _removed = redact_text(text)
    text = _ASSIGNMENT_RE.sub(
        lambda m: f"{m.group('name')}{m.group('sep')}{m.group('quote')}{_REDACTED}", text
    )
    for pattern in _EXTRA_SECRET_PATTERNS:
        text = pattern.sub(_REDACTED, text)
    text = neutralise_markers(text)
    if len(text) > max_chars:
        text = text[: max(0, max_chars - 1)].rstrip() + "…"
    return text
