"""Elastic Security alert fields, read when the operator's ECS mapping finds nothing.

An Elastic Security detection is stored as an alert document whose meaning lives under
``kibana.alert.*``: the rule (``kibana.alert.rule.name`` / ``.uuid``), a severity WORD
(``kibana.alert.severity``) beside a 0-100 ``kibana.alert.risk_score``, a human
sentence (``kibana.alert.reason``) instead of ``message``, and, for a threshold rule,
the grouped values in ``kibana.alert.threshold_result.terms`` instead of the ECS entity
fields. A source mapped for ECS logs therefore read alerts as "no rule, severity 0, no
IP" (item 8).

Every function here is a FALLBACK: callers use it only when the mapped field is empty,
so an ordinary ECS log reads exactly as before. One module, used by the poll path
(``RawEvent.from_hit``), the OCSF path (``ocsf.ecs.ecs_to_ocsf``) and the Logs view
(``engine.log_rows.log_message``), so the three cannot drift. Pure; values are
source-controlled and stay UNTRUSTED wherever they are rendered (#9).
"""

from __future__ import annotations

from typing import Any

from .utils import coerce_float, dotted_get

#: ``kibana.alert.severity`` words on the 0-100 scale the default severity ladder uses.
SEVERITY_WORDS: dict[str, float] = {
    "info": 10.0,
    "low": 25.0,
    "medium": 50.0,
    "high": 75.0,
    "critical": 95.0,
}


def _text(value: Any) -> str | None:
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None or isinstance(value, (dict, bool)):
        return None
    text = str(value).strip()
    return text or None


def rule_name(src: dict[str, Any]) -> str | None:
    """The detection rule's name."""
    return _text(dotted_get(src, "kibana.alert.rule.name"))


def rule_id(src: dict[str, Any]) -> str | None:
    """The detection rule's stable id (falls back to its name)."""
    return _text(dotted_get(src, "kibana.alert.rule.uuid")) or rule_name(src)


def severity(src: dict[str, Any]) -> float:
    """A numeric severity: the severity word, else ``kibana.alert.risk_score``; 0.0
    when the document carries neither."""
    raw = dotted_get(src, "kibana.alert.severity")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    word = _text(raw)
    if word is not None:
        mapped = SEVERITY_WORDS.get(word.lower())
        if mapped is not None:
            return mapped
        number = coerce_float(word, -1.0)
        if number >= 0:
            return number
    risk = dotted_get(src, "kibana.alert.risk_score")
    if isinstance(risk, bool) or risk in (None, ""):
        return 0.0
    return coerce_float(risk, 0.0)


def reason(src: dict[str, Any]) -> str | None:
    """The alert's one-line explanation (``kibana.alert.reason``)."""
    return _text(dotted_get(src, "kibana.alert.reason"))


def threshold_term(src: dict[str, Any], field: str) -> str | None:
    """The value a THRESHOLD rule grouped on for ``field`` (for example ``source.ip``),
    read from ``kibana.alert.threshold_result.terms``. ``None`` when the alert is not a
    threshold alert or did not group on that field."""
    if not field:
        return None
    terms = dotted_get(src, "kibana.alert.threshold_result.terms")
    if isinstance(terms, dict):
        terms = [terms]
    if not isinstance(terms, list):
        return None
    for term in terms:
        if isinstance(term, dict) and term.get("field") == field:
            return _text(term.get("value"))
    return None
