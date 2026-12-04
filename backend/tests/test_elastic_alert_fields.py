"""Item 8: Elastic Security alerts read with their rule, severity, entity and reason.

An alert keeps its meaning under ``kibana.alert.*``; a source mapped for ECS logs used
to read it as "no rule, severity 0, no IP". The alert fields are a FALLBACK: they fill
only an empty mapped field, so an ordinary ECS log reads exactly as before.
"""

from __future__ import annotations

from typing import Any

import pytest

from app import elastic_alert_fields as alert
from app.config import Preferences
from app.engine.log_rows import log_message
from app.models import RawEvent
from app.ocsf.ecs import ecs_to_ocsf, generic_to_ocsf
from app.utils import dotted_get

# The shape Kibana stores: flat dotted keys, with nested objects under some of them.
_THRESHOLD_ALERT: dict[str, Any] = {
    "_id": "a1", "_index": ".internal.alerts-security.alerts-default-000001",
    "_source": {
        "@timestamp": "2026-12-04T10:00:00Z",
        "kibana.alert.rule.name": "Brute force on a single host",
        "kibana.alert.rule.uuid": "8c7d-rule",
        "kibana.alert.severity": "high",
        "kibana.alert.risk_score": 73,
        "kibana.alert.reason": "authentication event with source 10.0.0.5 by alice on ws-042",
        "kibana.alert.threshold_result": {
            "terms": [{"field": "source.ip", "value": "10.0.0.5"},
                      {"field": "user.name", "value": "alice"}],
            "count": 25,
        },
    },
}
# A query-rule alert copies the source document's ECS fields to the top level.
_QUERY_ALERT: dict[str, Any] = {
    "_id": "a2", "_index": ".internal.alerts-security.alerts-default-000001",
    "_source": {
        "@timestamp": "2026-12-04T10:01:00Z",
        "kibana.alert.rule.name": "Suspicious PowerShell", "kibana.alert.rule.uuid": "ps-rule",
        "kibana.alert.severity": "critical", "kibana.alert.reason": "process event on ws-042",
        "source": {"ip": "192.0.2.10"}, "host": {"name": "ws-042"}, "user": {"name": "bob"},
    },
}


def test_a_threshold_alert_reads_its_rule_severity_entity_and_reason() -> None:
    ev = RawEvent.from_hit(_THRESHOLD_ALERT, Preferences())
    assert (ev.rule, ev.rule_name, ev.severity) == ("8c7d-rule", "Brute force on a single host", 75.0)
    assert (ev.ip, ev.user) == ("10.0.0.5", "alice")
    assert log_message(_THRESHOLD_ALERT["_source"]).startswith("authentication event with source")


def test_a_query_alert_keeps_its_copied_ecs_entities() -> None:
    ev = RawEvent.from_hit(_QUERY_ALERT, Preferences())
    assert (ev.ip, ev.host, ev.user, ev.severity) == ("192.0.2.10", "ws-042", "bob", 95.0)


def test_the_ocsf_path_reads_the_same_alert_fields() -> None:
    oc = ecs_to_ocsf(_THRESHOLD_ALERT, Preferences())
    assert (oc.rule_uid, oc.finding_title, oc.severity_score, oc.ip, oc.user) == (
        "8c7d-rule", "Brute force on a single host", 75.0, "10.0.0.5", "alice",
    )
    assert oc.message.startswith("authentication event with source")


def test_a_pushed_alert_through_the_generic_mapping_is_read_too() -> None:
    record = {
        "@timestamp": "2026-12-04T10:00:00Z",
        "kibana.alert.rule.name": "Brute force", "kibana.alert.rule.uuid": "r-9",
        "kibana.alert.risk_score": 73, "kibana.alert.reason": "many failed logins",
        "source.ip": "10.0.0.5",
    }
    oc = generic_to_ocsf(record, Preferences())
    assert (oc.rule_uid, oc.finding_title, oc.message) == ("r-9", "Brute force", "many failed logins")
    # The risk score feeds severity exactly as a plain ``risk_score`` field would (the
    # generic path projects it onto its ladder).
    plain = generic_to_ocsf({"@timestamp": record["@timestamp"], "risk_score": 73}, Preferences())
    assert oc.severity_score == plain.severity_score > 0


def test_an_ordinary_ecs_log_is_read_exactly_as_before() -> None:
    log = {"_id": "l1", "_source": {
        "@timestamp": "2026-12-04T10:00:00Z", "event": {"module": "ssh", "severity": 4},
        "rule": {"name": "sshd failed"}, "source": {"ip": "10.9.9.9"}, "message": "Failed password",
    }}
    ev = RawEvent.from_hit(log, Preferences())
    assert (ev.rule, ev.rule_name, ev.severity, ev.ip) == ("ssh", "sshd failed", 4.0, "10.9.9.9")
    assert log_message(log["_source"]) == "Failed password"


def test_a_mapped_field_always_wins_over_the_alert_fallback() -> None:
    doc = {"_id": "x", "_source": {**_THRESHOLD_ALERT["_source"], "event": {"severity": 12},
                                    "source": {"ip": "198.51.100.1"}}}
    ev = RawEvent.from_hit(doc, Preferences())
    assert ev.severity == 12.0 and ev.ip == "198.51.100.1"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("low", 25.0), ("Medium", 50.0), ("critical", 95.0), (40, 40.0), ("63", 63.0)],
)
def test_severity_words_and_numbers(raw: Any, expected: float) -> None:
    assert alert.severity({"kibana.alert.severity": raw}) == expected


def test_severity_falls_back_to_the_risk_score_then_zero() -> None:
    assert alert.severity({"kibana.alert.risk_score": 47}) == 47.0
    assert alert.severity({"kibana.alert.severity": "weird", "kibana.alert.risk_score": 21}) == 21.0
    assert alert.severity({}) == 0.0


def test_threshold_terms_only_answer_for_the_field_they_grouped_on() -> None:
    src = _THRESHOLD_ALERT["_source"]
    assert alert.threshold_term(src, "source.ip") == "10.0.0.5"
    assert alert.threshold_term(src, "host.name") is None
    assert alert.threshold_term({}, "source.ip") is None
    assert alert.threshold_term({"kibana.alert.threshold_result": {"terms": "bad"}}, "source.ip") is None


# --------------------------------------------------------------------------- #
# dotted_get: the mixed flat/nested shape Elasticsearch documents carry
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("doc", "path", "expected"),
    [
        ({"a": {"b": 1}}, "a.b", 1),                       # nested
        ({"a.b": 2}, "a.b", 2),                            # flat
        ({"a.b": {"c": {"d": 3}}}, "a.b.c.d", 3),          # flat prefix, nested rest
        ({"x.y": {"z.w": 4}}, "x.y.z.w", 4),               # flat, then flat again
        ({"a": {"b.c": 5}}, "a.b.c", 5),                   # nested, then flat
        ({"a": {"b": 1}}, "a.c", None),                    # missing
        ({"a.b": 5}, "a.b.c", None),                       # a leaf cannot be walked into
        ({"a": 0}, "a.b", None),
    ],
)
def test_dotted_get_reads_flat_nested_and_mixed_paths(doc: dict[str, Any], path: str, expected: Any) -> None:
    assert dotted_get(doc, path) == expected


def test_dotted_get_prefers_the_value_the_simple_forms_already_found() -> None:
    doc = {"a.b": "flat", "a": {"b": "nested"}}
    assert dotted_get(doc, "a.b") == "flat"
