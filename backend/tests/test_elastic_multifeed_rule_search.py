"""Elastic connector: a union read's ``rule`` filter honours every feed's rule mapping.

A multi-feed source can map the rule per feed (``kibana.alert.rule.name`` on an alerts
feed, ``event.action`` on a raw-log feed). Polling already resolved rules per feed; the
union search (the agent's ``es_query``) must match a rule value on ANY of those fields,
or a rule taken from a raw-log case finds nothing. Fully offline (in-memory fake ES)."""

from __future__ import annotations

import pytest

from app.config import Preferences
from app.connectors.base import StructuredQuery
from app.connectors.elastic import ElasticConnector
from app.es.fake import InMemoryESClient

asyncio = pytest.mark.asyncio


def _spy(es: InMemoryESClient) -> list[dict]:
    sent: list[dict] = []
    real_search = es.search_logs

    async def spy(pattern, body):
        sent.append(body)
        return await real_search(pattern, body)

    es.search_logs = spy  # type: ignore[method-assign]
    return sent


@asyncio
async def test_rule_filter_spans_every_feed_rule_field():
    es = InMemoryESClient()
    sent = _spy(es)
    conn = ElasticConnector(es, config={
        "rule_field": "kibana.alert.rule.name",
        "index_patterns": [
            {"pattern": ".alerts-security.alerts-default", "role": "alerts",
             "field_mapping": {"rule_field": "kibana.alert.rule.name"}},
            {"pattern": "logs-*", "role": "events",
             "field_mapping": {"rule_field": "event.action"}},
        ],
    }, connector_id="s")
    result = await conn.search(Preferences(setup_complete=True),
                               StructuredQuery(rule="logon-failed", host="hoth", size=5))
    filters = sent[0]["query"]["bool"]["filter"]
    assert {"bool": {"should": [
        {"term": {"kibana.alert.rule.name": "logon-failed"}},
        {"term": {"event.action": "logon-failed"}},
    ], "minimum_should_match": 1}} in filters
    assert {"term": {"host.name": "hoth"}} in filters
    assert 'event.action : "logon-failed"' in result.rendering.query


@asyncio
async def test_single_rule_field_source_is_unchanged():
    es = InMemoryESClient()
    sent = _spy(es)
    conn = ElasticConnector(es, config={
        "index_patterns": [{"pattern": "logs-*", "role": "events"}],
    }, connector_id="s")
    prefs = Preferences(setup_complete=True)
    await conn.search(prefs, StructuredQuery(rule="r1", size=5))
    filters = sent[0]["query"]["bool"]["filter"]
    assert {"term": {prefs.rule_field: "r1"}} in filters
    assert not any("bool" in f and "should" in f["bool"] for f in filters)
