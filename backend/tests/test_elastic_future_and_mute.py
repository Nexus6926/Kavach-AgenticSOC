"""Elastic connector: future-dated events never move the cursor (#4), and every
browse/search read pushes the IGNORE carve-out into the query.

Fully offline (in-memory fake ES)."""

from __future__ import annotations

import pytest

from app.config import Preferences
from app.connectors.base import StructuredQuery
from app.connectors.elastic import ElasticConnector
from app.es.fake import InMemoryESClient
from app.models import Cursor
from app.utils import now_utc, to_millis
from tests.conftest import make_log_event

asyncio = pytest.mark.asyncio


@asyncio
async def test_future_dated_event_does_not_advance_cursor_watermark():
    now = to_millis(now_utc())
    es = InMemoryESClient()
    es.add_log("logs-app", make_log_event(ip="1.1.1.1", rule="r", severity=8.0,
               ts_millis=now - 60_000), doc_id="ok")
    # Source clock/timezone error: stamped 5.5 h ahead.
    es.add_log("logs-app", make_log_event(ip="2.2.2.2", rule="r", severity=8.0,
               ts_millis=now + 19_800_000), doc_id="future")
    conn = ElasticConnector(es, config={"index_patterns": [{"pattern": "logs-*", "role": "events"}]},
                            connector_id="s")
    prefs = Preferences(setup_complete=True)
    feed = conn.feeds()[0]
    scan = await conn.poll_feed_scan(prefs, feed, Cursor(), 0)
    assert [e.id for e in scan.events] == ["ok"]
    assert scan.scan_max_ts == now - 60_000  # cursor stays in the present


@asyncio
async def test_unfiltered_search_applies_ignore_carve_out():
    """A plain browse read pushes the IGNORE mute into the ES body (the in-memory
    fake cannot evaluate ``_index`` wildcards, so the request body is asserted)."""
    es = InMemoryESClient()
    sent: list[dict] = []
    real_search = es.search_logs

    async def spy(pattern, body):
        sent.append(body)
        return await real_search(pattern, body)

    es.search_logs = spy  # type: ignore[method-assign]
    conn = ElasticConnector(es, config={"index_patterns": [
        {"pattern": "logs-*", "role": "events"},
        {"pattern": "logs-noise*", "role": "ignore"},
    ]}, connector_id="s")
    await conn.search(Preferences(setup_complete=True, data_view_pattern="logs-*"),
                      StructuredQuery(size=2, sort_desc=True))
    filters = sent[0]["query"]["bool"]["filter"]
    assert {"bool": {"must_not": [{"wildcard": {"_index": {"value": "logs-noise*"}}}]}} in filters
