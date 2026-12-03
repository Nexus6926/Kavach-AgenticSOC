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


def _time_range(body: dict) -> dict:
    for clause in body["query"]["bool"]["filter"]:
        if "range" in clause:
            return next(iter(clause["range"].values()))
    raise AssertionError("no range filter")


@asyncio
async def test_open_ended_browse_keeps_a_future_dated_row_and_an_absolute_end_caps_it():
    now = to_millis(now_utc())
    es = InMemoryESClient()
    sent: list[dict] = []
    real_search = es.search_logs

    async def spy(pattern, body):
        sent.append(body)
        return await real_search(pattern, body)

    es.search_logs = spy  # type: ignore[method-assign]
    es.add_log("logs-app", make_log_event(ip="1.1.1.1", rule="r", severity=8.0,
               ts_millis=now - 60_000), doc_id="ok")
    es.add_log("logs-app", make_log_event(ip="2.2.2.2", rule="r", severity=8.0,
               ts_millis=now + 19_800_000), doc_id="future")
    conn = ElasticConnector(es, config={"index_patterns": [{"pattern": "logs-*", "role": "events"}]},
                            connector_id="s")
    prefs = Preferences(setup_complete=True, data_view_pattern="logs-*")
    open_ended = await conn.search(prefs, StructuredQuery(time_from="now-24h", time_to="now", size=10))
    assert {e.id for e in open_ended.events} == {"ok", "future"}
    from app.engine.log_rows import log_row
    rows = {event.id: log_row(event) for event in open_ended.events}
    assert rows["future"]["clock_ahead"] is True
    assert rows["ok"]["clock_ahead"] is False
    assert "lte" not in _time_range(sent[0])
    capped = await conn.search(
        prefs, StructuredQuery(time_from="now-24h", time_to="2020-01-01T00:00:00Z", size=10)
    )
    assert [e.id for e in capped.events] == []
    assert "lte" in _time_range(sent[1])


def test_security_alert_fields_fill_an_empty_mapping_and_a_zero_severity_stays():
    from app.models import RawEvent

    prefs = Preferences(setup_complete=True)
    alert = RawEvent.from_hit({
        "_id": "a",
        "_index": ".internal.alerts-security.alerts-default",
        "_source": {
            "@timestamp": "2026-12-03T12:00:00Z",
            "kibana": {"alert": {"rule": {"name": "Suspicious login", "uuid": "rule-1"},
                                 "severity": "high"}},
        },
    }, prefs)
    assert alert.rule_name == "Suspicious login"
    assert alert.rule == "rule-1"
    assert alert.severity == 75.0

    kept = RawEvent.from_hit({
        "_id": "b",
        "_index": "logs-app",
        "_source": {
            "@timestamp": "2026-12-03T12:00:00Z",
            "event": {"severity": 0},
            "rule": {"name": "ecs-rule"},
            "kibana": {"alert": {"rule": {"name": "Alert name"}, "severity": "critical"}},
        },
    }, prefs)
    assert kept.severity == 0.0
    assert kept.rule_name == "ecs-rule"


def test_future_cursor_rewinds_and_a_near_one_stays():
    from app.es.querybuilder import recover_future_cursor

    now = 1_000_000
    ahead = Cursor(timestamp_millis=now + 20 * 60 * 1000, boundary_ids=["x"])
    recovered = recover_future_cursor(ahead, now)
    assert recovered.timestamp_millis == 0
    assert recovered.boundary_ids == []
    assert recovered is not ahead
    near = Cursor(timestamp_millis=now + 5 * 60 * 1000)
    assert recover_future_cursor(near, now) is near


def test_pasted_pem_is_an_ssl_context_and_a_path_stays_a_path(monkeypatch):
    import ssl

    from app.es.client import _tls_client_options

    loaded: dict[str, str] = {}

    def fake_load(self, cadata=None, cafile=None, capath=None):
        loaded["cadata"] = cadata

    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", fake_load)
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    opts = _tls_client_options(ca_cert=pem, verify=True, timeout=10)
    assert "ca_certs" not in opts
    assert isinstance(opts["ssl_context"], ssl.SSLContext)
    assert loaded["cadata"] == pem.strip()
    path = _tls_client_options(ca_cert="/certs/ca/ca.crt", verify=True, timeout=10)
    assert path["ca_certs"] == "/certs/ca/ca.crt"
    assert "ssl_context" not in path


@asyncio
async def test_log_reads_open_hidden_indices():
    from app.es.client import RealESClient, _LOG_EXPAND_WILDCARDS

    class Stub:
        def __init__(self):
            self.search_kwargs = None
            self.pit_kwargs = None

        async def search(self, **kwargs):
            self.search_kwargs = kwargs
            return {"hits": {"hits": []}}

        async def open_point_in_time(self, **kwargs):
            self.pit_kwargs = kwargs
            return {"id": "pit-1"}

    client = RealESClient.__new__(RealESClient)
    stub = Stub()
    client._ro = stub
    await client.search_logs(".internal.alerts-security.alerts-*", {"query": {"match_all": {}}})
    await client.open_log_pit(".internal.alerts-security.alerts-*")
    assert stub.search_kwargs["index"] == ".internal.alerts-security.alerts-*"
    assert stub.search_kwargs["expand_wildcards"] == _LOG_EXPAND_WILDCARDS
    assert stub.pit_kwargs["index"] == ".internal.alerts-security.alerts-*"
    assert stub.pit_kwargs["expand_wildcards"] == _LOG_EXPAND_WILDCARDS
    await client.search_logs("*", {"query": {"match_all": {}}})
    assert stub.search_kwargs["index"] == "*,.*"
    await client.open_log_pit("logs-*,*")
    assert stub.pit_kwargs["index"] == "logs-*,*,.*"
    await client.search_logs("*,.*", {"query": {"match_all": {}}})
    assert stub.search_kwargs["index"] == "*,.*"
    await client.search_logs("logs-*", {"pit": {"id": "pit-1"}, "query": {"match_all": {}}})
    assert "index" not in stub.search_kwargs
    assert "expand_wildcards" not in stub.search_kwargs


@asyncio
async def test_connection_counts_matches_and_names_a_missing_key():
    """A poll body turns total tracking off, so Elasticsearch reports 0. The test asks
    for the real total. A missing source key is not reported as a network failure."""
    from app.connectors.elastic import ElasticConnector

    class Counting:
        def __init__(self):
            self.bodies: list[dict] = []

        async def search_logs(self, index, body):  # noqa: ANN001
            self.bodies.append(body)
            if body.get("query", {}).get("match_all") is not None and "match_all" in body.get("query", {}):
                return {"hits": {"total": {"value": 80, "relation": "eq"}, "hits": []}}
            return {"hits": {"total": {"value": 4200, "relation": "eq"}, "hits": []}}

        async def ping(self):
            return True

    es = Counting()
    prefs = Preferences(setup_complete=True)
    test = await ElasticConnector(es).test_connection(prefs)
    assert test.ok is True
    assert test.sample_count == 4200
    assert "— 4200 event(s) readable" in test.message
    assert es.bodies[0]["track_total_hits"] is True

    class Missing:
        async def search_logs(self, index, body):  # noqa: ANN001
            raise RuntimeError(
                "Read-only ES API key (ES_API_KEY) is not configured; cannot read the log surface."
            )

    failed = await ElasticConnector(Missing()).test_connection(prefs)
    assert failed.ok is False
    assert "network/TLS" not in failed.message
    assert "not loaded" in failed.message
