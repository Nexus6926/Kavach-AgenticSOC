"""Host-telemetry freshness diagnostics (Round 20): the silent-host check must read the
SAME log surface the agent reads (``prefs.data_view_pattern``, ``all-logs-*`` by default),
not a hardcoded ``logs-*`` a read-only key scoped to the configured pattern would not cover
(#1). Pure/soft-failing: no cluster, no model, advisory only (#3).
"""

from __future__ import annotations

from types import SimpleNamespace

from app.api import routes_diagnostics as D


def test_freshness_index_uses_the_configured_pattern():
    state = SimpleNamespace(prefs=SimpleNamespace(data_view_pattern="all-logs-*"))
    assert D._freshness_index(state) == "all-logs-*"


def test_freshness_index_honours_a_custom_pattern():
    state = SimpleNamespace(prefs=SimpleNamespace(data_view_pattern="fosstlsoc-logs-*"))
    assert D._freshness_index(state) == "fosstlsoc-logs-*"


def test_freshness_index_prefers_execution_prefs_when_present():
    # Demo Mode exposes its own prefs via ``execution_prefs``; the check follows it.
    state = SimpleNamespace(
        execution_prefs=SimpleNamespace(data_view_pattern="demo-events-*"),
        prefs=SimpleNamespace(data_view_pattern="all-logs-*"),
    )
    assert D._freshness_index(state) == "demo-events-*"


def test_freshness_index_falls_back_to_all_logs_when_unset():
    assert D._freshness_index(SimpleNamespace(prefs=SimpleNamespace())) == "all-logs-*"
    assert D._freshness_index(SimpleNamespace()) == "all-logs-*"
    # A blank/non-string pattern is ignored in favour of the default.
    assert D._freshness_index(SimpleNamespace(prefs=SimpleNamespace(data_view_pattern="  "))) == "all-logs-*"
    assert D._freshness_index(SimpleNamespace(prefs=SimpleNamespace(data_view_pattern=None))) == "all-logs-*"


async def test_host_freshness_block_reports_the_configured_index_without_a_client():
    # No es client: the block still reports the configured index, never a hardcoded logs-*.
    state = SimpleNamespace(prefs=SimpleNamespace(data_view_pattern="all-logs-*"), es=None)
    block = await D._host_freshness_block(state)
    assert block["available"] is False
    assert block["index"] == "all-logs-*"


async def test_host_freshness_block_passes_the_configured_index_to_the_aggregation(monkeypatch):
    captured: dict = {}

    async def _fake_host_last_events(es, *, index, max_hosts, hosts=None):
        captured["index"] = index
        captured["es"] = es
        return []

    monkeypatch.setattr(D, "host_last_events", _fake_host_last_events)
    client = object()
    state = SimpleNamespace(prefs=SimpleNamespace(data_view_pattern="all-logs-*"), es=client)
    block = await D._host_freshness_block(state)
    assert captured["index"] == "all-logs-*"
    assert captured["es"] is client
    assert block["available"] is True
    assert block["index"] == "all-logs-*"
    assert block["silent_count"] == 0


# --------------------------------------------------------------------------- #
# Round 20 (follow-up): the silent-host surface is the UNION of every enabled
# source's live (non-ignore) feeds, not just the single global data_view_pattern,
# so a host that went dark on any one feed still surfaces (#1).
# --------------------------------------------------------------------------- #
def _src(live: str, enabled: bool = True):
    return SimpleNamespace(enabled=enabled, live_data_view=lambda: live)


def test_freshness_index_unions_enabled_source_feeds():
    state = SimpleNamespace(
        prefs=SimpleNamespace(
            data_view_pattern="all-logs-*",
            sources=[_src("winlog-*,sysmon-*"), _src("sysmon-*,wazuh-alerts-*")],
        )
    )
    # Order preserved, duplicates removed; the global pattern is not appended once feeds exist.
    assert D._freshness_index(state) == "winlog-*,sysmon-*,wazuh-alerts-*"


def test_freshness_index_skips_disabled_sources():
    state = SimpleNamespace(
        prefs=SimpleNamespace(
            data_view_pattern="all-logs-*",
            sources=[_src("winlog-*", enabled=False), _src("sysmon-*")],
        )
    )
    assert D._freshness_index(state) == "sysmon-*"


def test_freshness_index_falls_back_to_global_when_sources_declare_no_feeds():
    # A source whose feeds are all ignore/disabled yields an empty live view: fall back.
    state = SimpleNamespace(
        prefs=SimpleNamespace(data_view_pattern="fosstlsoc-logs-*", sources=[_src(""), _src("  ")])
    )
    assert D._freshness_index(state) == "fosstlsoc-logs-*"


def test_freshness_index_tolerates_a_malformed_source():
    def _boom():
        raise RuntimeError("malformed source")

    good = SimpleNamespace(enabled=True, live_data_view=lambda: "sysmon-*")
    bad = SimpleNamespace(enabled=True, live_data_view=_boom)
    state = SimpleNamespace(prefs=SimpleNamespace(data_view_pattern="all-logs-*", sources=[bad, good]))
    # The bad source is skipped; the good one still contributes.
    assert D._freshness_index(state) == "sysmon-*"


def test_freshness_index_skips_push_and_non_es_sources():
    webhook = SimpleNamespace(enabled=True, source_type="webhook", live_data_view=lambda: "push-logs-*")
    elastic = SimpleNamespace(enabled=True, source_type="elasticsearch", live_data_view=lambda: "winlog-*")
    wazuh = SimpleNamespace(enabled=True, source_type="wazuh", live_data_view=lambda: "wazuh-alerts-*")
    state = SimpleNamespace(
        prefs=SimpleNamespace(data_view_pattern="all-logs-*", sources=[webhook, elastic, wazuh])
    )
    assert D._freshness_index(state) == "winlog-*,wazuh-alerts-*"


async def test_host_freshness_block_searches_each_source_on_its_own_client(monkeypatch):
    seen: list[tuple[object, str]] = []

    async def _fake_host_last_events(es, *, index, max_hosts, hosts=None):
        seen.append((es, index))
        return []

    monkeypatch.setattr(D, "host_last_events", _fake_host_last_events)
    deployment = object()
    remote = SimpleNamespace(closed=False)

    async def _close():
        remote.closed = True

    remote.close = _close
    elastic = SimpleNamespace(
        enabled=True, source_type="elasticsearch", live_data_view=lambda: "winlog-*",
    )
    other = SimpleNamespace(
        enabled=True, source_type="opensearch", live_data_view=lambda: "os-logs-*",
    )

    def _client_for(src):
        if src is other:
            return remote, True
        return deployment, False

    state = SimpleNamespace(
        prefs=SimpleNamespace(data_view_pattern="all-logs-*", sources=[elastic, other]),
        es=deployment,
        es_client_for_source=_client_for,
    )
    block = await D._host_freshness_block(state)
    assert block["available"] is True
    assert seen == [(deployment, "winlog-*"), (remote, "os-logs-*")]
    assert remote.closed is True
    assert block["index"] == "winlog-*,os-logs-*"


async def test_host_freshness_keeps_a_host_fresh_when_any_source_saw_it_recently(monkeypatch):
    now_ms = 1_700_000_000_000

    async def _fake_host_last_events(es, *, index, max_hosts, hosts=None):
        if index == "winlog-*":
            return [{"host": "dc-1", "last_event_ms": now_ms - 48 * 3_600_000, "last_event_iso": "old"}]
        return [{"host": "dc-1", "last_event_ms": now_ms - 1 * 3_600_000, "last_event_iso": "new"}]

    monkeypatch.setattr(D, "host_last_events", _fake_host_last_events)
    monkeypatch.setattr(D, "to_millis", lambda _now: now_ms)
    a = SimpleNamespace(enabled=True, source_type="elasticsearch", live_data_view=lambda: "winlog-*")
    b = SimpleNamespace(enabled=True, source_type="elasticsearch", live_data_view=lambda: "sysmon-*")
    client_a, client_b = object(), object()

    def _client_for(src):
        return (client_a, False) if src is a else (client_b, False)

    state = SimpleNamespace(
        prefs=SimpleNamespace(data_view_pattern="all-logs-*", sources=[a, b]),
        es=client_a,
        es_client_for_source=_client_for,
    )
    block = await D._host_freshness_block(state)
    assert block["available"] is True
    assert block["silent_count"] == 0


async def test_host_last_events_asks_the_client_to_ignore_missing_indices():
    captured: dict = {}

    class _Client:
        async def search_logs(self, index, body, *, ignore_unavailable=False, allow_no_indices=False):
            captured["index"] = index
            captured["ignore_unavailable"] = ignore_unavailable
            captured["allow_no_indices"] = allow_no_indices
            return {"aggregations": {"hosts": {"buckets": []}}}

    from app.engine.source_health import host_last_events

    rows = await host_last_events(_Client(), index="winlog-*,missing-*")
    assert rows == []
    assert captured["index"] == "winlog-*,missing-*"
    assert captured["ignore_unavailable"] is True
    assert captured["allow_no_indices"] is True


# --------------------------------------------------------------------------- #
# Follow-up review fixes: Demo reads the ECS-log source, the cross-source merge
# re-confirms a candidate, a resolver error skips the source, and an in-memory
# deployment client is not a log surface.
# --------------------------------------------------------------------------- #
def test_demo_log_client_reads_the_demo_elastic_source_not_the_case_store():
    # The Demo ECS log corpus lives on the Demo Elasticsearch SOURCE's client, not on
    # DemoStack.es (the case store, which holds no host telemetry).
    log_client = object()
    demo = SimpleNamespace(es=object(), elastic=SimpleNamespace(client=log_client))
    state = SimpleNamespace(_demo=demo, es=object())
    assert D._demo_log_client(state) is log_client


def test_demo_log_client_falls_back_when_the_demo_has_no_elastic_source():
    state = SimpleNamespace(_demo=SimpleNamespace(es=object()), es="deployment")
    assert D._demo_log_client(state) == "deployment"


def test_freshness_targets_skips_a_source_whose_client_cannot_be_resolved():
    good = SimpleNamespace(enabled=True, source_type="elasticsearch", live_data_view=lambda: "good-*")
    bad = SimpleNamespace(enabled=True, source_type="elasticsearch", live_data_view=lambda: "bad-*")
    good_client = object()

    def _client_for(src):
        if src is bad:
            raise RuntimeError("resolver blew up")
        return good_client, False

    state = SimpleNamespace(
        prefs=SimpleNamespace(data_view_pattern="all-logs-*", sources=[bad, good]),
        es="deployment-must-not-be-used",
        es_client_for_source=_client_for,
    )
    # The bad source is skipped (fail-closed); the deployment client is NOT used in its place.
    assert D._freshness_targets(state) == [(good_client, False, "good-*")]


async def test_host_freshness_ignores_an_in_memory_deployment_client():
    from app.es.fake import InMemoryESClient

    # No ES-API sources and an in-memory state client (SQLite/Postgres backend, no ES
    # log surface): report "could not tell", never a false clean zero.
    state = SimpleNamespace(prefs=SimpleNamespace(data_view_pattern="all-logs-*"), es=InMemoryESClient())
    block = await D._host_freshness_block(state)
    assert block["available"] is False
    assert block["silent_count"] == 0


async def test_host_freshness_reconfirms_a_candidate_against_a_busy_source(monkeypatch):
    # dc-1 is FRESH on a busy source but truncated out of its quietest set (first pass
    # returns nothing for it there); it is OLD on a smaller source. The merge alone would
    # flag it silent. The re-confirm pass (hosts=) returns its true fresh time, so it is not.
    now_ms = 1_700_000_000_000

    async def _fake(es, *, index, max_hosts, hosts=None):
        if hosts is not None:  # second pass, scoped to the candidate host(s)
            if index == "busy-*":
                return [{"host": "dc-1", "last_event_ms": now_ms - 1 * 3_600_000, "last_event_iso": "fresh"}]
            return [{"host": "dc-1", "last_event_ms": now_ms - 48 * 3_600_000, "last_event_iso": "old"}]
        if index == "busy-*":  # first pass: dc-1 is too fresh to be among the quietest here
            return []
        return [{"host": "dc-1", "last_event_ms": now_ms - 48 * 3_600_000, "last_event_iso": "old"}]

    monkeypatch.setattr(D, "host_last_events", _fake)
    monkeypatch.setattr(D, "to_millis", lambda _now: now_ms)
    busy = SimpleNamespace(enabled=True, source_type="elasticsearch", live_data_view=lambda: "busy-*")
    small = SimpleNamespace(enabled=True, source_type="elasticsearch", live_data_view=lambda: "small-*")
    cbusy, csmall = object(), object()

    def _client_for(src):
        return (cbusy, False) if src is busy else (csmall, False)

    state = SimpleNamespace(
        prefs=SimpleNamespace(data_view_pattern="all-logs-*", sources=[busy, small]),
        es=cbusy, es_client_for_source=_client_for,
    )
    block = await D._host_freshness_block(state)
    assert block["available"] is True
    assert block["silent_count"] == 0


async def test_host_freshness_still_reports_a_host_silent_on_every_source(monkeypatch):
    # Control for the re-confirm: dc-9 is old on both sources in both passes -> silent.
    now_ms = 1_700_000_000_000

    async def _fake(es, *, index, max_hosts, hosts=None):
        return [{"host": "dc-9", "last_event_ms": now_ms - 48 * 3_600_000, "last_event_iso": "old"}]

    monkeypatch.setattr(D, "host_last_events", _fake)
    monkeypatch.setattr(D, "to_millis", lambda _now: now_ms)
    a = SimpleNamespace(enabled=True, source_type="elasticsearch", live_data_view=lambda: "a-*")
    b = SimpleNamespace(enabled=True, source_type="elasticsearch", live_data_view=lambda: "b-*")

    def _client_for(src):
        return object(), False

    state = SimpleNamespace(
        prefs=SimpleNamespace(data_view_pattern="all-logs-*", sources=[a, b]),
        es=object(), es_client_for_source=_client_for,
    )
    block = await D._host_freshness_block(state)
    assert block["silent_count"] == 1
    assert block["silent_hosts"][0]["host"] == "dc-9"


async def test_host_last_events_scopes_to_given_hosts_with_a_terms_filter():
    from app.engine.source_health import host_last_events

    captured: dict = {}

    class _Client:
        async def search_logs(self, index, body, *, ignore_unavailable=False, allow_no_indices=False):
            captured["body"] = body
            return {"aggregations": {"hosts": {"buckets": []}}}

    await host_last_events(_Client(), index="winlog-*", hosts=["dc-1", "dc-1", "dc-2"])
    flt = captured["body"]["query"]["bool"]["filter"]
    assert flt == [{"terms": {"host.name": ["dc-1", "dc-2"]}}]  # de-duped, order kept
    assert captured["body"]["aggs"]["hosts"]["terms"]["size"] == 2
