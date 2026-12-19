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

    async def _fake_silent_hosts(es, *, index, threshold_ms, now_ms, max_hosts):
        captured["index"] = index
        return []

    monkeypatch.setattr(D, "silent_hosts", _fake_silent_hosts)
    state = SimpleNamespace(prefs=SimpleNamespace(data_view_pattern="all-logs-*"), es=object())
    block = await D._host_freshness_block(state)
    assert captured["index"] == "all-logs-*"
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
