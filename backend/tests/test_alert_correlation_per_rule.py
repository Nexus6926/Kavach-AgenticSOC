"""Item 10: alerts are correlated per detection rule per entity.

Before, every alert sharing an entity merged into one case, so unrelated detections
behind one VPN exit or NAT address became a single case. An ALERTS cluster is now
scoped to its rule; repeats of the same detection still coalesce (#4), and
events-role clustering (entity-centric by design) is unchanged.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.config import Preferences
from app.constants import EntityType, SourceSurface
from app.engine.correlation import correlate
from app.engine.signatures import cluster_signature, find_open_case_for_cluster
from app.models import Case, Entity, RawEvent

_IP = "203.0.113.50"


def _ev(i: int, rule: str, *, ip: str = _IP, role: str = "alerts", source_id: str | None = None) -> RawEvent:
    ev = RawEvent(id=f"e{i}", source={}, timestamp_millis=1_700_000_000_000 + i * 1000, ip=ip, rule=rule)
    ev.index_role = role
    if source_id:
        ev.source_id = source_id
    return ev


def test_different_detections_on_one_ip_are_separate_cases() -> None:
    clusters = correlate([_ev(1, "vpn_login"), _ev(2, "malware"), _ev(3, "malware")], Preferences())
    by_rule = {c.scope_rule: c for c in clusters}
    assert set(by_rule) == {"vpn_login", "malware"}
    assert by_rule["malware"].count == 2 and by_rule["malware"].rule_values == ["malware"]
    assert by_rule["vpn_login"].count == 1
    assert len({c.signature for c in clusters}) == 2


def test_a_burst_of_one_detection_is_still_one_case() -> None:
    clusters = correlate([_ev(i, "malware") for i in range(1, 6)], Preferences())
    assert len(clusters) == 1 and clusters[0].count == 5
    again = correlate([_ev(9, "malware")], Preferences())
    assert again[0].signature == clusters[0].signature  # idempotent across batches (#4)


def test_the_whole_batch_alerts_hint_scopes_by_rule_too() -> None:
    events = [_ev(1, "vpn_login", role="events"), _ev(2, "malware", role="events")]
    clusters = correlate(events, Preferences(), role="alerts")
    assert sorted(c.scope_rule for c in clusters) == ["malware", "vpn_login"]


def test_events_role_clustering_is_unchanged() -> None:
    events = [_ev(i, "ssh_fail", role="events") for i in range(1, 7)] + [_ev(7, "port_scan", role="events")]
    clusters = correlate(events, Preferences())
    assert all(c.scope_rule is None for c in clusters)
    for c in clusters:
        assert c.signature == cluster_signature(c.entity.type, c.entity.value, source_id=c.source_id)


def test_an_alert_event_is_never_counted_in_two_clusters() -> None:
    events = [_ev(1, "malware")] + [_ev(i, "ssh_fail", role="events") for i in range(2, 9)]
    clusters = correlate(events, Preferences())
    seen = [eid for c in clusters for eid in c.member_event_ids]
    assert len(seen) == len(set(seen))


def test_rule_scoped_signatures_never_collide_with_entity_signatures() -> None:
    entity = cluster_signature(EntityType.IP, _IP, source_id="s1")
    scoped = cluster_signature(EntityType.IP, _IP, source_id="s1", rule="malware")
    assert entity != scoped
    assert scoped != cluster_signature(EntityType.IP, _IP, source_id="s1", rule="vpn_login")
    assert scoped != cluster_signature(EntityType.IP, _IP, source_id="s2", rule="malware")


# --------------------------------------------------------------------------- #
# Upgrade bridge: an entity-keyed case opened before the change
# --------------------------------------------------------------------------- #
class _Cases:
    def __init__(self, cases: dict[str, Case]) -> None:
        self._cases = cases

    async def find_open_by_signature(self, signature: str) -> Case | None:
        return self._cases.get(signature)


def _case(signature: str, rules: list[str], source_id: str | None = "s1") -> Case:
    return Case(case_id="c-old", cluster_signature=signature, entity=Entity(type=EntityType.IP, value=_IP),
                rule_ids=rules, source_id=source_id, source_surface=SourceSurface.INVESTIGATE)


def _scoped(rule: str) -> Any:
    return correlate([_ev(1, rule, source_id="s1")], Preferences())[0]


@pytest.mark.asyncio
async def test_an_open_entity_case_keeps_receiving_its_own_detection() -> None:
    old = _case(cluster_signature(EntityType.IP, _IP, source_id="s1"), ["malware", "vpn_login"])
    store = _Cases({old.cluster_signature: old})
    assert await find_open_case_for_cluster(store, _scoped("malware")) is old


@pytest.mark.asyncio
async def test_a_new_detection_does_not_join_an_old_entity_case() -> None:
    old = _case(cluster_signature(EntityType.IP, _IP, source_id="s1"), ["vpn_login"])
    store = _Cases({old.cluster_signature: old})
    assert await find_open_case_for_cluster(store, _scoped("malware")) is None


@pytest.mark.asyncio
async def test_the_bridge_also_reads_the_pre_source_scoping_key_but_never_another_source() -> None:
    legacy = _case(cluster_signature(EntityType.IP, _IP), ["malware"], source_id=None)
    assert await find_open_case_for_cluster(_Cases({legacy.cluster_signature: legacy}), _scoped("malware")) is legacy
    foreign = _case(cluster_signature(EntityType.IP, _IP), ["malware"], source_id="s2")
    assert await find_open_case_for_cluster(_Cases({foreign.cluster_signature: foreign}), _scoped("malware")) is None


@pytest.mark.asyncio
async def test_a_rule_scoped_case_is_found_by_its_own_signature_first() -> None:
    cluster = _scoped("malware")
    mine = _case(cluster.signature, ["malware"])
    assert await find_open_case_for_cluster(_Cases({cluster.signature: mine}), cluster) is mine
