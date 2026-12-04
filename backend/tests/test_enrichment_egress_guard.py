"""Enrichment egress guard: nothing internal or personal leaves through any caller.

``enrichment.dispatch.enrich_indicator`` is the one function every enrichment path
calls (case threat context, runbook lookups, chat). It refuses, before any provider
is selected, values that must never reach a third party: private and reserved IPs,
single-label and special-use names, the operator's ``chat_agent.internal_domains``
and, unless ``chat_agent.allow_email_lookup``, e-mail addresses.

Fully offline: the provider registry is replaced by a recorder, so a refused value is
proven by the registry never being asked for providers.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.cache import Cache
from app.config import ChatAgentConfig, EnrichmentConfig, Preferences, Secrets
from app.constants import IndicatorKind
from app.enrichment import dispatch
from app.enrichment.dispatch import egress_policy, egress_refusal, enrich_indicator
from app.tools.enrich import EnrichTool

asyncio = pytest.mark.asyncio


class _RecordingRegistry:
    """Stands in for the provider registry: records every value it was asked about."""

    def __init__(self) -> None:
        self.asked: list[tuple[str, IndicatorKind]] = []
        self._value = ""

    def instances_for_indicator(self, kind: IndicatorKind, cfg: Any, secrets: Any) -> list[Any]:
        self.asked.append((self._value, kind))
        return []


async def _dispatch(value: str, kind: IndicatorKind, **policy: Any) -> tuple[list[Any], _RecordingRegistry]:
    registry = _RecordingRegistry()
    registry._value = value
    out = await enrich_indicator(
        value, kind, EnrichmentConfig(), Secrets(_env_file=None), None,  # type: ignore[call-arg]
        registry=registry, **policy,
    )
    return out, registry


@asyncio
@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("10.2.10.12", IndicatorKind.IP),          # RFC 1918
        ("127.0.0.1", IndicatorKind.IP),           # loopback
        ("169.254.10.1", IndicatorKind.IP),        # link-local
        ("100.64.0.1", IndicatorKind.IP),          # CGNAT shared space
        ("mustafar", IndicatorKind.DOMAIN),        # single-label host
        ("dc01.corp", IndicatorKind.DOMAIN),       # private-use TLD
        ("printer.local", IndicatorKind.DOMAIN),   # mDNS
        ("ecp-elasticsearch.internal", IndicatorKind.DOMAIN),
        ("http://intranet.lan/login", IndicatorKind.URL),
        ("http://10.0.0.5/admin", IndicatorKind.URL),
        ("alice@corp.com", IndicatorKind.EMAIL),   # e-mail: off unless allowed
    ],
)
async def test_internal_and_personal_values_never_reach_a_provider(value: str, kind: IndicatorKind) -> None:
    out, registry = await _dispatch(value, kind)
    assert out == []
    assert registry.asked == [], f"{value!r} reached provider selection"


@asyncio
@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("8.8.8.8", IndicatorKind.IP),
        ("evil-domain.net", IndicatorKind.DOMAIN),
        ("https://evil-domain.net/payload", IndicatorKind.URL),
        ("44d88612fea8a8f36de82e1278abb02f", IndicatorKind.FILE_HASH),
    ],
)
async def test_public_indicators_still_reach_provider_selection(value: str, kind: IndicatorKind) -> None:
    _out, registry = await _dispatch(value, kind)
    assert registry.asked == [(value, kind)]


@asyncio
async def test_operator_internal_domains_are_refused_with_their_subdomains() -> None:
    for value in ("acme-corp.com", "vpn.acme-corp.com"):
        _out, registry = await _dispatch(value, IndicatorKind.DOMAIN, internal_domains=("acme-corp.com",))
        assert registry.asked == [], value
    # A look-alike that only ends with the same letters is not the operator's domain.
    _out, registry = await _dispatch("notacme-corp.com", IndicatorKind.DOMAIN, internal_domains=("acme-corp.com",))
    assert registry.asked == [("notacme-corp.com", IndicatorKind.DOMAIN)]


@asyncio
async def test_email_is_sent_only_when_the_operator_allows_it() -> None:
    _out, registry = await _dispatch("phish@evil-domain.net", IndicatorKind.EMAIL, allow_email=True)
    assert registry.asked == [("phish@evil-domain.net", IndicatorKind.EMAIL)]
    # Even when allowed, an address on an internal domain stays inside.
    _out, registry = await _dispatch(
        "alice@acme-corp.com", IndicatorKind.EMAIL, allow_email=True, internal_domains=("acme-corp.com",),
    )
    assert registry.asked == []


def test_refusal_reasons_never_echo_the_value() -> None:
    reason = egress_refusal("secret-host.corp", IndicatorKind.DOMAIN)
    assert reason and "secret-host" not in reason


def test_egress_policy_reads_the_operator_settings() -> None:
    prefs = Preferences(chat_agent=ChatAgentConfig(internal_domains=["acme-corp.com"], allow_email_lookup=True))
    assert egress_policy(prefs) == {"internal_domains": ("acme-corp.com",), "allow_email": True}
    # Safe defaults: no extra internal domains, no e-mail lookups.
    assert egress_policy(Preferences()) == {"internal_domains": (), "allow_email": False}
    assert egress_policy(None) == {"internal_domains": (), "allow_email": False}


@asyncio
async def test_case_threat_context_path_honours_the_operator_internal_domains(monkeypatch) -> None:
    """``EnrichTool.enrich_indicator`` backs the case threat-context panel; it used to
    send a case's domain to providers with no internal-name check."""
    registry = _RecordingRegistry()
    monkeypatch.setattr(dispatch, "get_provider_registry", lambda: registry)
    prefs = Preferences(chat_agent=ChatAgentConfig(internal_domains=["acme-corp.com"]))
    tool = EnrichTool(Secrets(_env_file=None), prefs, Cache())  # type: ignore[call-arg]

    assert await tool.enrich_indicator("files.acme-corp.com", IndicatorKind.DOMAIN) == []
    assert await tool.enrich_indicator("dc01.corp", IndicatorKind.DOMAIN) == []
    assert registry.asked == []
    await tool.enrich_indicator("evil-domain.net", IndicatorKind.DOMAIN)
    assert [kind for _value, kind in registry.asked] == [IndicatorKind.DOMAIN]
