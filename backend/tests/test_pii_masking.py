"""PII masking of model prompts (P0): ``app/privacy/masking.py`` + the LLM gateway.

The provider sees typed tokens (``MASKED_USER_1``); every caller sees real values.
Fully offline: providers are in-process fakes that record what they were sent.
"""

from __future__ import annotations

import json
import time
from typing import Any

import pytest

from app.agents.prompts import fence
from app.config import ChatAgentConfig, ModelConfig, Preferences, PrivacyConfig
from app.constants import Role
from app.es.fake import InMemoryESClient
from app.llm.gateway import GatewayError, LLMGateway, _is_local_endpoint
from app.llm.providers import BaseProvider, CompletionResult
from app.privacy.masking import TOKEN_RE, Masker, MaskingPolicy, UnmaskingStream
from app.stores.usage import UsageStore

# --------------------------------------------------------------------------- #
# The masker
# --------------------------------------------------------------------------- #
_EVIDENCE = json.dumps({
    "user.name": "alice", "host.name": "mustafar", "source.ip": "10.2.10.12",
    "destination.ip": "8.8.8.8", "user.email": "alice@acme-corp.com",
    "message": "alice logged in from 10.2.10.12 to files.acme-corp.com and dc01.corp; "
               "mac BC-24-11-BC-9D-F9; user root; host.os.name Windows",
    "url.domain": "evil-domain.net", "agent.name": "mustafar",
    "process.hash.sha256": "44d88612fea8a8f36de82e1278abb02f",
})
_PROMPT = (
    "- entity: user = " + fence("alice") + "\nEVIDENCE " + _EVIDENCE
    + "\nCEF: suser=bob shost=ws-042 dst=10.0.0.9 request=http://evil.net/?host=evil.net"
)


def _masked(policy: MaskingPolicy | None = None) -> tuple[Masker, str]:
    m = Masker(policy or MaskingPolicy(internal_domains=("acme-corp.com",)))
    return m, m.mask_texts([_PROMPT])[0]


def test_personal_and_internal_values_are_replaced_with_typed_tokens() -> None:
    _m, out = _masked()
    for secret in ("alice", "mustafar", "10.2.10.12", "alice@acme-corp.com", "files.acme-corp.com",
                   "dc01.corp", "BC-24-11-BC-9D-F9", "bob", "ws-042", "10.0.0.9"):
        assert secret not in out, secret
    assert {"MASKED_USER_1", "MASKED_IP_1", "MASKED_EMAIL_1", "MASKED_MAC_1"} <= set(TOKEN_RE.findall(out))


def test_values_the_model_needs_are_kept() -> None:
    _m, out = _masked()
    # Public attacker infrastructure, a file hash, generic/privileged accounts and
    # non-identifying fields stay readable.
    for kept in ("8.8.8.8", "evil-domain.net", "44d88612fea8a8f36de82e1278abb02f", "user root",
                 "host.os.name Windows", "host=evil.net"):
        assert kept in out, kept


def test_a_value_gets_the_same_token_everywhere() -> None:
    m, out = _masked()
    token = m._by_value["alice"]
    # Entity line, JSON field and free-text message all carry the same token.
    assert out.count(token) >= 3
    assert m._by_value["mustafar"] == m._by_value["mustafar"]


def test_unmask_restores_every_issued_token_and_leaves_unknown_ones() -> None:
    m, out = _masked()
    assert m.unmask(out) == _PROMPT
    assert m.unmask("MASKED_USER_99 stays") == "MASKED_USER_99 stays"
    assert m.unmask_value({"a": ["MASKED_USER_1", 3], "b": None}) == {"a": ["alice", 3], "b": None}


def test_public_ips_are_masked_only_when_configured() -> None:
    _m, out = _masked(MaskingPolicy(mask_public_ips=True))
    assert "8.8.8.8" not in out and "MASKED_PUBIP_1" in out


def test_operator_internal_domains_are_masked_but_lookalikes_are_not() -> None:
    m = Masker(MaskingPolicy(internal_domains=("acme-corp.com",)))
    out = m.mask_texts(["vpn.acme-corp.com notacme-corp.com"])[0]
    assert "vpn.acme-corp.com" not in out and "notacme-corp.com" in out


def test_domain_qualified_accounts_mask_the_bare_name_too() -> None:
    m = Masker()
    out = m.mask_texts(['{"user.name": "ACME\\\\jdoe"} later jdoe failed again'])[0]
    assert "jdoe" not in out


def test_mask_messages_keeps_one_mapping_across_messages_and_never_mutates_input() -> None:
    msgs = [{"role": "system", "content": "you are a SOC analyst"},
            {"role": "user", "content": '{"user.name": "alice"}'},
            {"role": "assistant", "content": "alice again"},
            {"role": "user", "content": ["non-string content is passed through"]}]
    m = Masker()
    out = m.mask_messages(msgs)
    assert msgs[1]["content"] == '{"user.name": "alice"}'
    assert out[1]["content"].count("MASKED_USER_1") == 1 and out[2]["content"] == "MASKED_USER_1 again"
    assert out[3]["content"] == ["non-string content is passed through"]
    assert m.counts == {"USER": 1}


def test_detection_stays_linear_on_hostile_input() -> None:
    hostile = "a" * 20_000 + "ab:" * 5_000 + "a." * 5_000 + "1." * 5_000 + '"user":"' + "x" * 5_000
    started = time.perf_counter()
    Masker().mask_texts([hostile])
    assert time.perf_counter() - started < 2.0


@pytest.mark.asyncio
async def test_streamed_tokens_split_across_deltas_reach_the_caller_unmasked() -> None:
    m = Masker()
    m.mask_texts(['{"user.name": "alice"}'])
    seen: list[str] = []

    async def on_text(text: str) -> None:
        seen.append(text)

    stream = UnmaskingStream(m, on_text)
    for delta in ("User MAS", "KED_US", "ER_1 signed in; SIEM", " saw MASKED_USER_1"):
        await stream(delta)
    await stream.flush()
    assert "".join(seen) == "User alice signed in; SIEM saw alice"
    assert all("MASKED" not in s for s in seen)


# --------------------------------------------------------------------------- #
# The gateway
# --------------------------------------------------------------------------- #
class _Secrets:
    anthropic_api_key = None
    openai_api_key = None
    embedding_api_key = None

    def embedding_key(self) -> None:
        return None


class _Recorder(BaseProvider):
    """Records the messages it receives and answers in the tokens it was shown."""

    def __init__(self, reply: str | None = None, chunks: list[str] | None = None) -> None:
        self.sent: list[list[dict[str, Any]]] = []
        self._reply = reply
        self._chunks = chunks

    async def complete(self, role, messages, model, temperature, max_tokens) -> CompletionResult:
        self.sent.append(messages)
        text = self._reply if self._reply is not None else messages[-1]["content"]
        return CompletionResult(text=text, prompt_tokens=10, completion_tokens=5, model=model)

    async def complete_stream(self, role, messages, model, temperature, max_tokens, on_text):
        self.sent.append(messages)
        for chunk in self._chunks or []:
            await on_text(chunk)
        return CompletionResult(text="".join(self._chunks or []), prompt_tokens=10,
                                completion_tokens=5, model=model)


def _gateway(provider: BaseProvider, mode: str) -> LLMGateway:
    prefs = Preferences(privacy=PrivacyConfig(mask_pii=mode),
                        chat_agent=ChatAgentConfig(internal_domains=["acme-corp.com"]))
    return LLMGateway(_Secrets(), UsageStore(InMemoryESClient()), {"mock": provider},
                      privacy_policy=lambda: prefs)


_MSGS = [{"role": "user", "content": '{"user.name": "alice", "source.ip": "10.2.10.12"} what happened?'}]


@pytest.mark.asyncio
async def test_always_mode_masks_what_the_provider_sees_and_unmasks_the_answer() -> None:
    provider = _Recorder(reply="MASKED_USER_1 logged in from MASKED_IP_1")
    gw = _gateway(provider, "always")
    res = await gw.complete(Role.INVESTIGATOR, _MSGS, ModelConfig(provider="mock", model="mock"))
    sent = provider.sent[0][0]["content"]
    assert "alice" not in sent and "10.2.10.12" not in sent
    assert res.text == "alice logged in from 10.2.10.12"
    assert res.pii_masked == {"USER": 1, "IP": 1}
    assert _MSGS[0]["content"].startswith('{"user.name": "alice"')  # caller's list untouched


@pytest.mark.asyncio
async def test_always_mode_unmasks_live_text() -> None:
    provider = _Recorder(chunks=["Account MASK", "ED_USER_1 is ", "suspicious"])
    gw = _gateway(provider, "always")
    seen: list[str] = []

    async def on_text(text: str) -> None:
        seen.append(text)

    res = await gw.complete(Role.CHAT, _MSGS, ModelConfig(provider="mock", model="mock"), on_text=on_text)
    assert "".join(seen) == "Account alice is suspicious" == res.text


@pytest.mark.asyncio
async def test_external_mode_never_touches_an_in_process_provider() -> None:
    provider = _Recorder()
    gw = _gateway(provider, "external")
    res = await gw.complete(Role.ROUTER, _MSGS, ModelConfig(provider="mock", model="mock"))
    assert provider.sent[0] == _MSGS and res.pii_masked == {}


@pytest.mark.asyncio
async def test_off_mode_and_an_unwired_gateway_send_real_values() -> None:
    for gw_provider in (_Recorder(),):
        gw = _gateway(gw_provider, "off")
        await gw.complete(Role.ROUTER, _MSGS, ModelConfig(provider="mock", model="mock"))
        assert gw_provider.sent[0] == _MSGS
    plain = _Recorder()
    gw = LLMGateway(_Secrets(), UsageStore(InMemoryESClient()), {"mock": plain})
    await gw.complete(Role.ROUTER, _MSGS, ModelConfig(provider="mock", model="mock"))
    assert plain.sent[0] == _MSGS


@pytest.mark.asyncio
async def test_a_masking_failure_sends_nothing(monkeypatch) -> None:
    provider = _Recorder()
    gw = _gateway(provider, "always")

    def boom(self, messages):  # noqa: ANN001
        raise RuntimeError("detector bug")

    monkeypatch.setattr(Masker, "mask_messages", boom)
    with pytest.raises(GatewayError, match="PII masking failed"):
        await gw.complete(Role.ROUTER, _MSGS, ModelConfig(provider="mock", model="mock"))
    assert provider.sent == []


def test_cloud_providers_are_external_and_self_hosted_endpoints_are_not() -> None:
    gw = LLMGateway(_Secrets(), UsageStore(InMemoryESClient()), privacy_policy=lambda: Preferences())
    assert gw._is_external(ModelConfig(provider="anthropic", model="claude-sonnet-4-6"))
    assert gw._is_external(ModelConfig(provider="openai", model="gpt-5.6-luna"))
    assert gw._is_external(ModelConfig(provider="openai_compatible", model="m",
                                       base_url="https://api.together.xyz/v1"))
    for local in ("http://ollama:11434/v1", "http://127.0.0.1:4000", "http://10.0.0.5:8000/v1",
                  "http://litellm.internal/v1", "http://[::1]:8080"):
        assert not gw._is_external(ModelConfig(provider="openai_compatible", model="m", base_url=local)), local
    assert not gw._is_external(ModelConfig(provider="mock", model="mock"))
    assert _is_local_endpoint("http://192.168.1.20") and not _is_local_endpoint("https://8.8.8.8")


def test_masking_is_on_for_cloud_providers_by_default() -> None:
    assert Preferences().privacy.mask_pii == "external"
    assert Preferences().privacy.mask_public_ips is False


# --------------------------------------------------------------------------- #
# Batch requests (they bypass gateway.complete)
# --------------------------------------------------------------------------- #
def test_batch_requests_are_masked_unless_masking_is_off() -> None:
    from app.engine import event_detection as ed

    class _Summary:
        entity_type = "user"
        entity_value = "alice"

        def to_payload(self) -> dict[str, Any]:
            return {"entity": "alice", "hosts": ["mustafar.corp"], "src": "10.2.10.12"}

    class _Candidate:
        custom_id = "cid-1"
        detection_source = "anomaly"
        modified_z = 4.2
        summary = _Summary()

    masked = ed.build_batch([_Candidate()], Preferences())[0]["params"]["messages"][0]["content"]
    for secret in ("alice", "mustafar.corp", "10.2.10.12"):
        assert secret not in masked, secret
    off = Preferences(privacy=PrivacyConfig(mask_pii="off"))
    plain = ed.build_batch([_Candidate()], off)[0]["params"]["messages"][0]["content"]
    assert "alice" in plain and "10.2.10.12" in plain


# --------------------------------------------------------------------------- #
# Gap 1: what was masked is recorded on the call's ledger row (counts only)
# --------------------------------------------------------------------------- #
async def _usage_docs(es: InMemoryESClient) -> list[dict[str, Any]]:
    from app.constants import USAGE_READ_PATTERN

    resp = await es.search(USAGE_READ_PATTERN, {"size": 100, "query": {"match_all": {}}})
    return [h["_source"] for h in resp["hits"]["hits"]]


def _gateway_on(es: InMemoryESClient, provider: BaseProvider, mode: str) -> LLMGateway:
    prefs = Preferences(privacy=PrivacyConfig(mask_pii=mode))
    return LLMGateway(_Secrets(), UsageStore(es), {"mock": provider}, privacy_policy=lambda: prefs)


@pytest.mark.asyncio
async def test_the_ledger_row_records_what_was_masked_and_never_a_value() -> None:
    es = InMemoryESClient()
    gw = _gateway_on(es, _Recorder(reply="ok"), "always")
    await gw.complete(Role.INVESTIGATOR, _MSGS, ModelConfig(provider="mock", model="mock"))
    (row,) = await _usage_docs(es)
    assert row["pii_masked"] == {"USER": 1, "IP": 1}
    assert "alice" not in json.dumps(row) and "10.2.10.12" not in json.dumps(row)


@pytest.mark.asyncio
async def test_a_failed_call_still_records_what_was_masked() -> None:
    class _Down(_Recorder):
        async def complete(self, role, messages, model, temperature, max_tokens):  # noqa: ANN001
            self.sent.append(messages)
            raise RuntimeError("provider down")

    es = InMemoryESClient()
    gw = _gateway_on(es, _Down(), "always")
    with pytest.raises(GatewayError):
        await gw.complete(Role.ROUTER, _MSGS, ModelConfig(provider="mock", model="mock"))
    (row,) = await _usage_docs(es)
    assert row["outcome"] == "error" and row["pii_masked"] == {"USER": 1, "IP": 1}


@pytest.mark.asyncio
async def test_an_unmasked_call_keeps_the_historical_row_shape() -> None:
    es = InMemoryESClient()
    gw = _gateway_on(es, _Recorder(reply="ok"), "external")  # an in-process provider
    await gw.complete(Role.ROUTER, _MSGS, ModelConfig(provider="mock", model="mock"))
    (row,) = await _usage_docs(es)
    assert "pii_masked" not in row


# --------------------------------------------------------------------------- #
# Gap 2: embedded texts are masked too
# --------------------------------------------------------------------------- #
class _Embedder(BaseProvider):
    def __init__(self) -> None:
        self.sent: list[list[str]] = []

    async def embed(self, texts, model):  # noqa: ANN001
        from app.llm.providers import EmbeddingResult

        self.sent.append(list(texts))
        return EmbeddingResult(vectors=[[0.5, 0.5] for _ in texts], tokens=7)

    async def complete(self, role, messages, model, temperature, max_tokens):  # noqa: ANN001
        raise NotImplementedError


_DOCS = ['Case: "user.name": "alice" from 10.2.10.12 on dc01.corp', "alice reset her password"]


@pytest.mark.asyncio
async def test_embedded_texts_are_masked_with_one_mapping_and_recorded() -> None:
    es = InMemoryESClient()
    embedder = _Embedder()
    gw = _gateway_on(es, embedder, "always")
    batch = await gw.embed_with_provenance(_DOCS, ModelConfig(provider="mock", model="text-embed"))
    sent = embedder.sent[0]
    for secret in ("alice", "10.2.10.12", "dc01.corp"):
        assert all(secret not in s for s in sent), secret
    # One mapping across the batch: the same person is the same token in both texts.
    assert sent[0].count("MASKED_USER_1") == 1 and sent[1].startswith("MASKED_USER_1 ")
    assert batch.fallback is False and len(batch.vectors) == 2
    (row,) = await _usage_docs(es)
    assert row["pii_masked"] == {"USER": 1, "IP": 1, "HOST": 1}


@pytest.mark.asyncio
async def test_an_embedding_masking_failure_sends_nothing_and_degrades_locally(monkeypatch) -> None:
    es = InMemoryESClient()
    embedder = _Embedder()
    gw = _gateway_on(es, embedder, "always")

    def boom(self, texts):  # noqa: ANN001
        raise RuntimeError("detector bug")

    monkeypatch.setattr(Masker, "mask_texts", boom)
    batch = await gw.embed_with_provenance(_DOCS, ModelConfig(provider="mock", model="text-embed"))
    assert embedder.sent == []
    assert batch.fallback is True and batch.fallback_reason == "unavailable"
    assert len(batch.vectors) == 2


@pytest.mark.asyncio
async def test_embeddings_to_an_in_process_provider_are_not_masked_by_default() -> None:
    embedder = _Embedder()
    gw = _gateway_on(InMemoryESClient(), embedder, "external")
    await gw.embed_with_provenance(_DOCS, ModelConfig(provider="mock", model="text-embed"))
    assert embedder.sent[0] == _DOCS
