"""Item 7: source secrets entered at runtime survive a restart, sealed at rest.

Before, a key typed into the wizard lived only in memory: a restart lost it, the
source silently stopped reading and the Console still said "configured".
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from typing import Any, Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import Secrets
from app.es.fake import InMemoryESClient
from app.llm.providers import MockProvider
from app.secret_box import open_sealed, seal
from app.state import AppState
from app.stores.memory import EsKVStore
from app.stores.source_secrets import SOURCE_SECRETS_KEY, SOURCE_SECRETS_NS, SourceSecretStore
from tests.conftest import mount_moved_routers

# --------------------------------------------------------------------------- #
# The sealing primitive
# --------------------------------------------------------------------------- #


def test_sealed_text_opens_only_with_its_key_and_is_tamper_evident() -> None:
    token = seal("es-api-key-value", "k1")
    assert token.startswith("sb1:") and "es-api-key-value" not in token
    assert open_sealed(token, "k1") == "es-api-key-value"
    assert open_sealed(token, "k2") is None
    body = bytearray(token.encode())
    body[10] = ord("A") if body[10] != ord("A") else ord("B")
    assert open_sealed(body.decode(), "k1") is None
    assert open_sealed("sb1:short", "k1") is None and open_sealed("plain", "k1") is None
    # A fresh salt per message: the same secret never seals to the same text.
    assert seal("same", "k1") != seal("same", "k1")
    with pytest.raises(ValueError):
        seal("x", "")


# --------------------------------------------------------------------------- #
# The store
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_the_store_round_trips_and_keeps_nothing_readable() -> None:
    kv = EsKVStore(InMemoryESClient())
    store = SourceSecretStore(kv, lambda: "master")
    assert await store.save({"elk-1": {"es_api_key": "VnVhQ2ZHY0JD", "empty": ""}}) is True
    row = await kv.get(SOURCE_SECRETS_NS, SOURCE_SECRETS_KEY)
    assert list(row) == ["source_secrets_sealed"]  # one opaque field, no ids as names
    assert "VnVhQ2ZHY0JD" not in json.dumps(row) and "elk-1" not in json.dumps(row)
    assert await store.load() == {"elk-1": {"es_api_key": "VnVhQ2ZHY0JD"}}


@pytest.mark.asyncio
async def test_without_a_key_nothing_is_written() -> None:
    kv = EsKVStore(InMemoryESClient())
    store = SourceSecretStore(kv, lambda: None)
    assert store.available is False
    assert await store.save({"elk-1": {"es_api_key": "k"}}) is False
    assert await kv.get(SOURCE_SECRETS_NS, SOURCE_SECRETS_KEY) is None
    assert await store.load() == {}


@pytest.mark.asyncio
async def test_a_changed_key_reads_empty_and_leaves_the_stored_copy_for_recovery() -> None:
    kv = EsKVStore(InMemoryESClient())
    await SourceSecretStore(kv, lambda: "old").save({"elk-1": {"es_api_key": "k"}})
    assert await SourceSecretStore(kv, lambda: "new").load() == {}
    assert await kv.get(SOURCE_SECRETS_NS, SOURCE_SECRETS_KEY) is not None
    assert await SourceSecretStore(kv, lambda: "old").load() == {"elk-1": {"es_api_key": "k"}}


def test_the_key_comes_from_configured_secrets_only() -> None:
    assert Secrets(_env_file=None).secret_store_key() is None  # type: ignore[call-arg]
    jwt = Secrets(_env_file=None, auth_jwt_secret="j").secret_store_key()  # type: ignore[call-arg]
    mfa = Secrets(_env_file=None, auth_jwt_secret="j", mfa_obfuscation_key="m").secret_store_key()  # type: ignore[call-arg]
    assert jwt and mfa and jwt != mfa and "j" != jwt and "m" != mfa


# --------------------------------------------------------------------------- #
# End to end: set a key, restart, the key is back
# --------------------------------------------------------------------------- #


@contextmanager
def _app(es: InMemoryESClient, **secret_overrides: Any) -> Iterator[TestClient]:
    from app.api.routes import router

    secrets = Secrets(  # type: ignore[call-arg]
        _env_file=None, es_store_enabled=False, redis_url="",
        anthropic_api_key=None, openai_api_key=None, **secret_overrides,
    )
    mock = MockProvider()

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        state = AppState.create(secrets=secrets, es=es, provider_overrides={"mock": mock})
        await state.startup(start_poller=False)
        app.state.tlsoc = state
        yield
        await state.shutdown()

    api = FastAPI(lifespan=lifespan)
    api.include_router(router)
    mount_moved_routers(api)
    with TestClient(api) as client:
        yield client


_SOURCE = {"id": "elk-1", "source_type": "webhook", "config": {"auth_mode": "bearer"}}


def _row(client: TestClient) -> dict[str, Any]:
    return next(s for s in client.get("/api/sources").json()["sources"] if s["id"] == "elk-1")


def test_a_key_entered_in_the_console_survives_a_restart() -> None:
    es = InMemoryESClient()  # the state store outlives the "process"
    with _app(es, auth_jwt_secret="stable-secret") as c:
        assert c.post("/api/sources", json=_SOURCE).status_code == 200
        r = c.post("/api/sources/elk-1/secrets", json={"token": "t0ken"})
        assert r.status_code == 200 and r.json()["persisted"] is True
        assert _row(c)["secrets_persisted"] is True
    with _app(es, auth_jwt_secret="stable-secret") as c:  # restart
        row = _row(c)
        assert row["configured_secrets"] == ["token"] and row["missing_secrets"] == []
        # The restored key works: the bearer receiver accepts exactly that token.
        ok = c.post("/api/ingest/elk-1", json=[{"message": "x"}], headers={"Authorization": "Bearer t0ken"})
        assert ok.status_code == 200


def test_without_a_key_the_console_is_told_and_a_restart_shows_it_missing() -> None:
    es = InMemoryESClient()
    with _app(es) as c:
        assert c.post("/api/sources", json=_SOURCE).status_code == 200
        r = c.post("/api/sources/elk-1/secrets", json={"token": "t0ken"})
        assert r.status_code == 200 and r.json()["persisted"] is False
        assert _row(c)["secrets_persisted"] is False
    with _app(es) as c:  # restart: the key is gone and the Console says so
        row = _row(c)
        assert row["configured_secrets"] == [] and row["missing_secrets"] == ["token"]


def test_clearing_and_deleting_remove_the_sealed_copy() -> None:
    es = InMemoryESClient()
    with _app(es, auth_jwt_secret="stable-secret") as c:
        c.post("/api/sources", json=_SOURCE)
        c.post("/api/sources/elk-1/secrets", json={"token": "t0ken"})
        assert c.post("/api/sources/elk-1/secrets", json={"token": None}).json()["persisted"] is True
    with _app(es, auth_jwt_secret="stable-secret") as c:
        assert _row(c)["configured_secrets"] == []
        c.post("/api/sources/elk-1/secrets", json={"token": "again"})
        assert c.delete("/api/sources/elk-1").status_code == 200
    kv = EsKVStore(es)

    async def stored() -> dict[str, Any]:
        return await SourceSecretStore(kv, lambda: Secrets(  # type: ignore[call-arg]
            _env_file=None, auth_jwt_secret="stable-secret").secret_store_key()).load()

    import asyncio

    assert asyncio.run(stored()) == {}
