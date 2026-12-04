"""Persisted per-source secrets (source API keys and tokens entered at runtime).

Before this store, a secret entered in the wizard lived only in memory: a restart lost
it, the source silently stopped reading, and the Console still said "configured". Now
the whole ``{source_id: {field: value}}`` map is kept as ONE sealed document in the
shared KV store (namespace ``source_secrets``, no new index or table), encrypted and
authenticated with :mod:`app.secret_box` under a key derived from the environment
(``Secrets.secret_store_key``), and reloaded at startup.

The stored document has a single opaque field, so no source id or field name ever
becomes a KV field name, and nothing readable is stored. Without a key (no
``MFA_OBFUSCATION_KEY`` and no ``AUTH_JWT_SECRET``) nothing is written and secrets stay
in memory, as before; the sources API then reports them as not persisted. A document
that cannot be opened (the key changed, or the row was altered) is left untouched and
reads as empty, so rotating the key back recovers it.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

from ..secret_box import open_sealed, seal
from .base import KVStore

logger = logging.getLogger("tlsoc.stores.source_secrets")

SOURCE_SECRETS_NS = "source_secrets"
SOURCE_SECRETS_KEY = "all"
_FIELD = "source_secrets_sealed"


class SourceSecretStore:
    def __init__(self, kv: KVStore, key: Callable[[], str | None]) -> None:
        self._kv = kv
        self._key = key

    @property
    def available(self) -> bool:
        """Whether secrets can be persisted (a key is configured)."""
        return bool(self._key())

    async def load(self) -> dict[str, dict[str, str]]:
        """The persisted map, or ``{}`` when there is none, no key, or it cannot be
        opened. Never raises."""
        key = self._key()
        if not key:
            return {}
        try:
            row = await self._kv.get(SOURCE_SECRETS_NS, SOURCE_SECRETS_KEY)
        except Exception as exc:  # noqa: BLE001 — a store glitch must not stop startup
            logger.warning("source secrets could not be read (%s); none restored", type(exc).__name__)
            return {}
        token = (row or {}).get(_FIELD)
        if not token:
            return {}
        plain = open_sealed(str(token), key)
        if plain is None:
            logger.error(
                "stored source secrets could not be opened (the key changed or the data was "
                "altered); they were left in place and must be re-entered or the key restored",
            )
            return {}
        try:
            data = json.loads(plain)
        except ValueError:
            return {}
        return _clean(data)

    async def save(self, secrets_map: dict[str, dict[str, str]]) -> bool:
        """Persist ``secrets_map`` (the whole map). ``False`` when there is no key."""
        key = self._key()
        if not key:
            return False
        payload = json.dumps(_clean(secrets_map), sort_keys=True, separators=(",", ":"))
        await self._kv.put(SOURCE_SECRETS_NS, SOURCE_SECRETS_KEY, {_FIELD: seal(payload, key)})
        return True


def _clean(data: Any) -> dict[str, dict[str, str]]:
    """Only ``{str: {str: non-empty str}}`` survives."""
    out: dict[str, dict[str, str]] = {}
    if not isinstance(data, dict):
        return out
    for source_id, fields in data.items():
        if not isinstance(source_id, str) or not isinstance(fields, dict):
            continue
        kept = {f: v for f, v in fields.items() if isinstance(f, str) and isinstance(v, str) and v}
        if kept:
            out[source_id] = kept
    return out
