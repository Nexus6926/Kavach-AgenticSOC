"""Reversible PII masking for prompts sent to a model provider.

The LLM gateway (``llm/gateway.py``) is the one place every model call passes through
(#6), so it is the one place masking happens: :meth:`Masker.mask_messages` replaces
personal and internal values in the outbound messages with typed tokens such as
``MASKED_USER_1``, the provider answers in those tokens, and :meth:`Masker.unmask`
(or :class:`UnmaskingStream` for live text) puts the real values back before any
agent code, tool call or stored record sees the answer. A token is consistent within
one call, so the model can still reason that two events share a user or a host.

What is masked:

* e-mail addresses;
* IP addresses that are not globally routable (RFC 1918, loopback, link-local, CGNAT,
  ULA ...) and, when :attr:`MaskingPolicy.mask_public_ips`, public ones too;
* MAC addresses;
* host names under a special-use suffix (``.local``, ``.corp``, ``.internal`` ...) or
  one of the operator's internal domains;
* the values of user and host fields, found by field name in JSON evidence
  (``"user.name": "alice"``), in key=value text (``suser=alice``) and on the cluster's
  entity line (``entity: user = ...``), and then every other occurrence of that value.

What is kept on purpose: public IPs and domains (attacker infrastructure the model
must reason about) unless configured otherwise, file hashes, and generic or
privileged account names (``root``, ``administrator``, ``SYSTEM`` ...) whose meaning
matters to a triage decision.

Pure and dependency-free: no I/O, no logging of values.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

TOKEN_PREFIX = "MASKED_"
# Every token this module emits: MASKED_<KIND>_<n>.
TOKEN_RE = re.compile(r"\bMASKED_(?:EMAIL|IP|PUBIP|MAC|HOST|USER)_\d+\b")

# Special-use / private-use suffixes that never resolve on the public internet
# (kept in step with ``agents/chat_tools/taint.py``).
_SPECIAL_SUFFIXES = (
    "localhost", "local", "internal", "intranet", "lan", "home", "corp", "private",
    "home.arpa", "localdomain",
)

# Generic, service and privileged account names: their meaning matters to triage and
# they identify no person, so they are never masked.
_GENERIC_ACCOUNTS = frozenset({
    "root", "admin", "administrator", "administrators", "system", "nt authority\\system",
    "local service", "network service", "localsystem", "guest", "nobody", "daemon",
    "www-data", "anonymous", "unknown", "n/a", "na", "none", "null", "-", "",
})

_EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}(?![\w-])")
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]\d)")
# A tolerant IPv6 candidate; every match is validated by ``ipaddress``.
_IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_MAC_RE = re.compile(r"(?<![\w:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:-])")
_FQDN_RE = re.compile(r"(?<![\w.@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![\w-])")

# Field names whose VALUE names a person/account or a machine. Matched on the last
# dotted segment (``user.name`` -> ``name`` with a ``user`` parent).
_USER_LEAVES = frozenset({
    "user", "username", "user_name", "account", "account_name", "accountname", "login",
    "src_user", "dst_user", "target_user", "targetusername", "subjectusername", "suser",
    "duser", "full_name", "owner", "actor",
})
_HOST_LEAVES = frozenset({
    "hostname", "host", "computer", "computer_name", "computername", "workstation",
    "workstationname", "shost", "dhost", "device_name", "devicename",
})
_USER_PARENTS = frozenset({"user", "account", "source.user", "destination.user", "related.user"})
_HOST_PARENTS = frozenset({"host", "agent", "observer", "device", "source.host", "destination.host"})

# The value allows JSON escapes (``"ACME\\jdoe"``): Windows accounts carry a backslash.
# The two alternatives never overlap, so matching stays linear.
_JSON_KV_RE = re.compile(r'"(?P<key>[A-Za-z0-9_.@-]{1,128})"\s*:\s*"(?P<val>(?:[^"\\\n]|\\.){1,200})"')
_TEXT_KV_RE = re.compile(
    # A bare ``host=`` is left out: in free text it is usually a URL parameter naming
    # remote (attacker) infrastructure, not one of our assets.
    r"(?<![\w.])(?P<key>suser|duser|shost|dhost|src_user|dst_user|user|username|account|hostname"
    r"|computer|workstation)=(?P<val>[^\s,;\"'|&]{1,200})",
    re.IGNORECASE,
)
_ENTITY_LINE_RE = re.compile(
    r"entity:\s*(?P<kind>user|host)\s*=\s*(?:<<<UNTRUSTED_LOG_DATA>>>[^\n]*\n)?(?P<val>[^\n<]{1,200})"
)


@dataclass(frozen=True)
class MaskingPolicy:
    """What to mask. Built by the gateway from ``Preferences.privacy`` and
    ``chat_agent.internal_domains``."""

    mask_public_ips: bool = False
    internal_domains: tuple[str, ...] = ()


def _kind_for_key(key: str) -> str | None:
    lowered = key.lower()
    parts = lowered.rsplit(".", 1)
    leaf = parts[-1]
    parent = parts[0] if len(parts) == 2 else ""
    if leaf in _USER_LEAVES:
        return "USER"
    if leaf in _HOST_LEAVES:
        return "HOST"
    if leaf in ("name", "id", "email", "domain") and parent in _USER_PARENTS:
        return "USER" if leaf != "domain" else None
    if leaf == "name" and parent in _HOST_PARENTS:
        return "HOST"
    return None


@dataclass
class Masker:
    """One call's reversible mapping between real values and tokens."""

    policy: MaskingPolicy = field(default_factory=MaskingPolicy)
    _by_value: dict[str, str] = field(default_factory=dict)
    _by_token: dict[str, str] = field(default_factory=dict)
    _counts: dict[str, int] = field(default_factory=dict)

    # ------------------------------------------------------------------ #
    # Detection
    # ------------------------------------------------------------------ #
    def _internal_suffixes(self) -> tuple[str, ...]:
        extra = tuple(
            s.strip().lower().lstrip("*.").lstrip(".") for s in self.policy.internal_domains if s and s.strip()
        )
        return _SPECIAL_SUFFIXES + extra

    def _is_internal_name(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        return any(host == s or host.endswith("." + s) for s in self._internal_suffixes())

    def _ip_kind(self, candidate: str) -> str | None:
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            return None
        if ip.is_global:
            return "PUBIP" if self.policy.mask_public_ips else None
        if ip.is_unspecified:
            return None
        return "IP"

    def _collect(self, text: str, found: dict[str, str]) -> None:
        """Add every maskable value in ``text`` to ``found`` (value -> kind)."""
        for m in _EMAIL_RE.finditer(text):
            found.setdefault(m.group(0), "EMAIL")
        for regex in (_IPV4_RE, _IPV6_RE):
            for m in regex.finditer(text):
                kind = self._ip_kind(m.group(0))
                if kind:
                    found.setdefault(m.group(0), kind)
        for m in _MAC_RE.finditer(text):
            found.setdefault(m.group(0), "MAC")
        for m in _FQDN_RE.finditer(text):
            if self._is_internal_name(m.group(0)):
                found.setdefault(m.group(0), "HOST")
        for m in _JSON_KV_RE.finditer(text):
            kind = _kind_for_key(m.group("key"))
            if kind:
                self._add_field_value(m.group("val"), kind, found)
        for m in _TEXT_KV_RE.finditer(text):
            kind = _kind_for_key(m.group("key"))
            if kind:
                self._add_field_value(m.group("val"), kind, found)
        for m in _ENTITY_LINE_RE.finditer(text):
            self._add_field_value(m.group("val"), m.group("kind").upper(), found)

    def _add_field_value(self, raw: str, kind: str, found: dict[str, str]) -> None:
        value = raw.strip()
        if len(value) < 2 or value.lower() in _GENERIC_ACCOUNTS or TOKEN_RE.fullmatch(value):
            return
        # A field that holds an address/e-mail is classified by what it is.
        if _EMAIL_RE.fullmatch(value):
            found.setdefault(value, "EMAIL")
            return
        ip_kind = self._ip_kind(value)
        if ip_kind is not None or _looks_like_ip(value):
            if ip_kind:
                found.setdefault(value, ip_kind)
            return
        found.setdefault(value, kind)
        # DOMAIN\user and user@realm forms: the bare account is masked too.
        for part in re.split(r"[\\/@]", value):
            part = part.strip()
            if part != value and len(part) >= 2 and part.lower() not in _GENERIC_ACCOUNTS and "." not in part:
                found.setdefault(part, kind)

    # ------------------------------------------------------------------ #
    # Masking / unmasking
    # ------------------------------------------------------------------ #
    def _token_for(self, value: str, kind: str) -> str:
        token = self._by_value.get(value)
        if token is None:
            n = self._counts.get(kind, 0) + 1
            self._counts[kind] = n
            token = f"{TOKEN_PREFIX}{kind}_{n}"
            self._by_value[value] = token
            self._by_token[token] = value
        return token

    def mask_texts(self, texts: Iterable[str]) -> list[str]:
        """Mask several texts with ONE mapping (a value gets the same token in all)."""
        texts = list(texts)
        found: dict[str, str] = {}
        for text in texts:
            if text:
                self._collect(text, found)
        if not found:
            return texts
        # Longest first so ``alice.smith`` is replaced before ``alice``.
        values = sorted(found, key=len, reverse=True)
        for value in values:
            self._token_for(value, found[value])
        pattern = re.compile(
            "|".join(rf"(?<![\w.@-]){re.escape(v)}(?![\w-]|\.\w)" for v in values)
        )
        return [pattern.sub(lambda m: self._by_value[m.group(0)], t) if t else t for t in texts]

    def mask_messages(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """A masked copy of chat-style ``messages`` (string ``content`` only; any
        other shape is passed through untouched)."""
        idx = [i for i, m in enumerate(messages) if isinstance(m.get("content"), str)]
        masked = self.mask_texts(messages[i]["content"] for i in idx)
        out = [dict(m) for m in messages]
        for i, text in zip(idx, masked):
            out[i]["content"] = text
        return out

    def unmask(self, text: str) -> str:
        """Put real values back for every token this masker issued."""
        if not text or not self._by_token:
            return text
        return TOKEN_RE.sub(lambda m: self._by_token.get(m.group(0), m.group(0)), text)

    def unmask_value(self, value: Any) -> Any:
        """:meth:`unmask` applied to every string inside a JSON-like value."""
        if isinstance(value, str):
            return self.unmask(value)
        if isinstance(value, list):
            return [self.unmask_value(v) for v in value]
        if isinstance(value, dict):
            return {k: self.unmask_value(v) for k, v in value.items()}
        return value

    @property
    def counts(self) -> dict[str, int]:
        """How many distinct values of each kind were masked (never the values)."""
        return dict(self._counts)


def _looks_like_ip(value: str) -> bool:
    return bool(_IPV4_RE.fullmatch(value) or (":" in value and _IPV6_RE.fullmatch(value)))


# A token may be cut across two streamed deltas: hold back any tail that could still
# grow into one (a prefix of ``MASKED_<KIND>_<digits>``, or a whole token whose number
# may continue).
_PARTIAL_TAIL_RE = re.compile(
    r"M(?:A(?:S(?:K(?:E(?:D(?:_(?:[A-Z]{1,5}(?:_\d*)?)?)?)?)?)?)?)?$"
)


class UnmaskingStream:
    """Wraps a live-text callback so streamed deltas reach it with real values."""

    def __init__(self, masker: Masker, on_text: Callable[[str], Awaitable[None]]) -> None:
        self._masker = masker
        self._on_text = on_text
        self._pending = ""

    async def __call__(self, delta: str) -> None:
        if not delta:
            return
        buffer = self._pending + delta
        tail = _PARTIAL_TAIL_RE.search(buffer)
        cut = tail.start() if tail else len(buffer)
        self._pending = buffer[cut:]
        ready = buffer[:cut]
        if ready:
            await self._on_text(self._masker.unmask(ready))

    async def flush(self) -> None:
        if self._pending:
            text, self._pending = self._pending, ""
            await self._on_text(self._masker.unmask(text))
