"""Session flow state: bounded hashes of reported restricted observations."""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Iterator
from typing import Any

from .audit import AuditLog
from .normalize import normalize_path, normalize_text

_SENTENCE = re.compile(r"(?<=[.!?])\s+")


def fingerprints(value: str, limit: int) -> Iterator[str]:
    """Split lines, sentences, then 128-character pieces; hash only long pieces."""
    count = 0
    for line in normalize_text(value).lower().splitlines():
        line = " ".join(line.split())
        for sentence in _SENTENCE.split(line):
            for start in range(0, len(sentence), 128):
                part = sentence[start : start + 128]
                if len(part) < 16:
                    continue
                yield hashlib.sha256(part.encode("utf-8")).hexdigest()
                count += 1
                if count >= limit:
                    return


def restricted_path(path: str, prefixes: tuple[str, ...]) -> bool:
    if not isinstance(path, str):
        return False
    for prefix in prefixes:
        prefix = normalize_path(prefix).rstrip("/")
        if not prefix:
            if path.startswith("/"):
                return True
        elif path == prefix or path.startswith(prefix + "/"):
            return True
    return False


def agent_key(agent_id: str, safe_agent: str) -> str:
    # Preserve ordinary IDs while avoiding both plaintext sensitive IDs and
    # collisions between two differently redacted identities.
    if agent_id == safe_agent and not agent_id.startswith("sha256:"):
        return agent_id
    return "sha256:" + hashlib.sha256(agent_id.encode("utf-8")).hexdigest()


class TaintStore:
    def __init__(self, audit: AuditLog):
        self.audit = audit
        self._reload()

    def _reload(self) -> None:
        self._hashes: dict[str, set[str]] = {}
        for agent_id, _, _, fragment, _ in self.audit.taint_rows():
            self._hashes.setdefault(agent_id, set()).add(fragment)

    def observe(self, agent_id: str, call_id: str, source: str, text: str) -> None:
        # First 64 KiB of UTF-8 input, without splitting a character.
        bounded = (
            text[:65536]
            .encode("utf-8", errors="replace")[:65536]
            .decode("utf-8", errors="ignore")
        )
        hashes = list(fingerprints(bounded, 200)) if source else []
        self.audit.replace_taint(agent_id, call_id, source, hashes, time.time())
        self._reload()

    def matches(self, agent_id: str, arguments: dict[str, Any]) -> list[str]:
        known = self._hashes.get(agent_id)
        if not known:
            return []
        found = []
        remaining = 500

        def leaves(value: Any) -> Iterator[str]:
            if isinstance(value, str):
                yield value
            elif isinstance(value, dict):
                for key, child in value.items():
                    yield key
                    yield from leaves(child)
            elif isinstance(value, list):
                for child in value:
                    yield from leaves(child)

        for key, value in arguments.items():
            for leaf in leaves(value):
                for fragment in fingerprints(leaf, remaining):
                    remaining -= 1
                    if fragment in known and key not in found:
                        found.append(key)
                    if remaining == 0:
                        return found
        return found
