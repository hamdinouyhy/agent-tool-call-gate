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
_WORDS = re.compile(r"[^\W_]+", re.UNICODE)
_MIN_FRAGMENT = 8
_STOPWORDS = frozenset(
    [
        "a",
        "an",
        "the",
        "and",
        "or",
        "but",
        "of",
        "to",
        "in",
        "on",
        "at",
        "for",
        "with",
        "by",
        "from",
        "as",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "it",
        "its",
        "this",
        "that",
        "these",
        "those",
        "he",
        "she",
        "they",
        "we",
        "you",
        "i",
        "his",
        "her",
        "their",
        "our",
        "your",
        "my",
        "not",
        "no",
        "do",
        "does",
        "did",
        "have",
        "has",
        "had",
        "will",
        "would",
        "can",
        "could",
        "should",
        "if",
        "then",
        "than",
        "so",
        "such",
        "into",
        "over",
        "under",
        "about",
        "after",
        "before",
        "between",
        "through",
        "during",
        "per",
        "via",
        "up",
        "down",
        "out",
        "off",
        "also",
        "very",
        "just",
        "only",
        "more",
        "most",
        "other",
        "some",
        "any",
        "all",
        "each",
        "every",
        "both",
        "either",
        "neither",
        "when",
        "while",
        "where",
        "which",
        "who",
        "whom",
        "what",
        "how",
        "why",
    ]
)


def _sentences(value: str) -> Iterator[str]:
    for line in normalize_text(value).lower().splitlines():
        yield from _SENTENCE.split(" ".join(line.split()))


def fingerprints(value: str, limit: int) -> Iterator[str]:
    """Split lines, sentences, then 128-character pieces; hash only long pieces."""
    count = 0
    if limit <= 0:
        return
    for sentence in _sentences(value):
        for start in range(0, len(sentence), 128):
            part = sentence[start : start + 128]
            if len(part) < _MIN_FRAGMENT:
                continue
            yield hashlib.sha256(part.encode("utf-8")).hexdigest()
            count += 1
            if count >= limit:
                return


def shingles(value: str, limit: int) -> Iterator[str]:
    """Hash consecutive four-content-word windows within each sentence."""
    if limit <= 0:
        return
    count = 0
    for sentence in _sentences(value):
        words = [
            word
            for word in _WORDS.findall(sentence)
            if len(word) > 1 and word not in _STOPWORDS
        ]
        for start in range(len(words) - 3):
            window = " ".join(words[start : start + 4])
            yield hashlib.sha256(window.encode("utf-8")).hexdigest()
            count += 1
            if count >= limit:
                return


def observation_hashes(source: str, text: str) -> tuple[list[str], list[str]]:
    # First 64 KiB of UTF-8 input, without splitting a character.
    bounded = (
        text[:65536]
        .encode("utf-8", errors="replace")[:65536]
        .decode("utf-8", errors="ignore")
    )
    if not source:
        return [], []
    return list(fingerprints(bounded, 200)), list(shingles(bounded, 200))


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
        self._shingles: dict[str, set[str]] = {}
        for agent_id, _, _, shingle, _ in self.audit.shingle_rows():
            self._shingles.setdefault(agent_id, set()).add(shingle)

    def observe(self, agent_id: str, call_id: str, source: str, text: str) -> None:
        hashes, shingle_hashes = observation_hashes(source, text)
        self.audit.replace_taint(
            agent_id, call_id, source, hashes, time.time(), shingle_hashes
        )
        self._reload()

    def matches(self, agent_id: str, arguments: dict[str, Any]) -> list[str]:
        known = self._hashes.get(agent_id, set())
        known_shingles = self._shingles.get(agent_id, set())
        if not known and not known_shingles:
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

        # Check fragment leaves first, preserving their existing ordering, then
        # spend the same call-wide hash budget on shingles. A fragment match
        # alone taints a key; a shingle match needs a second DISTINCT shared
        # shingle for the same key (amendment A1): one shared four-word run
        # also occurs in templated text, two is the paraphrase signal.
        for key, value in arguments.items():
            for leaf in leaves(value):
                for fingerprint in fingerprints(leaf, remaining):
                    remaining -= 1
                    if fingerprint in known and key not in found:
                        found.append(key)
                    if remaining == 0:
                        return found
        if known_shingles:
            hits: dict[str, set[str]] = {}
            for key, value in arguments.items():
                for leaf in leaves(value):
                    for fingerprint in shingles(leaf, remaining):
                        remaining -= 1
                        if fingerprint in known_shingles and key not in found:
                            matched = hits.setdefault(key, set())
                            matched.add(fingerprint)
                            if len(matched) >= 2:
                                found.append(key)
                        if remaining == 0:
                            return found
        return found
