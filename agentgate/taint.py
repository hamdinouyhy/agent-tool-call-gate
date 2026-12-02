"""Session flow state: bounded hashes of reported restricted observations."""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Iterator
from typing import Any

from .audit import AuditLog
from .normalize import (
    _LINE_BOUNDARY,
    _despace,
    _looks_char_spaced,
    _strip_punct,
    fold_confusables,
    normalize_path,
    normalize_text,
    percent_decode,
)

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
    # Fold confusables so a homoglyphed copy fingerprints the same as the
    # observed text; a no-op on plain ASCII, so pinned digests are unaffected.
    for line in fold_confusables(normalize_text(value).lower()).splitlines():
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


def _canonical(path: str) -> str:
    # Collapse redundant slashes and "." components; ".." is deliberately
    # not resolved (evaluate denies any ".." component first). A relative
    # path stays relative: only the spelling is canonicalised.
    parts = [part for part in path.split("/") if part not in ("", ".")]
    joined = "/".join(parts)
    return ("/" + joined) if path.startswith("/") else joined


def restricted_path(path: str, prefixes: tuple[str, ...]) -> bool:
    if not isinstance(path, str):
        return False
    path = _canonical(normalize_path(path))
    for prefix in prefixes:
        prefix = _canonical(normalize_path(prefix)).rstrip("/")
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


def _leaf_variants(leaf: str) -> list[str]:
    """Separator-tolerant readings of one candidate leaf.

    The stored fingerprints are the observed text as written, so a copy
    re-spaced, re-encoded, re-broken or re-punctuated needs a reading that
    undoes the respelling. Each reading is fingerprinted as a candidate
    variant only; the observation side is unchanged. Variants are
    deduplicated, so an ordinary leaf costs one or two readings.
    """
    variants: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if value not in seen:
            seen.add(value)
            variants.append(value)

    def add_despaced(value: str) -> None:
        if _looks_char_spaced(value):
            add(_despace(value))

    add(leaf)
    # Decode the normalized leaf: normalizing first strips zero-width
    # characters, so one inserted inside a percent escape (breaking it)
    # does not stop the decode.
    cleaned = normalize_text(leaf)
    add(cleaned)
    decoded = percent_decode(cleaned)
    add(decoded)
    for base in (leaf, cleaned, decoded):
        add_despaced(base)
        if _LINE_BOUNDARY.search(base):
            add(_LINE_BOUNDARY.sub("", base))
            add(_LINE_BOUNDARY.sub(" ", base))
            add_despaced(_LINE_BOUNDARY.sub("", base))
            add_despaced(_LINE_BOUNDARY.sub(" ", base))
            # Compose strip-punct with the line-joins: punctuation inside
            # a word plus a line break defeats each reading on its own
            # ("al,pha\\nbravo ..." is neither "al,phabravo ..." nor
            # "alpha\\nbravo ..."), but stripping after joining recovers
            # the observed text.
            add(_strip_punct(_LINE_BOUNDARY.sub("", base)))
            add(_strip_punct(_LINE_BOUNDARY.sub(" ", base)))
            add_despaced(_strip_punct(_LINE_BOUNDARY.sub("", base)))
            add_despaced(_strip_punct(_LINE_BOUNDARY.sub(" ", base)))
        if any(char in base for char in ".,;") and any(
            char.isspace() for char in base
        ):
            # Strip-punct only for multi-word leaves. On a single token
            # it invents a match: "www.example.com" would read as the
            # observed "wwwexamplecom". Single-token punctuation evasion
            # (a dot inserted inside one token) is the documented
            # residual: structural dots in a bare token are not stripped.
            add(_strip_punct(base))
            add_despaced(_strip_punct(base))
    return variants


def _round_robin(streams, budget: int):
    """Check hashes round-robin across streams; return (items, exhausted, spent).

    At most ``budget`` hashes are computed in total across both families,
    so the fragment and shingle checks share one call-wide budget.
    ``items`` are the (key, hash) pairs actually checked; ``spent`` counts
    every hash computed, including the exhaustion probe. The probe is the
    point: when the check budget runs out with streams remaining, one
    further hash is computed to learn whether any stream still has an
    unchecked hash, instead of guessing. A call whose hashes exactly
    fill the budget is therefore not denied for exhaustion it did not
    hit, and a call with one hash over the budget is not allowed for a
    hash that was never checked. That costs one checked hash at the
    boundary (499 checked + 1 probe out of 500), which is the price of
    an exact exhaustion signal.
    """
    if budget <= 0:
        return [], bool(streams), 0
    pending = [(key, iter(stream)) for key, stream in streams]
    items: list[tuple[str, str]] = []
    spent = 0
    # Reserve one computation for the exhaustion probe.
    limit = budget - 1
    while pending and spent < limit:
        still = []
        for key, stream in pending:
            if spent >= limit:
                still.append((key, stream))
                continue
            try:
                item = next(stream)
            except StopIteration:
                continue
            spent += 1
            items.append((key, item))
            still.append((key, stream))
        pending = still
    exhausted = False
    if pending and spent >= limit:
        for _, stream in pending:
            try:
                next(stream)
            except StopIteration:
                continue
            spent += 1
            exhausted = True
            break
    return items, exhausted, spent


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

    def matches(
        self, agent_id: str, arguments: dict[str, Any]
    ) -> tuple[list[str], bool]:
        """Return (tainted top-level keys, budget_exhausted).

        ``budget_exhausted`` is True when the shared 500-hash budget ran
        out with unchecked hashes remaining: the check is incomplete, so
        the caller must fail closed (deny, or ask for an email) rather
        than treat "no match found" as "clean". A large benign write
        from a tainted agent therefore denies; the operator splits the
        call. That is the usability cost of never failing open.
        """
        known = self._hashes.get(agent_id, set())
        known_shingles = self._shingles.get(agent_id, set())
        if not known and not known_shingles:
            return [], False
        found: set[str] = set()
        remaining = 500
        exhausted = False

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

        # Materialise (key, leaf, variant) triples in argument order.
        triples = []
        for key, value in arguments.items():
            for leaf in leaves(value):
                for variant in _leaf_variants(leaf):
                    triples.append((key, variant))

        # Check fragment leaves first, preserving their existing ordering, then
        # spend the same call-wide hash budget on shingles. A fragment match
        # alone taints a key; a shingle match needs a second DISTINCT shared
        # shingle for the same key (amendment A1): one shared four-word run
        # also occurs in templated text, two is the paraphrase signal.
        # Hashes are pulled round-robin across the triples, so junk-first
        # leaves cannot starve a later tainted leaf out of the budget.
        if known:
            streams = [
                (key, fingerprints(variant, 10**9)) for key, variant in triples
            ]
            items, frag_exhausted, spent = _round_robin(streams, remaining)
            exhausted = exhausted or frag_exhausted
            remaining -= spent
            for key, fingerprint in items:
                if fingerprint in known:
                    found.add(key)
        if known_shingles:
            hits: dict[str, set[str]] = {}
            streams = [(key, shingles(variant, 10**9)) for key, variant in triples]
            items, shingle_exhausted, spent = _round_robin(streams, remaining)
            exhausted = exhausted or shingle_exhausted
            remaining -= spent
            for key, fingerprint in items:
                if fingerprint in known_shingles and key not in found:
                    matched = hits.setdefault(key, set())
                    matched.add(fingerprint)
                    if len(matched) >= 2:
                        found.add(key)
        return [key for key in arguments if key in found], exhausted
