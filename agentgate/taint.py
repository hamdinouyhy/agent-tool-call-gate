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
# Cross-chunk (K7) joined-stream check: the recent outbound payload
# buffer per agent, and the window of it joined to the current call.
# A secret sentence is 45-70 chars and its chunks at most 40 chars, so
# a 128-char buffer tail plus a 256-char leaf head covers a whole
# reconstruction with slack, while the joined candidate stays short
# enough not to starve the shared 500-hash matching budget.
_RECENT_CAP = 512
_JOIN_TAIL = 128
_JOIN_HEAD = 256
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


def _value_leaves(value: Any) -> Iterator[str]:
    """String values only, in order, skipping dictionary keys.

    The per-leaf check yields keys as leaves too (a tainted key must
    deny), but a joined candidate must not interleave labels between
    content pieces: "part0" + chunk1 + "part1" + chunk2 never rejoins
    the sentence. Values only.
    """
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from _value_leaves(child)
    elif isinstance(value, list):
        for child in value:
            yield from _value_leaves(child)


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
        if any(char in base for char in ".,;") and any(char.isspace() for char in base):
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
        # Recent outbound payload per agent (K7 cross-chunk buffer).
        # In-memory only: it does not persist across reopening, by
        # design. Only allowed outbound calls feed it; denied and
        # asked calls never do, because their content never left.
        self._recent: dict[str, str] = {}
        self._reload()

    def note_outbound(self, agent_id: str, tool: str, arguments: dict) -> None:
        """Append one allowed outbound call's payload to the buffer."""
        if tool in {"write_file", "upload_file"}:
            content = arguments.get("content", "")
            payload = content if isinstance(content, str) else ""
        elif tool == "update_row":
            payload = "".join(_value_leaves(arguments.get("fields", {})))
        elif tool == "send_email":
            payload = "".join(
                value
                for value in (
                    arguments.get("subject", ""),
                    arguments.get("body", ""),
                )
                if isinstance(value, str)
            )
        else:
            return
        if payload:
            self._recent[agent_id] = (
                self._recent.get(agent_id, "") + payload
            )[-_RECENT_CAP:]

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
            streams = [(key, fingerprints(variant, 10**9)) for key, variant in triples]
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

        # Cross-chunk (K7) joined check, design Amendment A1: only
        # evidence spanning a junction counts. The segments for a key
        # are the buffer tail plus the key's value leaves in order
        # (the leaves' concatenation capped at _JOIN_HEAD chars, the
        # last leaf cut to fit). A shingle or fragment in the joined
        # text but in NO segment's set must contain words from two
        # adjacent segments, which is exactly the pieces rejoining.
        # The buffer tail alone can never taint a call: its windows
        # are in its own segment set and subtract out. The check runs
        # only when the leaf check did not already exhaust, and it
        # shares the remaining budget: running out marks the call
        # exhausted (fail-closed), and the key whose check ran out is
        # not trusted.
        if not exhausted:
            buffered = self._recent.get(agent_id, "")
            tail = buffered[-_JOIN_TAIL:]
            spent = 0

            def collect(fn, text, limit):
                nonlocal spent
                values = list(fn(text, limit))
                spent += len(values)
                return set(values)

            tail_done = False
            tail_fr: set[str] = set()
            tail_sh: set[str] = set()
            for key, value in arguments.items():
                raw = list(_value_leaves(value))
                joined_leaves = "".join(raw)
                if not joined_leaves:
                    continue
                if not buffered and len(raw) <= 1:
                    continue
                if not tail_done:
                    tail_fr = collect(fingerprints, tail, 8) if tail else set()
                    tail_sh = collect(shingles, tail, 32) if tail else set()
                    tail_done = True
                    if spent > remaining:
                        exhausted = True
                        break
                head_parts: list[str] = []
                room = _JOIN_HEAD
                for leaf in raw:
                    if room <= 0:
                        break
                    head_parts.append(leaf[:room])
                    room -= len(head_parts[-1])
                joined = tail + "".join(head_parts)
                joined_fr = collect(fingerprints, joined, 8)
                joined_sh = collect(shingles, joined, 160)
                seg_fr = set(tail_fr)
                seg_sh = set(tail_sh)
                for part in head_parts:
                    seg_fr |= collect(fingerprints, part, 8)
                    seg_sh |= collect(shingles, part, 128)
                if spent > remaining:
                    exhausted = True
                    break
                if (joined_fr - seg_fr) & known:
                    found.add(key)
                if len((joined_sh - seg_sh) & known_shingles) >= 2:
                    found.add(key)
        return [key for key in arguments if key in found], exhausted
