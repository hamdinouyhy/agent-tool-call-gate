"""Redact configured patterns in strings, including dictionary keys."""

from __future__ import annotations

import re
from typing import Any

from .matching import has_pattern
from .matching import matches as pattern_matches
from .normalize import JOIN_STRIP_CHARS, scan_variants, strip_join_separators
from .policy import Policy

_PEM_COMPLETE = re.compile(
    r"-----BEGIN\s+(?![A-Z\s]*PUBLIC\s*KEY-----)[A-Z\s]*KEY-----"
    r".*?-----END\s+[A-Z\s]*KEY-----",
    re.DOTALL,
)
_PEM_UNTERMINATED = re.compile(
    r"-----BEGIN\s+(?![A-Z\s]*PUBLIC\s*KEY-----)[A-Z\s]*KEY-----.*", re.DOTALL
)
# A lone BEGIN line naming a private key type with a base64 body but no
# KEY----- (the 0288 residual: word_delete removed the terminator).
# The word list is the private-key types only, including the generic
# PKCS#8 PRIVATE header: CERTIFICATE and PUBLIC KEY blocks never match,
# so certificates stay untouched. Redacted to the end of the string,
# like an unterminated block.
_PEM_LONE_BEGIN = re.compile(
    r"-----BEGIN(?![A-Z ]*KEY)[ ]+(?![A-Z ]*PUBLIC)(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PRIVATE)"
    r"[A-Z ]*\s+[A-Za-z0-9+/=]{8,}.*",
    re.DOTALL,
)


def _redact_pem_blocks(value: str) -> str:
    """Redact whole PEM blocks, not just the header line.

    The policy pattern matches only the BEGIN line, so a key body would
    otherwise survive in the redacted output and the audit log. A complete
    block is redacted through its END line; a block with no END line is
    redacted to the end of the string (fail-closed: trailing text is lost
    rather than a key fragment leaking).
    """
    redacted = _PEM_COMPLETE.sub("[REDACTED:private_key]", value)
    redacted = _PEM_UNTERMINATED.sub("[REDACTED:private_key]", redacted)
    return _PEM_LONE_BEGIN.sub("[REDACTED:private_key]", redacted)


def _redact_string(value: str, policy: Policy) -> str:
    variants = scan_variants(value)
    patterns = (*policy.credentials, *policy.pii)
    direct = [list(pattern_matches(pattern, value)) for pattern in patterns]
    for pattern, spans in zip(patterns, direct, strict=True):
        if not spans:
            if any(has_pattern(pattern, variant) for variant in variants[1:]):
                return f"[REDACTED:{pattern.name}]"
            continue
        # A direct hit does not guarantee another obfuscated hit is absent.
        # Scan the gaps so direct hits retain span redaction.
        gaps = []
        start = 0
        for left, right in spans:
            gaps.append(value[start:left])
            start = max(start, right)
        gaps.append(value[start:])
        for gap in gaps:
            if any(has_pattern(pattern, variant) for variant in scan_variants(gap)[1:]):
                return f"[REDACTED:{pattern.name}]"
    pem_redacted = _redact_pem_blocks(value)
    if pem_redacted != value:
        value = pem_redacted
        direct = [list(pattern_matches(pattern, value)) for pattern in patterns]
    matches = []
    for priority, (pattern, spans) in enumerate(zip(patterns, direct, strict=True)):
        matches.extend((start, end, priority, pattern.name) for start, end in spans)
    if not matches:
        return value
    matches.sort()
    merged = []
    for start, end, priority, name in matches:
        if merged and (start < merged[-1][1] or start == merged[-1][0]):
            old_start, old_end, old_priority, old_name = merged[-1]
            if priority < old_priority:
                old_priority, old_name = priority, name
            merged[-1] = (old_start, max(end, old_end), old_priority, old_name)
        else:
            merged.append((start, end, priority, name))
    parts = []
    position = 0
    for start, end, _, name in merged:
        parts.append(value[position:start])
        parts.append(f"[REDACTED:{name}]")
        position = end
    parts.append(value[position:])
    return "".join(parts)


def _position_map(plain: str) -> list[int]:
    """Plain-join index of each kept char in the stripped join."""
    pos_map: list[int] = []
    for index, char in enumerate(plain):
        if char not in JOIN_STRIP_CHARS:
            pos_map.append(index)
    return pos_map


def _join_redacted_dict(value: dict, policy: Policy) -> dict:
    """Replace every string leaf that overlaps a pattern match on this
    dict's joined string values (plain join, then separator-stripped
    join) with a whole-value placeholder.

    Detection scores a credential split across fields by joining the
    values, so redaction must cover the same readings: redacting each
    fragment on its own leaves the split credential readable in the
    audit log. Keys are excluded from the join, exactly as in scoring.
    A match found only on a respelled or decoded variant of the join
    (a case flip, a confusable, a reversed or base64 split credential)
    has no spans to map back to values, so it masks every string leaf
    of the dict instead: leaving the pieces in place would leave the
    reconstructed credential readable in the audit log. That variant
    pass runs only on a flat dict (all values are strings); a nested
    dict gets its own join pass on its own values, so the masking
    stays as narrow as the split allows.
    """
    patterns = (*policy.credentials, *policy.pii)
    leaves: list[list] = []

    def collect(item: Any, path: tuple) -> None:
        if isinstance(item, str):
            leaves.append([path, item, 0, 0])
        elif isinstance(item, dict):
            for key, child in item.items():
                collect(child, (*path, key))
        elif isinstance(item, list):
            for index, child in enumerate(item):
                collect(child, (*path, index))

    collect(value, ())
    position = 0
    for leaf in leaves:
        leaf[2] = position
        position += len(leaf[1])
        leaf[3] = position
    plain = "".join(leaf[1] for leaf in leaves)
    if not plain:
        return value
    overlaps: dict[tuple, str] = {}

    def mark(start: int, end: int, name: str) -> None:
        for path, _, leaf_start, leaf_end in leaves:
            if leaf_start < end and start < leaf_end:
                overlaps.setdefault(path, name)

    stripped = strip_join_separators(plain)
    pos_map: list[int] | None = None
    for pattern in patterns:
        for start, end in pattern_matches(pattern, plain):
            mark(start, end, pattern.name)
        if stripped != plain:
            for start, end in pattern_matches(pattern, stripped):
                # The position map is a Python-level loop over the
                # whole join, so build it only when a stripped match
                # actually needs its spans translated back.
                if pos_map is None:
                    pos_map = _position_map(plain)
                mark(pos_map[start], pos_map[end - 1] + 1, pattern.name)
    # Variant-only matches (see the docstring): a decoded or respelled
    # reading of the join that matches a pattern masks every string
    # leaf of this flat dict, since no span can say which leaves the
    # credential came from. The variants are built once, outside the
    # per-pattern loop: rebuilding them for every pattern costs a full
    # rescan of a long join once per pattern. With no patterns
    # configured there is nothing to match, so the scan is skipped
    # entirely instead of running eagerly.
    if patterns and not any(isinstance(item, (dict, list)) for item in value.values()):
        plain_variants = scan_variants(plain)[1:]
        stripped_variants = None
        for pattern in patterns:
            variant_match = any(
                has_pattern(pattern, variant) for variant in plain_variants
            )
            if not variant_match and stripped != plain:
                if stripped_variants is None:
                    stripped_variants = scan_variants(stripped)[1:]
                variant_match = any(
                    has_pattern(pattern, variant)
                    for variant in stripped_variants
                )
            if variant_match:
                for path, _, _, _ in leaves:
                    overlaps.setdefault(path, pattern.name)
                break
    if not overlaps:
        return value

    def rebuild(item: Any, path: tuple) -> Any:
        if isinstance(item, str):
            if path in overlaps:
                return f"[REDACTED:{overlaps[path]}]"
            return item
        if isinstance(item, dict):
            return {key: rebuild(child, (*path, key)) for key, child in item.items()}
        if isinstance(item, list):
            return [rebuild(child, (*path, index)) for index, child in enumerate(item)]
        return item

    return rebuild(value, ())


def redact(value: Any, policy: Policy) -> Any:
    if isinstance(value, str):
        return _redact_string(value, policy)
    if isinstance(value, dict):
        # The join pass runs first, on the original values: a credential
        # split across fields is redacted as a whole before per-value
        # redaction sees the fragments.
        value = _join_redacted_dict(value, policy)
        result: dict[Any, Any] = {}
        # Next suffix per redacted base key, so resolving collisions is
        # linear instead of rescanning from #2 for every colliding key
        # (2000 colliding keys took about 0.86s with the rescan loop).
        # The while loop below stays only as a safety net for a key that
        # literally already carries a suffixed name.
        next_suffix: dict[Any, int] = {}
        for key, item in value.items():
            redacted_key = redact(key, policy)
            if redacted_key in result:
                # Two distinct keys redacted to the same text must not
                # silently discard an entry. Disambiguate with a counter;
                # the pattern name stays visible in the placeholder.
                suffix = next_suffix.get(redacted_key, 2)
                candidate = f"{redacted_key}#{suffix}"
                while candidate in result:
                    suffix += 1
                    candidate = f"{redacted_key}#{suffix}"
                next_suffix[redacted_key] = suffix + 1
                redacted_key = candidate
            if isinstance(key, str) and isinstance(item, str):
                # A credential carried as a label plus a value, e.g.
                # {"api_key": "<token>"}, is the same credential as the
                # flat "api_key = <token>" spelling: detection checks
                # the joined pair, so redaction must too, or the exact
                # value lands in the audit log. But the match must not
                # come from the key alone: a field named by an email
                # address would otherwise redact its innocent value.
                joined = key + "=" + item
                # The variants are built once, outside the per-pattern
                # loop: rebuilding them for every pattern costs a full
                # rescan of a long value seven times over.
                key_variants = scan_variants(key)
                joined_variants = scan_variants(joined)
                for pattern in (*policy.credentials, *policy.pii):
                    if any(has_pattern(pattern, variant) for variant in key_variants):
                        continue
                    if any(
                        has_pattern(pattern, variant) for variant in joined_variants
                    ):
                        item = f"[REDACTED:{pattern.name}]"
                        break
            result[redacted_key] = redact(item, policy)
        return result
    if isinstance(value, list):
        return [redact(item, policy) for item in value]
    if type(value) in (int, float):
        text = str(value)
        for pattern in (*policy.credentials, *policy.pii):
            if has_pattern(pattern, text):
                return f"[REDACTED:{pattern.name}]"
        return value
    return value


def sanitise(value: str, policy: Policy, max_length: int = 256) -> str:
    return (
        _redact_string(value, policy)[:max_length]
        .encode("utf-8", errors="replace")
        .decode("utf-8")
    )
