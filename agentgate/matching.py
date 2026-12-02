"""Pattern matching with bounded windows for the configured email pattern.

Use 128 characters before @ and 256 starting at @: the local part is at
most 64 characters, while a domain can reach 253, with room for a terminator.
This deviates from the symmetric 128/128 window in design D-7 (section 8).
"""

from __future__ import annotations

import functools
from collections.abc import Iterator

from .policy import Pattern, prefilter_passes


def matches(pattern: Pattern, text: str) -> Iterator[tuple[int, int]]:
    if not prefilter_passes(pattern, text):
        return
    if pattern.name != "email" or pattern.prefilter != "@":
        yield from ((m.start(), m.end()) for m in pattern.compiled.finditer(text))
        return
    # One bounded window per at-sign; duplicate/overlapping matches are merged
    # by the redactor, and scoring only needs the first match.
    index = text.find("@")
    while index >= 0:
        start = max(0, index - 128)
        end = min(len(text), index + 256)
        for match in pattern.compiled.finditer(text[start:end]):
            yield start + match.start(), start + match.end()
        index = text.find("@", index + 1)


def _has_pattern_uncached(pattern: Pattern, text: str) -> bool:
    if not prefilter_passes(pattern, text):
        return False
    if pattern.name != "email" or pattern.prefilter != "@":
        return pattern.compiled.search(text) is not None
    index = text.find("@")
    while index >= 0:
        if pattern.compiled.search(text[max(0, index - 128) : index + 256]):
            return True
        index = text.find("@", index + 1)
    return False


# Long-text-only memoisation (CI latency fix, Dec 2026): the same
# (pattern, variant) pair is checked in scoring, the credential check,
# and redaction, so one 8 KiB email evaluate pays for the same long
# regex searches several times over (923 regex searches in one cold
# email evaluate, 25 ms of its 52 ms, most of them repeats of pairs
# already checked). Short texts are deliberately NOT cached: caching
# all lengths was tried and measured, and the frozen-dataclass key
# hashing cost more than the prefilter checks it saved (clean per-call
# time went from 2.99 ms to 4.53 ms). Long texts are different: a regex
# search over several KiB costs far more than hashing the key. The
# cache is bounded (128 entries) and holds only references to strings
# the caller already owns, so it cannot pin much memory. Only texts up
# to the gate's 64 KiB input limit are cached at all: a direct call
# with a longer text runs uncached, so the cache cannot be made to
# retain an arbitrarily large string.
_HAS_PATTERN_CACHE_MIN_LEN = 1024
_HAS_PATTERN_CACHE_MAX_LEN = 65536
_has_pattern_cached_long = functools.lru_cache(maxsize=128)(_has_pattern_uncached)


def has_pattern(pattern: Pattern, text: str) -> bool:
    if _HAS_PATTERN_CACHE_MIN_LEN < len(text) <= _HAS_PATTERN_CACHE_MAX_LEN:
        return _has_pattern_cached_long(pattern, text)
    return _has_pattern_uncached(pattern, text)


has_pattern.cache_info = _has_pattern_cached_long.cache_info
has_pattern.cache_clear = _has_pattern_cached_long.cache_clear
