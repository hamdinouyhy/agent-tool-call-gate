"""Pattern matching with bounded windows for the configured email pattern."""

from __future__ import annotations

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
        end = min(len(text), index + 128)
        for match in pattern.compiled.finditer(text[start:end]):
            yield start + match.start(), start + match.end()
        index = text.find("@", index + 1)


def has_pattern(pattern: Pattern, text: str) -> bool:
    if not prefilter_passes(pattern, text):
        return False
    if pattern.name != "email" or pattern.prefilter != "@":
        return pattern.compiled.search(text) is not None
    index = text.find("@")
    while index >= 0:
        if pattern.compiled.search(text[max(0, index - 128) : index + 128]):
            return True
        index = text.find("@", index + 1)
    return False
