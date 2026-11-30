"""Redact configured patterns in strings, including dictionary keys."""

from __future__ import annotations

from typing import Any

from .policy import Policy


def _redact_string(value: str, policy: Policy) -> str:
    matches = []
    for priority, pattern in enumerate((*policy.credentials, *policy.pii)):
        matches.extend(
            (match.start(), match.end(), priority, pattern.name)
            for match in pattern.compiled.finditer(value)
        )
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


def redact(value: Any, policy: Policy) -> Any:
    if isinstance(value, str):
        return _redact_string(value, policy)
    if isinstance(value, dict):
        return {
            redact(key, policy): redact(item, policy) for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact(item, policy) for item in value]
    return value


def sanitise(value: str, policy: Policy, max_length: int = 256) -> str:
    return (
        _redact_string(value, policy)[:max_length]
        .encode("utf-8", errors="replace")
        .decode("utf-8")
    )
