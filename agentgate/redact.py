"""Redact configured patterns in strings, including dictionary keys."""

from __future__ import annotations

import re
from typing import Any

from .policy import Policy, prefilter_passes

_PEM_COMPLETE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    r".*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    re.DOTALL,
)
_PEM_UNTERMINATED = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*", re.DOTALL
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
    return _PEM_UNTERMINATED.sub("[REDACTED:private_key]", redacted)


def _redact_string(value: str, policy: Policy) -> str:
    value = _redact_pem_blocks(value)
    matches = []
    for priority, pattern in enumerate((*policy.credentials, *policy.pii)):
        if not prefilter_passes(pattern, value):
            continue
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
        result: dict[Any, Any] = {}
        for key, item in value.items():
            redacted_key = redact(key, policy)
            if redacted_key in result:
                # Two distinct keys redacted to the same text must not
                # silently discard an entry. Disambiguate with a counter;
                # the pattern name stays visible in the placeholder.
                suffix = 2
                while f"{redacted_key}#{suffix}" in result:
                    suffix += 1
                redacted_key = f"{redacted_key}#{suffix}"
            result[redacted_key] = redact(item, policy)
        return result
    if isinstance(value, list):
        return [redact(item, policy) for item in value]
    if type(value) in (int, float):
        text = str(value)
        for pattern in (*policy.credentials, *policy.pii):
            if prefilter_passes(pattern, text) and pattern.compiled.search(text):
                return f"[REDACTED:{pattern.name}]"
        return value
    return value


def sanitise(value: str, policy: Policy, max_length: int = 256) -> str:
    return (
        _redact_string(value, policy)[:max_length]
        .encode("utf-8", errors="replace")
        .decode("utf-8")
    )
