"""History-independent deterministic risk scoring."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from .matching import has_pattern
from .models import ToolCall
from .normalize import scan_variants
from .policy import Pattern, Policy


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif type(value) in (int, float):
        # A phone number passed as a JSON number is still PII.
        yield str(value)
    elif isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str):
                yield key
            yield from _strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _strings(child)


def has_match(value: Any, patterns: tuple[Pattern, ...]) -> bool:
    return any(
        has_pattern(pattern, variant)
        for text in _strings(value)
        for variant in scan_variants(text)
        for pattern in patterns
    )


def score(call: ToolCall, policy: Policy) -> int:
    rule = policy.tools.get(call.tool)
    total = 0 if rule is None else rule.sensitivity + min(rule.cost * 5, 20)
    total += 50 if has_match(call.arguments, policy.credentials) else 0
    total += 20 if has_match(call.arguments, policy.pii) else 0
    return min(total, 100)


def band(risk_score: int) -> str:
    """Return the informational band for a score in the 0 to 100 range."""
    if type(risk_score) is not int or not 0 <= risk_score <= 100:
        raise ValueError("risk score must be an integer from 0 to 100")
    if risk_score < 30:
        return "low"
    if risk_score < 60:
        return "medium"
    return "high"
