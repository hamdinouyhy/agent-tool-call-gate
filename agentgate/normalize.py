"""Bounded normalization for paths, text, and tool-name disguise detection."""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote

_FORMAT = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))
_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "ј": "j",
        "ѕ": "s",
        "і": "i",
        "ı": "i",
        "ї": "i",
        "Ӏ": "l",
        "ӏ": "l",  # Casefolded form of U+04C0.
        "ґ": "r",
        "ο": "o",
        "ρ": "p",
        "ν": "v",
        "κ": "k",
        "α": "a",
        "ε": "e",
        "τ": "t",
        "ι": "i",
        "μ": "u",
    }
)
_OPAQUE = re.compile(r"[A-Za-z0-9+/=]{16,}\Z")
_OPAQUE_SEPARATORS = str.maketrans("", "", "._-")


def percent_decode(value: str) -> str:
    """Decode valid percent escapes at most three times; invalid escapes stay literal."""
    if "%" not in value:
        return value
    for _ in range(3):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return value


def normalize_text(value: str) -> str:
    if value.isascii():
        return value
    return unicodedata.normalize("NFKC", value).translate(_FORMAT)


def normalize_path(value: str) -> str:
    return normalize_text(percent_decode(value))


def normalize_tool_name(value: str) -> str:
    return normalize_text(value).strip().casefold().translate(_CONFUSABLES)


def scan_variants(value: str) -> tuple[str, ...]:
    normalized = normalize_text(value)
    return tuple(
        dict.fromkeys(
            (value, normalized, percent_decode(normalized), normalized.upper())
        )
    )


def is_opaque(value: str) -> bool:
    # Spaces separate words; stripping them would flag natural-language text.
    value = normalize_text(value).translate(_OPAQUE_SEPARATORS)
    return bool(_OPAQUE.fullmatch(value) and re.search("[A-Za-z]", value))
