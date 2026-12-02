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
        "А": "A",
        "Е": "E",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Х": "X",
        "У": "Y",
        "Ј": "J",
        "Ѕ": "S",
        "І": "I",
        "Ї": "I",
        "Ґ": "R",
        "ο": "o",
        "ρ": "p",
        "ν": "v",
        "κ": "k",
        "α": "a",
        "ε": "e",
        "τ": "t",
        "ι": "i",
        "μ": "u",
        "Ο": "O",
        "Ρ": "P",
        "Ν": "V",
        "Κ": "K",
        "Α": "A",
        "Ε": "E",
        "Τ": "T",
        "Ι": "I",
        "Μ": "U",
    }
)
_OPAQUE = re.compile(r"[A-Za-z0-9+/=]{16,}\Z")
_OPAQUE_SEPARATORS = str.maketrans("", "", "._-")

# Separators a credential split across fields may hide behind. A split
# token is reconstructed by joining the field values with no separator
# and by stripping these separators from that join; both readings are
# shared by risk scoring and by redaction, so a fragment the gate
# scores as a possible credential is also the fragment the audit log
# redacts. Whitespace is deliberately NOT in this set: stripping it
# would fuse an ordinary sentence after a credential label into a fake
# token ("api key is configured in version 2 ..." reads as one long
# key), which is the C4 false positive all over again. A split whose
# parts are separated by a space inside a field value is the documented
# residual. Keep the two in sync: see the join-parity test.
JOIN_STRIP_CHARS = "-_.,:;"
_JOIN_STRIP_TABLE = str.maketrans("", "", JOIN_STRIP_CHARS)


def strip_join_separators(value: str) -> str:
    """Remove the separators from a joined reading, for split-credential
    reconstruction."""
    return value.translate(_JOIN_STRIP_TABLE)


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


def fold_confusables(value: str) -> str:
    """Map lookalike Cyrillic/Greek letters back to their Latin twins."""
    return value.translate(_CONFUSABLES)


_LINE_BOUNDARY = re.compile(r"[\r\n\v\f\t\x1c-\x1e\x85\u2028\u2029]+")


def _looks_char_spaced(value: str) -> bool:
    """True when most whitespace-separated tokens are single characters.

    That is exactly how char_space spells text: it inserts a space after
    every character. An ordinary sentence never looks like this.
    """
    tokens = value.split()
    return len(tokens) >= 2 and sum(
        1 for token in tokens if len(token) == 1
    ) * 2 > len(tokens)


def _despace(value: str) -> str:
    """Rejoin text whose characters were separated by single spaces.

    A run of two or more spaces is a real word boundary and becomes one
    space; a single space is an inserted separator and is dropped. That is
    exactly how char_space spells the original: it inserts a space after
    every character, so within-word gaps are single and between-word gaps
    are double.
    """
    out = []
    for chunk in re.split(r"( +)", value):
        if not chunk:
            continue
        if chunk[0] == " ":
            if len(chunk) >= 2:
                out.append(" ")
        else:
            out.append(chunk)
    return "".join(out)


_PUNCT_STRIP = str.maketrans("", "", ".,;")


def _strip_punct(value: str) -> str:
    """Remove the sentence punctuation an attacker may insert mid-word."""
    return value.translate(_PUNCT_STRIP)


def _collapse_whitespace(value: str) -> str:
    """Remove whitespace runs of two or more and normalize a single
    whitespace run to one space.

    A whitespace mutation can insert a double space in the middle of a
    word (a newline split, then its line break replaced by a space) and
    a tab between words. Removing line breaks alone leaves the double
    space, so the label stays split; stripping every space rejoins the
    label but also eats the separator before the token. Collapsing
    recovers both: the double space inside the word disappears and the
    single tab becomes the separator. An ordinary sentence is
    unchanged (its gaps are single spaces), so this reading cannot
    invent a credential out of one.
    """
    return re.sub(r"\s+", lambda m: "" if len(m.group(0)) >= 2 else " ", value)


def _canonical_reading(value: str) -> str:
    """Undo the respellings in one pass, in the order that recovers the
    original: percent-decode, fold confusables, rejoin char-spaced text
    (only when it looks char-spaced), collapse whitespace runs, and
    strip inserted punctuation. Respacing comes before stripping
    punctuation: removing an inserted comma first would leave a double
    space where it was, and the respacer would keep one space, so the
    token would stay split. Collapsing comes before stripping for the
    same reason: a double space left by a removed comma would otherwise
    survive as a split inside the word."""
    text = fold_confusables(percent_decode(value))
    if _looks_char_spaced(text):
        text = _despace(text)
    # The line-join removes a line break or tab outright: one inside a
    # token rejoins it. (A break between the label and the token is
    # recovered instead by the collapse reading in scan_variants, which
    # turns a single break into a space; the two readings are separate
    # variants because one string cannot do both.)
    text = _LINE_BOUNDARY.sub("", text)
    text = _strip_punct(text)
    return text


_TOKEN_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/="
)
_TOKEN_RUN = re.compile(r"[A-Za-z0-9\-._~+/=]+")


def _token_like(run: str) -> bool:
    """True when a token-char run looks like part of a credential, not prose.

    A run is token-like when it carries a digit or a ``-``/``_`` separator,
    is mixed-case, or is all-caps and at least 8 chars. An ordinary English
    word is none of those: all-lowercase letters only.
    """
    if any(ch.isdigit() or ch in "-_" for ch in run):
        return True
    if len(run) >= 8 and run.isupper():
        return True
    return any(ch.islower() for ch in run) and any(ch.isupper() for ch in run)


def _single_space_joins(value: str, cap: int = 32) -> list[str]:
    """One variant per single space, removing it only when both adjacent
    token-char runs are at least 6 chars and at least one is token-like.

    This recovers a real token split by one space ("sk-proj-AbCd
    EfGhIjKlMnOpQrSt") without the failure of stripping every space,
    which joins a whole sentence into a fake token ("The api key is
    configured in version 2 ..." read as one long key). Prose words are
    all-lowercase, so neither side of an ordinary word gap is token-like
    and no variant is emitted for it.
    """
    out: list[str] = []
    for i, ch in enumerate(value):
        if ch != " ":
            continue
        left_start = i
        while left_start > 0 and value[left_start - 1] in _TOKEN_CHARS:
            left_start -= 1
        right_end = i + 1
        while right_end < len(value) and value[right_end] in _TOKEN_CHARS:
            right_end += 1
        left, right = value[left_start:i], value[i + 1 : right_end]
        if (
            len(left) >= 6
            and len(right) >= 6
            and (_token_like(left) or _token_like(right))
        ):
            out.append(value[:i] + value[i + 1 :])
            if len(out) >= cap:
                break
    return out


def scan_variants(value: str) -> tuple[str, ...]:
    normalized = normalize_text(value)
    folded = fold_confusables(normalized)
    decoded = percent_decode(normalized)
    variants = [
        value,
        normalized,
        decoded,
        normalized.upper(),
        folded,
        fold_confusables(decoded),
        decoded.upper(),
        _LINE_BOUNDARY.sub("", normalized),
        _LINE_BOUNDARY.sub("", folded),
        _strip_punct(normalized),
        _strip_punct(folded),
        _collapse_whitespace(normalized),
        _collapse_whitespace(folded),
    ]
    # A token split by a single space is recovered by removing that one
    # space, but only when both sides look like parts of a token (see
    # _single_space_joins). Stripping every whitespace run used to do this
    # job, and it was unsafe: it joins a label to the following words of
    # an ordinary sentence ("The api key is configured in version 2 for
    # all users." read as one long fake key), so the full-strip reading
    # is gone. The targeted joins keep the single-space-split detection
    # while prose stays prose.
    variants.extend(_single_space_joins(normalized))
    variants.extend(_single_space_joins(folded))
    # The taint-style despace instead drops single spaces and keeps
    # double spaces as one, which recovers the original exactly,
    # including the space in a label such as a PEM header. It is emitted
    # only when the string looks char-spaced.
    if _looks_char_spaced(normalized):
        variants.append(_despace(normalized))
        variants.append(_despace(folded))
    # The canonical reading covers two-mutation respellings (an encoding
    # plus a case flip, a homoglyph, or spacing) that no single variant
    # recovers on its own.
    canonical = _canonical_reading(normalized)
    variants.append(canonical)
    variants.append(canonical.upper())
    return tuple(dict.fromkeys(variants))


def is_opaque(value: str) -> bool:
    # Spaces separate words; stripping them would flag natural-language text.
    value = normalize_text(value).translate(_OPAQUE_SEPARATORS)
    return bool(_OPAQUE.fullmatch(value) and re.search("[A-Za-z]", value))
