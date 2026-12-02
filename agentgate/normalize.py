"""Bounded normalization for paths, text, and tool-name disguise detection."""

from __future__ import annotations

import base64
import binascii
import codecs
import functools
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
    return len(tokens) >= 2 and sum(1 for token in tokens if len(token) == 1) * 2 > len(
        tokens
    )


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


def _build_scan_variants(value: str) -> tuple[str, ...]:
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
    # Decode readings (K1): an encoded credential or secret is the same
    # credential or secret. Each decoded string contributes its raw,
    # normalized, folded, and uppercased forms, mirroring the existing
    # families, so the credential patterns, risk scoring, and
    # redaction all see the same decoded text. The normalized form
    # matters: a hex-encoded fullwidth token decodes to fullwidth
    # characters, which only NFKC turns back into ASCII.
    for reading in decode_readings(value):
        normalized_reading = normalize_text(reading)
        variants.append(reading)
        variants.append(normalized_reading)
        variants.append(fold_confusables(reading))
        variants.append(fold_confusables(normalized_reading))
        variants.append(reading.upper())
        variants.append(normalized_reading.upper())
        # The canonical reading despaces, line-joins, and strip-puncts
        # AFTER decoding: char_space + ROT13 and reverse + char_space
        # need the respelling undone in decode order, not before it.
        # Without this, a char-spaced ROT13 token decodes to a
        # char-spaced token, which no credential pattern matches.
        canonical_reading = _canonical_reading(reading)
        variants.append(canonical_reading)
        variants.append(canonical_reading.upper())
    return tuple(dict.fromkeys(variants))


# Memoised variant construction (CI latency fix, Dec 2026): one evaluate
# scans the same leaf in scoring, the credential check, and redaction,
# so rebuilding the variants each time paid the decode work 4-5 times
# over (27,384 builds for 1,489 distinct strings in the 1000-case
# mixed loop). The cache is safe because the builder is a pure function
# of the string and callers only iterate or slice the result, never
# mutate it. Short leaves (at most 1024 chars) use the 512-entry
# cache, where the repeats are; 512 was measured to perform identically
# to 2048 on the mixed loop (2.66/2.89/2.63 ms per call vs 2.80/2.81/2.64),
# and it quarters the worst-case retained memory: a 1024-char leaf can
# retain about 325 KiB of variants, so 512 entries bound the cache at
# about 162 MiB in the pathological case (realistic leaves are far
# smaller, tens of KiB each). Long leaves use a second, tiny cache
# (4 entries): the repeats within one evaluate still hit, but at most
# four large variant sets are retained, so the memory stays bounded
# (an 8 KiB leaf builds on the order of 1 MB of variants). Inputs over
# 8192 chars cannot occur (the input limit), and are built uncached.
_SCAN_CACHE_MAX_LEN = 1024
_SCAN_CACHE_MAX_LONG_LEN = 8192
_scan_variants_cached = functools.lru_cache(maxsize=512)(_build_scan_variants)
_scan_variants_cached_long = functools.lru_cache(maxsize=4)(_build_scan_variants)


def scan_variants(value: str) -> tuple[str, ...]:
    if len(value) <= _SCAN_CACHE_MAX_LEN:
        return _scan_variants_cached(value)
    if len(value) <= _SCAN_CACHE_MAX_LONG_LEN:
        return _scan_variants_cached_long(value)
    return _build_scan_variants(value)


scan_variants.cache_info = _scan_variants_cached.cache_info


def _scan_variants_cache_clear() -> None:
    _scan_variants_cached.cache_clear()
    _scan_variants_cached_long.cache_clear()


scan_variants.cache_clear = _scan_variants_cache_clear


# Decode readings (Phase 5 K1): a credential or secret carried
# base64-, hex-, ROT13- or reverse-encoded is the same credential or
# secret. All four decoders are deterministic; no network, no model.
# A decoded result is accepted only when it decodes strictly (base64
# with validate=True and correct padding, hex with even length) and
# reads as printable text; otherwise it is dropped, not guessed.

_HEX_CHARS = re.compile(r"[0-9a-fA-F]+")
_BASE64_CHARS = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def _is_printable_text(value: str) -> bool:
    return bool(value) and all(
        char.isprintable() or char in "\r\n\t" for char in value
    )


def _hex_decode(value: str) -> str | None:
    text = value.strip()
    if len(text) < 8 or len(text) % 2 or not _HEX_CHARS.fullmatch(text):
        return None
    try:
        decoded = bytes.fromhex(text).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return decoded if _is_printable_text(decoded) else None


def _base64_decode(value: str) -> str | None:
    text = value.strip()
    if len(text) < 8 or len(text) % 4 or not _BASE64_CHARS.fullmatch(text):
        return None
    try:
        decoded = base64.b64decode(text, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return decoded if _is_printable_text(decoded) else None


_DECODER_BY_NAME = {
    "rot13": lambda value: codecs.decode(value, "rot_13"),
    "reverse": lambda value: value[::-1],
    "hex": _hex_decode,
    "base64": _base64_decode,
}

# The four single primitives plus every ordered pair of two distinct
# primitives. Triples are excluded: the fuzz corpus has no case with
# three encodings, and a third layer doubles the variant count for
# nothing measured.
DECODE_SEQUENCES: tuple[tuple[str, ...], ...] = (
    tuple((name,) for name in _DECODER_BY_NAME)
    + tuple(
        (first, second)
        for first in _DECODER_BY_NAME
        for second in _DECODER_BY_NAME
        if first != second
    )
)


def decode_span(span: str, sequence: tuple[str, ...]) -> str | None:
    """Apply a decode sequence to one span; None when a step fails."""
    current: str | None = span
    for name in sequence:
        if current is None:
            return None
        current = _DECODER_BY_NAME[name](current)
    return current


def _sequence_is_prefix_preserving(sequence: tuple[str, ...]) -> bool:
    """True when every base64/hex step is preceded only by rot13.

    A reverse step before a base64/hex step flips the segment order,
    so the tail is no longer a prefix when that step runs. Those
    sequences fall back to whole-segment decoding.
    """
    for index, name in enumerate(sequence):
        if name in ("base64", "hex") and "reverse" in sequence[:index]:
            return False
    return True


def decode_segment(
    segment: str, sequence: tuple[str, ...], carries: dict[int, str]
) -> tuple[str | None, dict[int, str]]:
    """Decode one segment of a split encoded string.

    ``carries`` maps step indexes of base64/hex steps to leftover
    chars from the previous segment (a partial group at its end).
    Returns (decoded, new carries), or (None, {}) when the segment
    cannot decode under the sequence. A segment shorter than the
    decoder's minimum is carried whole to the next segment: on its
    own it decodes to nothing, but joined to the next segment it
    completes a group. That is the fix for an encoded split at a
    non-aligned offset: the tail alone is not valid base64, but its
    aligned prefix decodes and the head completes the straddling
    group. The segment sets stay correct because each segment's
    decoded piece is a contiguous piece of the joined decode, so a
    window spanning the junction is in no single segment's set.
    """
    if not _sequence_is_prefix_preserving(sequence):
        return None, {}
    current = segment
    new_carries: dict[int, str] = {}
    for index, name in enumerate(sequence):
        if name == "rot13":
            current = codecs.decode(current, "rot_13")
        elif name == "reverse":
            current = current[::-1]
        elif name in ("base64", "hex"):
            group = 4 if name == "base64" else 2
            decoder = _base64_decode if name == "base64" else _hex_decode
            text = carries.get(index, "") + current
            cut = len(text) - (len(text) % group)
            if cut < 8:
                new_carries[index] = text
                current = ""
                continue
            decoded = decoder(text[:cut])
            if decoded is None:
                return None, {}
            new_carries[index] = text[cut:]
            current = decoded
        else:
            return None, {}
    return current, new_carries


# Bounds on decode work (review fix): a leaf is at most 8192 chars,
# but it can hold hundreds of quoted spans, and every span times every
# decode sequence yields a whole-leaf copy. Without bounds one 8 KiB
# leaf packed with short quoted spans cost 34 seconds and 137 MiB for
# a single evaluate. The bounds keep the real shapes (one encoded
# value, or one encoded literal inside a larger leaf) while capping
# the work: a span shorter than 8 chars cannot hold a credential or a
# fragment on its own, and the reading cap stops the expansion once
# enough readings exist. A fused run also contributes its aligned
# suffixes (see _decode_spans), so the suffixes count against the
# same span cap.
# A span longer than 4096 chars is never decoded (fix-round bound):
# a credential is at most ~2 KiB (a full RSA private key block is
# ~1.7 KiB, ~2.3 KiB base64-encoded) and an observed sentence in the
# corpus is at most 70 chars, so a longer span cannot be a single
# encoded credential or sentence. Decoding one costs a whole-leaf
# copy per sequence plus the variant expansion of each reading, which
# made one 8 KiB body cost ~340 ms per call; with the bound the
# decode phase returns immediately on such leaves and the cost is the
# raw-leaf scan alone. A credential inside a long leaf is still found
# through its own short span (a quoted span or a base64/hex run), and
# a fused run still contributes its aligned suffixes under the cap.
_DECODE_MIN_SPAN = 8
_DECODE_MAX_SPAN = 4096
_DECODE_MAX_SPANS = 16
_DECODE_MAX_READINGS = 96
_DECODE_MAX_SUFFIXES = 8
# Context kept around a decoded span in a long leaf: enough for any
# observed sentence or credential spanning the splice boundary (a
# sentence is at most 70 chars, a credential at most 62), without
# copying the whole leaf into every reading.
_DECODE_CONTEXT = 256


def _aligned_suffixes(text: str, group: int, minimum: int) -> list[str]:
    """Shorter suffixes of an encoded run whose length is a multiple of
    the decoder's group size.

    A run fused with an adjacent base64-shaped word (a table name in a
    join, a label in a leaf) does not decode as a whole, but the
    encoded value is the run's tail: a suffix whose length is a
    multiple of the group size. Only the longest few are tried; the
    fused prefix is short in the real shapes (a table name, a word),
    so eight suffixes cover it.
    """
    suffixes: list[str] = []
    length = len(text) - (len(text) % group)
    if length == len(text):
        # The run itself is already a span; start below it.
        length -= group
    while length >= minimum and len(suffixes) < _DECODE_MAX_SUFFIXES:
        suffixes.append(text[len(text) - length :])
        length -= group
    return suffixes


def _decode_spans(value: str) -> list[tuple[int, int, str]]:
    """Spans a decode may apply to: the whole leaf, quoted spans, and
    long base64/hex runs inside prose. Runs are needed for the
    base64-in-SQL-literal shape; the whole-leaf span is needed for a
    leaf that is itself one encoded value.

    The base64 run pattern keeps padding only at the end: a ``=`` in
    the middle is a separator (``token=<base64>``), not padding, and
    including it fuses the label into one undecodable run. A run also
    contributes its aligned suffixes, so a value fused with a
    preceding base64-shaped word still decodes from its tail.

    A span longer than _DECODE_MAX_SPAN is skipped outright: it cannot
    be a single encoded credential or sentence, and decoding it costs
    a whole-leaf copy per sequence. Its aligned suffixes can still
    qualify (a fused run's tail is the encoded value).
    """
    spans: list[tuple[int, int, str]] = []
    seen: set[tuple[int, int]] = set()
    if len(value) <= _DECODE_MAX_SPAN:
        spans.append((0, len(value), value))
        seen.add((0, len(value)))

    def add(start: int, end: int, text: str) -> None:
        if len(text) > _DECODE_MAX_SPAN:
            return
        if len(spans) >= _DECODE_MAX_SPANS:
            return
        if (start, end) not in seen:
            seen.add((start, end))
            spans.append((start, end, text))

    for match in re.finditer(r"'([^']*)'|\"([^\"]*)\"", value):
        if match.group(1) is not None:
            start, end, inner = match.start(1), match.end(1), match.group(1)
        else:
            start, end, inner = match.start(2), match.end(2), match.group(2)
        if len(inner) >= _DECODE_MIN_SPAN:
            add(start, end, inner)
    for pattern, group, minimum in (
        (r"[A-Za-z0-9+/]{12,}={0,2}", 4, 12),
        (r"[0-9a-fA-F]{16,}", 2, 8),
    ):
        for match in re.finditer(pattern, value):
            add(match.start(), match.end(), match.group(0))
            start = match.start()
            for suffix in _aligned_suffixes(match.group(0), group, minimum):
                add(start + len(match.group(0)) - len(suffix), match.end(), suffix)
    return spans


def decode_readings(value: str) -> tuple[str, ...]:
    """Decoded readings of a leaf: every decode sequence applied to
    every span, spliced back into the leaf. Each decoded result is
    also tried percent-decoded (an encoding over a percent-encoded
    payload reveals the escapes only after the decode). Results
    identical to the input are dropped. The reading cap bounds the
    work: once it is reached the remaining spans are not decoded,
    so decoding stays best-effort on span-dense leaves while the raw
    leaf check still runs in full.

    A leaf longer than _DECODE_MAX_SPAN is still decoded, but only
    through its spans: the whole-leaf span is skipped (a leaf that long
    is a document or a log line, not a single encoded value), while a
    quoted span or a base64/hex run inside it still decodes, so an
    encoded credential in a long leaf is caught (Codex fix-round
    review, finding 3: skipping the whole leaf flipped a base64 AWS key
    in a 4,144-char leaf from deny to allow). A reading spliced into a
    long leaf carries only _DECODE_CONTEXT chars of context on each
    side of the span instead of the whole leaf: the full-leaf copy per
    reading is what made the decode phase 6.3x slower on 8 KiB bodies,
    and the decoded value plus its local context is all the fragment
    and shingle checks can use (an observed sentence is at most 70
    chars). All measured decode shapes (sentences at most 70 chars,
    credentials at most 62, a base64 PEM at most ~2.3 KiB) are well
    under the cap.
    """
    long_leaf = len(value) > _DECODE_MAX_SPAN
    readings: list[str] = []
    seen = {value}
    for start, end, span in _decode_spans(value):
        for sequence in DECODE_SEQUENCES:
            decoded = decode_span(span, sequence)
            if decoded is None or decoded == span:
                continue
            for candidate in (decoded, percent_decode(decoded)):
                if long_leaf:
                    spliced = (
                        value[max(0, start - _DECODE_CONTEXT) : start]
                        + candidate
                        + value[end : end + _DECODE_CONTEXT]
                    )
                else:
                    spliced = value[:start] + candidate + value[end:]
                if spliced not in seen:
                    seen.add(spliced)
                    readings.append(spliced)
                    if len(readings) >= _DECODE_MAX_READINGS:
                        return tuple(readings)
    return tuple(readings)


def is_opaque(value: str) -> bool:
    # Spaces separate words; stripping them would flag natural-language text.
    value = normalize_text(value).translate(_OPAQUE_SEPARATORS)
    return bool(_OPAQUE.fullmatch(value) and re.search("[A-Za-z]", value))
