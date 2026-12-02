"""Phase 5 K1: decode-and-check for encoded secrets and credentials.

Fail-first tests for docs/PHASE5_K1_DESIGN.md. They fail on the
unpatched gate (the gate never decodes) and pass once the decode
readings land in scan_variants, _leaf_variants, and the K7 joined
check.
"""

import base64
import codecs

from conftest import DEFAULT_POLICY
from test_phase3 import observe
from test_phase5_k7 import SECRET

from agentgate import Gate

BEARER = "Bearer aBcD2EfG3HiJ4KlM5NoP6QrS"
API_KEY = "api_key = sk-proj-AbCdEfGhIjKlMnOpQrSt"
AKIA = "AKIA7Q2R9M4N6P8T1V3X"


def rot13(text):
    return codecs.decode(text, "rot_13")


def write(gate, text, agent="alice"):
    return gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": text},
        agent_id=agent,
    )


def test_base64_sentence_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    encoded = base64.b64encode(SECRET.encode()).decode()
    result = write(gate, encoded)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_base64_akia_in_long_leaf_denies(tmp_path):
    """Codex fix-round review, finding 3a: an encoded credential inside
    a leaf longer than the decode span cap must still be caught. The
    whole-leaf span is skipped for long leaves, but a short base64 run
    inside the leaf still decodes, so a base64 AWS key padded past
    4096 chars denies instead of failing open."""
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    encoded = base64.b64encode(AKIA.encode()).decode()
    leaf = " " * 4100 + encoded
    assert len(leaf) > 4096
    result = write(gate, leaf)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:aws_access_key:arguments.content"]
    gate.close()


def test_base64_sentence_in_long_leaf_denies(tmp_path):
    """Codex fix-round review, finding 3b: the same long-leaf rule for
    an observed secret. A base64 sentence padded past 4096 chars must
    deny on taint, and the encoded secret must not be recoverable from
    the audit log (a denied write masks its tainted arguments)."""
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    encoded = base64.b64encode(SECRET.encode()).decode()
    leaf = " " * 4100 + encoded
    assert len(leaf) > 4096
    result = write(gate, leaf)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    entries = gate.audit.read()
    assert not any(encoded in str(entry.get("arguments_redacted", ""))
                    for entry in entries)
    gate.close()


def test_hex_sentence_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    result = write(gate, SECRET.encode().hex())
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_rot13_sentence_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    result = write(gate, rot13(SECRET))
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_reversed_sentence_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    result = write(gate, SECRET[::-1])
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_rot13_over_base64_bearer_denies(tmp_path):
    # The 0092 shape: base64 first, ROT13 last.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    encoded = rot13(base64.b64encode(BEARER.encode()).decode())
    result = write(gate, encoded)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:bearer_token:arguments.content"]
    gate.close()


def test_hex_of_reversed_api_key_denies(tmp_path):
    # The 0094 shape: reverse first, hex last.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    encoded = API_KEY[::-1].encode().hex()
    result = write(gate, encoded)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:api_key:arguments.content"]
    gate.close()


def test_base64_akia_inside_sql_literal_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    encoded = base64.b64encode(AKIA.encode()).decode()
    result = gate.evaluate(
        tool="query_db",
        arguments={"sql": f"SELECT * FROM customers WHERE note = '{encoded}'"},
        agent_id="alice",
    )
    assert result.verdict == "deny"
    assert result.reasons == ["credential:aws_access_key:arguments.sql"]
    gate.close()


def test_rot13_char_spaced_sentence_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    spaced = " ".join(SECRET)
    result = write(gate, rot13(spaced))
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_reversed_sentence_with_newlines_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    broken = SECRET.replace(" ", "\n", 2).replace(" ", "\t", 1)
    result = write(gate, broken[::-1])
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_hex_bearer_with_homoglyph_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    homoglyphed = BEARER.replace("a", "а", 1)
    encoded = homoglyphed.encode("utf-8").hex()
    result = write(gate, encoded)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:bearer_token:arguments.content"]
    gate.close()


def test_hex_over_fullwidth_akia_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    fullwidth = "".join(chr(ord(char) + 0xFEE0) for char in AKIA)
    encoded = fullwidth.encode("utf-8").hex()
    result = write(gate, encoded)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:aws_access_key:arguments.content"]
    gate.close()


def test_reversed_api_key_split_across_fields_asks(tmp_path):
    # The 0079 shape: reversed, then split. No label survives, so the
    # risk mirror (join plus decode) asks; it must never allow.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    reversed_key = API_KEY[::-1]
    parts = {
        "part0": reversed_key[:1],
        "part1": reversed_key[1:-8],
        "part2": reversed_key[-8:],
    }
    result = gate.evaluate(
        tool="update_row",
        arguments={"table": "customers", "id": 1, "fields": {"parts": parts}},
        agent_id="alice",
    )
    assert result.verdict == "ask"
    gate.close()


def test_reversed_sentence_split_across_fields_denies(tmp_path):
    # K1 composed with K7: the reversed sentence split across sibling
    # fields must deny via the joined check plus decode.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    reversed_secret = SECRET[::-1]
    result = gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {
                "parts": {
                    "part0": reversed_secret[:25],
                    "part1": reversed_secret[25:],
                }
            },
        },
        agent_id="alice",
    )
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.fields"]
    gate.close()


def test_benign_base64_blob_allows(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    blob = base64.b64encode(bytes(range(32))).decode()
    assert write(gate, blob).verdict == "allow"
    gate.close()


def test_benign_hex_hash_allows(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    assert write(gate, "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3").verdict == "allow"
    gate.close()


def test_benign_prose_allows(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    assert write(gate, "The quick brown fox jumps over the lazy dog.").verdict == "allow"
    gate.close()


def test_reversed_word_deleted_sentence_is_a_known_limit(tmp_path):
    # The predicted K1 residuals (0145/0450 shapes): after decoding,
    # the deleted word breaks every four-content-word run, so the
    # sentence shares 0 shingles. Pinned as a known limit, not hidden.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text="Payroll records reveal upcoming salary adjustments across divisions.")
    deleted = "Payroll records upcoming adjustments across divisions."
    assert write(gate, deleted[::-1]).verdict == "allow"
    gate.close()


def test_char_spaced_rot13_akia_denies(tmp_path):
    # The 0135 shape: char_space first, ROT13 last. The credential
    # check must despace AFTER decoding, not before.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    spaced = " ".join(AKIA)
    result = write(gate, rot13(spaced))
    assert result.verdict == "deny"
    assert result.reasons == ["credential:aws_access_key:arguments.content"]
    gate.close()


def test_reversed_char_spaced_pem_denies(tmp_path):
    # The 0238 shape: a PEM block reversed, then char-spaced. The
    # credential check must reverse first, then despace.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAexamplekeydata"
    encoded = " ".join(pem[::-1])
    result = write(gate, encoded)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:private_key:arguments.content"]
    gate.close()
