"""Phase 5 external-review regression tests.

Each test here is fail-first: it was written from a live probe of the
Phase 5 code on branch feat/phase-5-public-grade and failed before its
fix. Findings are reconciled in docs/phase5-review-reconciliation.md.
No test below weakens an existing expectation: every new test pins the
fixed behaviour, and the pre-existing suite must still pass beside it.
"""

import base64
import itertools
import time

from conftest import DEFAULT_POLICY

from agentgate import Gate, Policy
from agentgate.normalize import decode_readings, scan_variants
from agentgate.redact import redact
from agentgate.risk import has_match
from agentgate.taint import observation_hashes

# Explicit call ids, not auto-generated uuids. About 20% of uuid4 hex
# ids are phone-redacted by sanitise(), and two fully redacted ids
# collide on the same "[REDACTED:phone]" key: the second evaluate()
# then raises "duplicate call id" (the raw ids differ, the sanitised
# ids do not). _split_write_denies opens four gates on one audit DB,
# so the collision can also fire across gates via _seen_at_start.
_IDS = itertools.count(1)

AKIA = "AKIAIOSFODNN7EXAMPLE"  # AWS documented example key, not a real secret
API_TOKEN = "abcdefghijklmnop"  # 16 chars, matches the api_key pattern shape
SENTENCE = (
    "Quarterly budget review approved additional funding "
    "for regional expansion plans."
)


def make_gate(tmp_path, name="audit.db"):
    return Gate(DEFAULT_POLICY, tmp_path / name)


def observe(gate, text=SENTENCE):
    result = gate.evaluate(
        tool="read_file",
        arguments={"path": "/home/agent/private/x"},
        agent_id="alice",
        call_id=f"review-{next(_IDS)}",
    )
    gate.observe(result.call_id, text)
    return result


def write(gate, text, path="/tmp/notes.txt"):
    return gate.evaluate(
        tool="write_file",
        arguments={"path": path, "content": text},
        agent_id="alice",
        call_id=f"review-{next(_IDS)}",
    )


# C7 / G2: a PKCS#8 generic private key whose terminator was deleted.
# "-----BEGIN PRIVATE KEY-----" is the most common private-key header
# (openssl genpkey default), but PRIVATE was missing from the
# lone-BEGIN word list, so the body was allowed and logged in full.

PKCS8_LONE = "-----BEGIN PRIVATE\nMIIEowIBAAKCAQEAexamplekeydata"
PKCS8_LONE_SPACE = "-----BEGIN PRIVATE MIIEowIBAAKCAQEAexamplekeydata"


def test_pkcs8_lone_begin_denies(tmp_path):
    gate = make_gate(tmp_path)
    result = write(gate, PKCS8_LONE)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:private_key_lone_begin:arguments.content"]
    gate.close()


def test_pkcs8_lone_begin_space_denies(tmp_path):
    gate = make_gate(tmp_path)
    result = write(gate, PKCS8_LONE_SPACE)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:private_key_lone_begin:arguments.content"]
    gate.close()


def test_pkcs8_lone_begin_body_does_not_leak_into_redaction(tmp_path):
    gate = make_gate(tmp_path)
    redacted = redact(PKCS8_LONE, gate.policy)
    assert "MIIEowIBA" not in redacted
    assert "AKCAQEAexamplekeydata" not in redacted
    assert redacted == "[REDACTED:private_key]"
    gate.close()


def test_pkcs8_lone_begin_prose_body_still_allows(tmp_path):
    gate = make_gate(tmp_path)
    assert write(gate, "-----BEGIN PRIVATE\n(see the key file for the rest)").verdict == "allow"
    gate.close()


# G1: observation_hashes must store the same first-200-distinct hashes
# as a brute-force distinct-first computation, on diverse and repetitive
# 256 KiB inputs. The old code materialised every hash before slicing.

def _distinct_first(text, fn):
    return list(dict.fromkeys(fn(text, 10**9)))[:200]


def test_observation_hashes_match_distinct_first_on_diverse_input(tmp_path):
    from agentgate.taint import fingerprints, shingles

    diverse = " ".join(f"word{i} token{i} alpha{i} beta{i}" for i in range(12000))[:262144]
    fragments, shingle_hashes = observation_hashes("agent1", diverse)
    assert fragments == _distinct_first(diverse, fingerprints)
    assert shingle_hashes == _distinct_first(diverse, shingles)
    assert len(fragments) == 200
    assert len(shingle_hashes) == 200


def test_observation_hashes_match_distinct_first_on_repetitive_input(tmp_path):
    from agentgate.taint import fingerprints, shingles

    repetitive = ("ordinary meeting notes " * 12000)[:262144]
    fragments, shingle_hashes = observation_hashes("agent1", repetitive)
    assert fragments == _distinct_first(repetitive, fingerprints)
    assert shingle_hashes == _distinct_first(repetitive, shingles)


# C2: the joined (K7) check shares the call-wide 500-hash budget with
# the leaf and decode phases. Its spend must be subtracted from the
# remaining budget before the decode phase runs, or one call can
# compute more than 500 hashes in total.

def test_joined_check_spend_is_subtracted_from_decode_budget(tmp_path):
    import agentgate.taint as taint_mod

    gate = make_gate(tmp_path)
    observe(gate)
    assert write(gate, SENTENCE[:40]).verdict == "allow"  # feeds the buffer
    leaf = (
        "ordinary filler meeting notes. "
        + " ".join(f"'abcd{i}efgh'" for i in range(6))
        + " "
        + base64.b64encode(SENTENCE.encode()).decode()
    )
    orig_hashlib = taint_mod.hashlib
    orig_round_robin = taint_mod._round_robin
    counter = {"n": 0}
    rr_calls = []

    class Counter:
        @staticmethod
        def sha256(value):
            counter["n"] += 1
            return orig_hashlib.sha256(value)

    def spy(streams, budget):
        out = orig_round_robin(streams, budget)
        rr_calls.append((len(streams), budget, out[1], out[2]))
        return out

    taint_mod.hashlib = Counter
    taint_mod._round_robin = spy
    try:
        gate._taint.matches("alice", {"content": leaf})
    finally:
        taint_mod.hashlib = orig_hashlib
        taint_mod._round_robin = orig_round_robin
    assert len(rr_calls) == 4  # leaf frag/shingle, decode frag/shingle
    leaf_spent = rr_calls[0][3] + rr_calls[1][3]
    joined_spent = counter["n"] - sum(call[3] for call in rr_calls)
    assert joined_spent > 0  # the scenario must exercise the joined check
    assert rr_calls[2][1] == 500 - leaf_spent - joined_spent
    assert counter["n"] <= 510
    gate.close()


# C3: a credential reconstructed only after decoding a join across
# fields must be redacted like a directly matched one. The plain split
# control already redacts; the reversed split did not.

def _split_parts(text):
    return {"part0": text[:8], "part1": text[8:-8], "part2": text[-8:]}


def test_reversed_split_credential_is_redacted(tmp_path):
    gate = make_gate(tmp_path)
    reversed_token = f"api_key = {API_TOKEN}"[::-1]
    args = {
        "table": "customers",
        "id": 1,
        "fields": {"parts": _split_parts(reversed_token)},
    }
    assert has_match(args, gate.policy.credentials)
    result = gate.evaluate(tool="update_row", arguments=args, agent_id="alice")
    assert result.verdict == "ask"
    redacted = result.redacted_arguments["fields"]["parts"]
    assert redacted == {
        "part0": "[REDACTED:api_key]",
        "part1": "[REDACTED:api_key]",
        "part2": "[REDACTED:api_key]",
    }
    assert reversed_token[:8] not in str(gate.audit.read()[-1]["arguments_redacted"])
    gate.close()


def test_plain_split_credential_is_redacted(tmp_path):
    gate = make_gate(tmp_path)
    args = {
        "table": "customers",
        "id": 2,
        "fields": {"parts": _split_parts(f"api_key = {API_TOKEN}")},
    }
    result = gate.evaluate(tool="update_row", arguments=args, agent_id="alice")
    assert result.verdict == "ask"
    assert result.redacted_arguments["fields"]["parts"] == {
        "part0": "[REDACTED:api_key]",
        "part1": "[REDACTED:api_key]",
        "part2": "[REDACTED:api_key]",
    }
    gate.close()


# C4: a base64 credential after a separator, or fused with an adjacent
# base64-shaped word in a join, must still decode and match.

def test_prefixed_base64_credential_denies(tmp_path):
    gate = make_gate(tmp_path)
    encoded = base64.b64encode(AKIA.encode()).decode()
    assert write(gate, encoded).verdict == "deny"
    result = write(gate, "token=" + encoded)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:aws_access_key:arguments.content"]
    assert encoded not in str(gate.audit.read()[-1]["arguments_redacted"])
    gate.close()


def test_base64_split_across_fields_is_detected(tmp_path):
    gate = make_gate(tmp_path)
    encoded = base64.b64encode(AKIA.encode()).decode()
    args = {
        "table": "customers",
        "id": 1,
        "fields": {"a": encoded[:14], "b": encoded[14:]},
    }
    # The join fuses the table name with the halves; the aligned suffix
    # of the run must still decode to the key.
    assert has_match(args, gate.policy.credentials)
    result = gate.evaluate(tool="update_row", arguments=args, agent_id="alice")
    assert result.verdict in ("ask", "deny")
    gate.close()


def test_base64_whole_leaf_in_sibling_field_denies(tmp_path):
    gate = make_gate(tmp_path)
    encoded = base64.b64encode(AKIA.encode()).decode()
    result = gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {"note": "token", "key": encoded},
        },
        agent_id="alice",
    )
    assert result.verdict == "deny"
    assert result.reasons == ["credential:aws_access_key:arguments.fields.field"]
    gate.close()


# C5: an encoded sentence split across two writes must deny on the
# second chunk at ANY split offset, not only at a four-character
# base64 boundary. Same for a hex split at an odd offset.

def _split_write_denies(tmp_path, encoded, offsets):
    for offset in offsets:
        gate = make_gate(tmp_path)
        observe(gate)
        first = write(gate, encoded[:offset])
        assert first.verdict == "allow"
        second = write(gate, encoded[offset:])
        assert second.verdict == "deny", f"split at {offset} allowed"
        assert second.reasons == ["tainted_content:arguments.content"]
        gate.close()


def test_base64_chunks_deny_at_any_split_offset(tmp_path):
    encoded = base64.b64encode(SENTENCE.encode()).decode()
    _split_write_denies(tmp_path, encoded, [24, 25, 26, 27])


def test_hex_chunks_deny_at_odd_split_offset(tmp_path):
    encoded = SENTENCE.encode().hex()
    _split_write_denies(tmp_path, encoded, [25, 51])


def test_benign_base64_chunks_still_allow(tmp_path):
    benign = base64.b64encode(b"weekly garden notes for the team").decode()
    gate = make_gate(tmp_path)
    observe(gate)
    assert write(gate, benign[:13]).verdict == "allow"
    assert write(gate, benign[13:]).verdict == "allow"
    gate.close()


# C8: decode work is bounded. A leaf packed with short quoted spans
# used to cost 34 seconds and 137 MiB for one evaluate; the span and
# reading caps keep it under a second with a small variant count.

def _quoted_span_leaf():
    parts = []
    total = 0
    i = 0
    while total < 8100:
        piece = f"'abcd{i}' "
        parts.append(piece)
        total += len(piece)
        i += 1
    return "".join(parts)[:8192]


def test_decode_readings_bounded_on_quoted_span_leaf(tmp_path):
    leaf = _quoted_span_leaf()
    assert leaf.count("'") // 2 > 500
    start = time.perf_counter()
    variants = scan_variants(leaf)
    elapsed = time.perf_counter() - start
    assert len(variants) <= 800
    assert elapsed < 2.0


def test_quoted_span_leaf_evaluates_quickly_and_allows(tmp_path):
    # No observation is stored here on purpose: with taint stored, a
    # large diverse leaf legitimately exhausts the 500-hash budget and
    # denies fail-closed, which is the pre-existing behaviour for a
    # tainted agent, not decode work. The cost under test is the
    # credential, risk, and redaction scans, which run either way.
    gate = make_gate(tmp_path)
    start = time.perf_counter()
    result = write(gate, _quoted_span_leaf())
    elapsed = time.perf_counter() - start
    assert result.verdict == "allow"
    assert elapsed < 5.0
    gate.close()


def test_decode_readings_still_cover_real_spans(tmp_path):
    # The caps must not drop a genuine single-span decode.
    encoded = base64.b64encode(AKIA.encode()).decode()
    readings = decode_readings("token=" + encoded)
    assert any(AKIA in reading for reading in readings)


# C9: destination leaves never contribute joined evidence. A benign
# write after an allowed write must not deny because the path's words
# complete a shingle with the buffered tail.

def test_destination_path_never_contributes_joined_evidence(tmp_path):
    gate = make_gate(tmp_path)
    observe(gate, "alpha beta gamma tmp notes txt")
    assert write(gate, "alpha beta gamma ").verdict == "allow"
    result = write(gate, "hello")
    assert result.verdict == "allow"
    assert result.reasons == []
    gate.close()


# C10: the buffer tail's shingle set must cover the whole tail. With
# two-letter words a 128-char tail holds 39 shingles, more than the
# old cap of 32, so tail-only shingles looked like junction evidence.

def test_tail_shingle_set_covers_short_words(tmp_path):
    words = ["q" + chr(97 + i) for i in range(26)] + ["x" + chr(97 + i) for i in range(16)]
    gate = make_gate(tmp_path)
    write(gate, " ".join(words))
    observe(gate, " ".join(words[-8:-1]))
    result = write(gate, " harmless note")
    assert result.verdict == "allow"
    assert result.reasons == []
    gate.close()


# C12: the Presidio comparison's custom arm must mirror every gate
# credential pattern, not a subset.

def test_presidio_custom_patterns_cover_policy_credentials():
    from benchmark.presidio_compare import GATE_CREDENTIAL_PATTERNS

    policy_names = {pattern.name for pattern in Policy.load("policies/default.yaml").credentials}
    assert policy_names <= set(GATE_CREDENTIAL_PATTERNS)
