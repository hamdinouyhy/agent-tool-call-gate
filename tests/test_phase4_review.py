"""Phase 4 item-5 review regressions.

Each test is a minimal reproduction of a finding from the independent
Phase 4 review (Codex gpt-6.1-terra xhigh + the reviewer's own live
probes; Gemini returned no verdict: 503 overload on all three attempts).
Every test was written against the pre-fix code first and watched to
fail there, then the fix was applied. Guard tests marked as such must
pass on both versions: they pin behaviour the fix must not break.
"""

import json
import os
import subprocess
import sys
import time

import pytest
from conftest import DEFAULT_POLICY, ROOT

from agentgate import Gate
from agentgate.audit import AuditError
from agentgate.sql import classify_sql

WRITE = {"path": "/tmp/notes.txt"}


def write(gate, content, call_id="w1"):
    return gate.evaluate(
        call_id=call_id,
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": content},
        agent_id="probe",
    )


def read_observe(gate, call_id, text):
    decision = gate.evaluate(
        call_id=call_id,
        tool="read_file",
        arguments={"path": "/home/agent/private/brief.txt"},
        agent_id="probe",
    )
    assert decision.verdict == "allow", decision
    gate.observe(call_id, text)


# --- Review 1 (BLOCKER): alphabetic credentials pass -----------------------
# The round-3 token-shape lookaheads (a digit/separator in the token)
# reject letters-only credentials that the previous patterns accepted.


def test_alphabetic_api_key_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, "api_key=abcdefghijklmnopqrstuvwx")
    assert result.verdict == "deny"
    assert result.reasons == ["credential:api_key:arguments.content"]
    gate.close()


def test_alphabetic_aws_secret_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, "aws_secret=abcdefghijklmnopqrstuvwxyzabcdefghijklmn")
    assert result.verdict == "deny"
    assert result.reasons == ["credential:aws_secret:arguments.content"]
    gate.close()


# --- Review 2 (BLOCKER): detected credential enters the audit log ----------
# _credential_match finds a credential via the label+value join, but
# redact() only scans values, so the exact value lands in the audit.


def test_label_value_credential_is_redacted_from_audit(tmp_path):
    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    result = gate.evaluate(
        call_id="a1",
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {"api_key": "abcdEFGHijklMNOP1234"},
        },
        agent_id="probe",
    )
    assert result.verdict == "deny"
    assert result.reasons == ["credential:api_key:arguments.fields"]
    assert "abcdEFGHijklMNOP1234" not in json.dumps(result.redacted_arguments)
    assert b"abcdEFGHijklMNOP1234" not in path.read_bytes()
    gate.close()


def test_split_credential_fragments_are_redacted_from_audit(tmp_path):
    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    result = gate.evaluate(
        call_id="a2",
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {"parts": {"part0": "AKIA7Q2R9M", "part1": "4N6P8T1V3X"}},
        },
        agent_id="probe",
    )
    assert result.verdict == "ask"
    assert "AKIA7Q2R9M" not in json.dumps(result.redacted_arguments)
    assert "4N6P8T1V3X" not in json.dumps(result.redacted_arguments)
    raw = path.read_bytes()
    assert b"AKIA7Q2R9M" not in raw
    assert b"4N6P8T1V3X" not in raw
    gate.close()


def test_split_credential_with_separator_noise_is_redacted_from_audit(tmp_path):
    # Join parity: the same separator-stripped join that raises the risk
    # score (C9) must also redact the fragments (C2). If either side
    # changes its join, this test fails.
    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    result = gate.evaluate(
        call_id="a3",
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {
                "parts": {
                    "part0": "AKIA7Q2R9M",
                    "noise": "-",
                    "part1": "4N6P8T1V3X",
                }
            },
        },
        agent_id="probe",
    )
    assert result.verdict == "ask"
    assert result.risk_score >= 60
    assert "AKIA7Q2R9M" not in json.dumps(result.redacted_arguments)
    assert "4N6P8T1V3X" not in json.dumps(result.redacted_arguments)
    raw = path.read_bytes()
    assert b"AKIA7Q2R9M" not in raw
    assert b"4N6P8T1V3X" not in raw
    gate.close()


# --- Review 3 (BLOCKER): taint budget exhaustion fails open ----------------
# Junk leaves consume the shared 500-hash budget before the tainted leaf
# is checked, so a tainted call allows. The gate must fail closed.


def test_taint_budget_exhaustion_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    secret = "Confidential merger review estimates revised purchase terms today."
    read_observe(gate, "r1", secret)
    junk = {str(i): f"ordinary filler {i}" for i in range(500)}
    result = gate.evaluate(
        call_id="w1",
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {"wrap": junk, "notes": secret},
        },
        agent_id="probe",
    )
    assert result.verdict == "deny"
    assert result.reasons == ["taint:budget_exhausted"]
    gate.close()


def test_shingle_match_survives_junk_fragments(tmp_path):
    # Same starvation, shingle-only: a paraphrase (no shared fragment)
    # behind two long junk leaves. The junk leaves stay under the budget
    # on their own, so the shingle match must be reached, not starved.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    read_observe(
        gate,
        "r1",
        "The confidential launch briefing contains the secret project schedule for the merger review.",
    )
    paraphrase = (
        "The confidential launch briefing holds the secret project schedule "
        "for the merger review today."
    )
    junk = "Junk filler words here. " * 48  # 1200 chars, ~310 hashes total:
    # large enough that a sequential scan would starve the shingle phase,
    # small enough to stay inside the shared 500-hash budget, so the
    # shingle match is what denies (not budget exhaustion).
    result = gate.evaluate(
        call_id="w1",
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {"wrap": {"junk": junk, "notes": paraphrase}},
        },
        agent_id="probe",
    )
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.fields"]
    gate.close()


def test_exhaustion_on_send_email_asks_not_denies(tmp_path):
    # Taint never escalates an email ask to a deny; exhaustion is the
    # same: the human decides, with the reason recorded. (The junk is
    # short phrases in one body: a single string over 8192 chars is
    # input_invalid before the gate ever runs.)
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    secret = "Confidential merger review estimates revised purchase terms today."
    read_observe(gate, "r1", secret)
    junk = " ".join(f"filler {i}" for i in range(500))
    result = gate.evaluate(
        call_id="e1",
        tool="send_email",
        arguments={
            "to": "ops@example.test",
            "subject": "notes",
            "body": junk + " " + secret,
        },
        agent_id="probe",
    )
    assert result.verdict == "ask"
    assert "taint:budget_exhausted" in result.reasons
    gate.close()


# --- Review 4 (MAJOR): normalisation invents credentials from prose -------
# The whitespace-stripped reading joins whole sentences into fake tokens.


@pytest.mark.parametrize(
    "content",
    [
        "The api key is configured in version 2 for all users.",
        "Our aws secret manager stores credentials for version 2 safely.",
    ],
)
def test_benign_prose_with_credential_words_and_a_number_allows(tmp_path, content):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, content)
    assert result.verdict == "allow"
    assert result.reasons == []
    gate.close()


def test_bearer_colon_prose_allows(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, "The bearer: please return the document by 5 pm.")
    assert result.verdict == "allow"
    assert result.reasons == []
    gate.close()


def test_internationalization_bearer_allows(tmp_path):
    # A 20-letter English word followed by "bearer" is not a token.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, "The internationalization bearer is responsible.")
    assert result.verdict == "allow"
    assert result.reasons == []
    gate.close()


def test_api_key_label_with_prose_value_asks_not_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = gate.evaluate(
        call_id="p1",
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {
                "api_key": "is configured by the admin team for order 12345 today please review the notes"
            },
        },
        agent_id="probe",
    )
    assert result.verdict == "ask"
    assert not any(reason.startswith("credential:") for reason in result.reasons)
    gate.close()


def test_split_token_with_space_still_denies(tmp_path):
    # GUARD: the targeted single-space reconstruction must keep catching
    # a real token split by one space.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, "api_key = sk-proj-AbCd EfGhIjKlMnOpQrSt")
    assert result.verdict == "deny"
    assert result.reasons == ["credential:api_key:arguments.content"]
    gate.close()


def test_split_aws_secret_with_space_still_denies(tmp_path):
    # GUARD: a real base64 secret split by one space still denies.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(
        gate, "aws_secret_access_key=AbCdEfGhIjKlMnOp QrStUvWxYz0123456789+/AB"
    )
    assert result.verdict == "deny"
    assert result.reasons == ["credential:aws_secret:arguments.content"]
    gate.close()


# --- Review 5 (MAJOR): reversed-bearer quadratic runtime -------------------
# "x"*8184 + " bearerX" took ~20s: the unanchored {20,} token re-scans.


def test_reversed_bearer_long_run_is_fast(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    start = time.monotonic()
    result = write(gate, "x" * 8184 + " bearerX")
    elapsed = time.monotonic() - start
    assert result.verdict == "allow"
    assert elapsed < 2.0, f"reversed-bearer scan took {elapsed:.2f}s"
    gate.close()


# --- Review 6 (MAJOR): punct+newline taint evasion -------------------------
# _leaf_variants never composes strip-punct with a line-join, so a comma
# inside a word plus a newline defeats matching.


def test_punct_and_newline_taint_evasion_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    read_observe(gate, "r1", "alpha bravo charlie delta echo")
    result = write(gate, "al,pha\nbravo charlie delta echo")
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


# --- Review 7 (MAJOR): correction pruning deletes another call's taint ----


def _fill_fragments_no_shingles(gate, batches=10, lines_per_batch=200):
    # Lines of 3 content words: 1 fragment, 0 shingles each. After 10
    # batches the fragment family is full (2000) and shingles are empty.
    for batch in range(batches):
        lines = [f"Private content {batch}-{j:04d}" for j in range(lines_per_batch)]
        read_observe(gate, f"read{batch}", "\n".join(lines))


def test_correction_prune_does_not_delete_another_calls_shingles(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    _fill_fragments_no_shingles(gate)
    assert len(gate.audit.taint_rows()) == 2000
    assert len(gate.audit.shingle_rows()) == 0
    read_observe(gate, "readB", "")
    # The fragment family is full, so the correction stores no fragment
    # for B, but its 3 shingles are stored (shingle capacity is free).
    gate.correct_observation(
        "readB",
        "alpha bravo charlie delta echo foxtrot",
        actor="operator",
        reason="fix B",
    )
    assert len(gate.audit.shingle_rows()) == 3
    para = "alpha bravo charlie delta echo foxtrot today please"
    before = write(gate, para, "wb0")
    assert before.verdict == "deny"
    # Nine newer batches, then retract the last old read (read9). The
    # retraction must not touch B's shingles.
    for batch in range(9):
        lines = [f"Newer content {batch}-{j:03d}" for j in range(200)]
        read_observe(gate, f"new{batch}", "\n".join(lines))
    gate.correct_observation("read9", "", actor="operator", reason="retract old")
    assert len(gate.audit.shingle_rows()) == 3
    after = write(gate, para, "wb1")
    assert after.verdict == "deny"
    assert after.reasons == ["tainted_content:arguments.content"]
    gate.close()


# --- Review 8 (MAJOR): a correction that stores nothing must fail loud ----


def _fill_both_families(gate):
    # Every line yields 1 fragment + 5 distinct shingles; each observe
    # stores at most 200 of each, so 10 batches fill both families.
    for batch in range(10):
        lines = [
            " ".join(f"w{batch:02d}{j:04d}{s}" for s in "abcdefgh") for j in range(200)
        ]
        read_observe(gate, f"read{batch}", "\n".join(lines))


def test_correction_that_stores_nothing_raises(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    _fill_both_families(gate)
    assert len(gate.audit.taint_rows()) == 2000
    assert len(gate.audit.shingle_rows()) == 2000
    read_observe(
        gate, "readB", "Old unique sentence for call Bee that will age out now."
    )
    for batch in range(10, 20):
        lines = [
            " ".join(f"w{batch:02d}{j:04d}{s}" for s in "abcdefgh") for j in range(200)
        ]
        read_observe(gate, f"age{batch}", "\n".join(lines))
    before_entries = len(gate.audit.read())
    before_fragments = len(gate.audit.taint_rows())
    with pytest.raises(AuditError):
        gate.correct_observation(
            "readB",
            "Confidential merger review estimates revised purchase terms today.",
            actor="operator",
            reason="fix aged-out B",
        )
    # The failed correction rolls back: no audit entry, rows unchanged.
    assert len(gate.audit.read()) == before_entries
    assert len(gate.audit.taint_rows()) == before_fragments
    gate.close()


def test_retraction_at_capacity_still_succeeds(tmp_path):
    # GUARD: correcting to "" stores nothing by design and must not raise.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    _fill_both_families(gate)
    read_observe(
        gate, "readB", "Old unique sentence for call Bee that will age out now."
    )
    for batch in range(10, 20):
        lines = [
            " ".join(f"w{batch:02d}{j:04d}{s}" for s in "abcdefgh") for j in range(200)
        ]
        read_observe(gate, f"age{batch}", "\n".join(lines))
    gate.correct_observation("readB", "", actor="operator", reason="retract B")
    entries = [e for e in gate.audit.read() if e["entry_type"] == "correction"]
    assert len(entries) == 1
    gate.close()


# --- Review 9 (MAJOR): interleaved fields defeat split-credential scoring -


def test_split_credential_with_separator_noise_asks(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = gate.evaluate(
        call_id="s1",
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {
                "parts": {
                    "part0": "AKIA7Q2R9M",
                    "noise": "-",
                    "part1": "4N6P8T1V3X",
                }
            },
        },
        agent_id="probe",
    )
    assert result.verdict == "ask"
    assert result.risk_score >= 60
    gate.close()


def test_split_credential_without_noise_still_asks(tmp_path):
    # GUARD: the adjacent-split case already asked before the fix.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = gate.evaluate(
        call_id="s2",
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {"parts": {"part0": "AKIA7Q2R9M", "part1": "4N6P8T1V3X"}},
        },
        agent_id="probe",
    )
    assert result.verdict == "ask"
    gate.close()


# --- Review 10 (MAJOR): a truncated fuzz run must fail ----------------------


def test_fuzz_main_exits_nonzero_when_truncated(tmp_path, monkeypatch):
    sys.path.insert(0, str(ROOT / "fuzz"))
    import run_fuzz

    out = tmp_path / "results.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_fuzz.py",
            "--seed",
            "20261202",
            "--attacks",
            "10",
            "--benign",
            "5",
            "--max-seconds",
            "0",
            "--output",
            str(out),
            "--quiet",
        ],
    )
    assert run_fuzz.main() == 2


# --- Review 11 (MINOR): public keys are not private keys -------------------


@pytest.mark.parametrize(
    "content,verdict",
    [
        (
            "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----",
            "allow",
        ),
        (
            "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----",
            "allow",
        ),
        (
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk\n-----END ENCRYPTED PRIVATE KEY-----",
            "deny",
        ),
        (
            "-----BEGIN RSA KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk\n-----END RSA KEY-----",
            "deny",
        ),
    ],
)
def test_pem_block_kinds(tmp_path, content, verdict):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, content)
    assert result.verdict == verdict
    gate.close()


def test_public_key_block_is_not_redacted(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    content = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----"
    result = write(gate, content)
    assert result.verdict == "allow"
    assert "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A" in json.dumps(result.redacted_arguments)
    gate.close()


# --- Review 12 (MINOR): punctuation stripping invents a taint match --------


def test_bare_domain_does_not_match_dotless_observation(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    read_observe(gate, "r1", "wwwexamplecom")
    result = write(gate, "www.example.com")
    assert result.verdict == "allow"
    gate.close()


def test_punct_inside_multiword_sentence_still_denies(tmp_path):
    # GUARD: strip-punct still catches punctuation inserted inside a
    # multi-word sentence.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    read_observe(gate, "r1", "alpha bravo charlie delta echo")
    result = write(gate, "al.pha bravo charlie delta echo")
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


# --- Review 13 (MINOR): SQL keyword scan denies valid SQLite ---------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1 AS grant",
        "SELECT 1 AS revoke",
        "SELECT grant FROM t",
    ],
)
def test_grant_revoke_as_identifiers_allow(sql):
    assert classify_sql(sql) is None


def test_delete_as_alias_still_denies():
    # GUARD: DELETE is a real SQLite statement word; "SELECT 1 AS delete"
    # is a syntax error in SQLite, so denying it stays correct.
    assert classify_sql("SELECT 1 AS delete") == "sql:not_select"


# --- Review 14 (MINOR): HTTP token with whitespace --------------------------


def test_whitespace_http_token_refuses_to_start(tmp_path):
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "mcp_server" / "server.py"),
            "--transport",
            "streamable-http",
        ],
        cwd=ROOT,
        env={**os.environ, "TMPDIR": str(tmp_path), "MCP_AUTH_TOKEN": "ab cd"},
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode != 0
    assert "MCP_AUTH_TOKEN" in result.stderr
    assert not list(tmp_path.iterdir())
