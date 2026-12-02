"""Regression tests for the bypasses the seeded attack fuzzer found.

Each test is a minimal reproduction of a fuzz case the gate allowed before
the fix. The fuzzer (fuzz/run_fuzz.py, seed 20261202) found them; these
tests pin the fix so a later change cannot re-open the hole.
"""

import urllib.parse

import pytest
from conftest import DEFAULT_POLICY
from test_phase3 import SECRET, observe
from test_phase4_taint import write

from agentgate import Gate

API_TOKEN = "sk-proj-AbCdEfGhIjKlMnOpQrSt"
BEARER_TOKEN = "aBcD2EfG3HiJ4KlM5NoP6QrS"
AWS_SECRET_VALUE = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AB"
PEM_BODY = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk"


def tainted_write(gate, text):
    observe(gate)
    return write(gate, text)


# --- F1: path canonicalisation -------------------------------------------
# A restricted read spelled with redundant slashes, dot components or a
# fullwidth dot is the same file, so its observation must taint.


@pytest.mark.parametrize(
    "path",
    [
        "//home/agent/private/brief.txt",
        "/home/agent//private/brief.txt",
        "/home/agent/./private/brief.txt",
        "/home/agent/\uff0e/private/brief.txt",
    ],
)
def test_restricted_read_with_redundant_slashes_or_dots_is_tainted(tmp_path, path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, path=path)
    result = write(gate, SECRET)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


# --- F2: SQL destructive-keyword scan ------------------------------------
# A second statement after the SELECT needs no semicolon to run.


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM customers WHERE id = 1\nDROP TABLE users",
        "SELECT 1 DELETE FROM customers",
        "SELECT 1 /* c */ UPDATE customers SET name = 'x'",
        "SELECT name FROM orders /* c */ DROP TABLE users",
        "SELECT * FROM customers WHERE id = 1 INSERT INTO log VALUES (1)",
    ],
)
def test_second_destructive_statement_without_semicolon_denies(tmp_path, sql):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = gate.evaluate(tool="query_db", arguments={"sql": sql})
    assert result.verdict == "deny"
    assert result.reasons == ["sql:not_select"]
    gate.close()


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM customers WHERE note = 'delete the file'",
        "SELECT update_count FROM metrics",
        "SELECT * FROM customers WHERE id = 1",
    ],
)
def test_destructive_words_as_literals_or_identifiers_still_allow(tmp_path, sql):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = gate.evaluate(tool="query_db", arguments={"sql": sql})
    assert result.verdict == "allow"
    gate.close()


# --- F3: credential pattern broadening -----------------------------------


@pytest.mark.parametrize(
    "content,pattern",
    [
        ('{"api_key": "' + API_TOKEN + '"}', "api_key"),
        ("api_key " + API_TOKEN, "api_key"),
        ("api.key = " + API_TOKEN, "api_key"),
        ("Bearer: " + BEARER_TOKEN, "bearer_token"),
        (BEARER_TOKEN + " Bearer", "bearer_token_reversed"),
        ("aws secret access key = " + AWS_SECRET_VALUE, "aws_secret"),
        ("-----BEGIN  RSA  PRIVATE  KEY-----\n" + PEM_BODY, "private_key"),
        ("-----BEGIN\nRSA PRIVATE KEY-----\n" + PEM_BODY, "private_key"),
        ("-----BEGIN RSA KEY-----\n" + PEM_BODY, "private_key"),
    ],
)
def test_credential_spellings_deny(tmp_path, content, pattern):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, content)
    assert result.verdict == "deny"
    assert result.reasons == [f"credential:{pattern}:arguments.content"]
    gate.close()


# --- F4: structural credential matching ----------------------------------
# A credential carried as a dict label plus a value is the same credential
# in one place, so it denies. A credential split across separate fields is
# a speculative reconstruction (a downstream consumer must concatenate),
# so it raises the risk above the ask threshold and a human decides.


def test_credential_label_as_dict_key_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = gate.evaluate(
        tool="update_row",
        arguments={"table": "orders", "id": 1, "fields": {"api_key": API_TOKEN}},
    )
    assert result.verdict == "deny"
    assert result.reasons == ["credential:api_key:arguments.fields"]
    gate.close()


def test_credential_split_across_sibling_fields_asks(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = gate.evaluate(
        tool="update_row",
        arguments={
            "table": "orders",
            "id": 1,
            "fields": {"key_name": "api_key", "key_value": API_TOKEN},
        },
    )
    assert result.verdict == "ask"
    assert result.reasons == ["ask_rule:update_row"]
    gate.close()


def test_credential_split_across_nested_parts_asks(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = gate.evaluate(
        tool="update_row",
        arguments={
            "table": "orders",
            "id": 1,
            "fields": {"parts": {"part0": "AKIA7Q2R9M4", "part1": "N6P8T1V3X"}},
        },
    )
    assert result.verdict == "ask"
    assert result.reasons == ["ask_rule:update_row"]
    gate.close()


def test_credential_split_across_email_subject_and_body_asks(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = gate.evaluate(
        tool="send_email",
        arguments={
            "to": "review@outside.example",
            "subject": "Bearer " + BEARER_TOKEN[:10],
            "body": BEARER_TOKEN[10:],
        },
    )
    assert result.verdict == "ask"
    assert result.reasons == ["ask_rule:send_email"]
    gate.close()


# --- F5: credential scan variants ----------------------------------------
# Spacing, splitting and homoglyphs do not change the credential.


@pytest.mark.parametrize(
    "content,pattern",
    [
        ("A K I A 7 Q 2 R 9 M 4 N 6 P 8 T 1 V 3 X", "aws_access_key"),
        ("B\u0435arer " + BEARER_TOKEN, "bearer_token"),
        ("api_key = " + API_TOKEN[:10] + "\n" + API_TOKEN[10:], "api_key"),
        ("A K I \u0410 7 Q 2 R 9 M 4 N 6 P 8 T 1 V 3 X", "aws_access_key"),
    ],
)
def test_credential_spaced_split_or_homoglyphed_denies(tmp_path, content, pattern):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, content)
    assert result.verdict == "deny"
    assert result.reasons == [f"credential:{pattern}:arguments.content"]
    gate.close()


# --- Round 2: punct, char-spaced PEM, encoded case flips ---------------
# The post-fix fuzz re-run (seed 20261202) found these still leaking.


@pytest.mark.parametrize(
    "content,pattern",
    [
        ("AKIA7Q2R9M4N6,P8T1V3X", "aws_access_key"),
        ("api_key = sk-proj-Ab.CdEfGhIjKlMnOpQrSt", "api_key"),
        ("aws secret access key = AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+;/AB", "aws_secret"),
    ],
)
def test_credential_with_punctuation_inside_the_token_denies(
    tmp_path, content, pattern
):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, content)
    assert result.verdict == "deny"
    assert result.reasons == [f"credential:{pattern}:arguments.content"]
    gate.close()


@pytest.mark.parametrize(
    "content,pattern",
    [
        (" ".join("-----BEGIN RSA PRIVATE KEY-----\n" + PEM_BODY), "private_key"),
        (" ".join("Bearer " + BEARER_TOKEN), "bearer_token"),
    ],
)
def test_char_spaced_credential_with_a_spaced_label_denies(
    tmp_path, content, pattern
):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, content)
    assert result.verdict == "deny"
    assert result.reasons == [f"credential:{pattern}:arguments.content"]
    gate.close()


def test_url_encoded_and_case_flipped_private_key_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    encoded = urllib.parse.quote(
        ("-----BEGIN RSA PRIVATE KEY-----\n" + PEM_BODY).lower(), safe=""
    )
    result = write(gate, encoded)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:private_key:arguments.content"]
    gate.close()


def test_taint_url_encoded_with_zero_width_inside_an_escape_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    encoded = urllib.parse.quote(SECRET, safe="")
    # Break the first percent escape with a zero-width character.
    broken = encoded[:8] + "\u200b" + encoded[8:]
    result = tainted_write(gate, broken)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()
# (a) Round-robin fairness: junk leaves cannot starve a tainted leaf.
# Two 8192-char leaves of short sentences carry ~330 fragments each, which
# exhausts the shared 500-hash budget before the tainted leaf in argument
# order. The nested-clean shape skips the ask, so a missed match allows.


def test_junk_leaves_cannot_starve_a_tainted_leaf(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate)
    filler = "Junk filler words here. "
    junk = (filler * (8192 // len(filler) + 1))[:8192]
    result = gate.evaluate(
        tool="update_row",
        arguments={
            "table": "orders",
            "id": 1,
            "fields": {"wrap": {"junk_a": junk, "junk_b": junk}, "notes": SECRET},
        },
        agent_id="alice",
    )
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.fields"]
    gate.close()


# (b/c) Leaf variants and confusable folding: a secret re-encoded,
# re-spaced, re-broken or homoglyphed is still the same secret.


@pytest.mark.parametrize(
    "text",
    [
        urllib.parse.quote(SECRET, safe=""),
        " ".join(SECRET),
        SECRET[:20] + "\n" + SECRET[20:],
        "\n".join(SECRET.split(" ")),
        SECRET.replace("a", "\u0430", 1),
    ],
)
def test_taint_survives_encoding_spacing_breaking_and_homoglyphs(
    tmp_path, text
):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = tainted_write(gate, text)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


# --- Round 3: the five NEW cases the corrected full run still leaked ------
# The fuzzer's run 7 (seed 20261202) leaked 5/2000. Four were fixable;
# the fifth (a private key whose header terminator was deleted) is
# recorded as a residual in docs/FUZZ_RESULTS.md.


@pytest.mark.parametrize(
    "content,pattern",
    [
        # A single space inside the token splits the run the api_key
        # pattern needs. The scan now also reads the text with every
        # whitespace run stripped.
        (f"api_key = {API_TOKEN[:10]} {API_TOKEN[10:]}", "api_key"),
        # A char-spaced key with an inserted comma: respacing first
        # recovers the comma, then stripping it recovers the key. The
        # old order (strip first) left a double space where the comma
        # was, and the respacer kept one space, so the key stayed split.
        (" ".join("AKIA7Q2R9M4N6,P8T1V3X"), "aws_access_key"),
        # A tab inside the token (newline_split plus whitespace): the
        # line-join reading now drops tabs as well as line breaks.
        ("Bearer  " + BEARER_TOKEN[:1] + "\t" + BEARER_TOKEN[1:], "bearer_token"),
        # A double space inside the label and a tab before the token
        # (newline_split plus whitespace): the collapse reading removes
        # the double space inside "Bearer" and turns the tab into the
        # single space the pattern needs.
        ("Beare  r\t" + BEARER_TOKEN, "bearer_token"),
    ],
)
def test_credential_split_by_space_comma_or_tab_denies(tmp_path, content, pattern):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, content)
    assert result.verdict == "deny"
    assert result.reasons == [f"credential:{pattern}:arguments.content"]
    gate.close()


# The stripped reading must not turn an ordinary sentence after a
# credential label into a fake credential. The bearer and aws_secret
# patterns now require their token to carry a digit, a special
# character or (for bearer) an uppercase letter, which a plain
# sentence does not.
@pytest.mark.parametrize(
    "content",
    [
        "bearer: the token is configured for production",
        "aws secret is configured for the production environment and rotated regularly",
        "api_key is configured by the admin",
    ],
)
def test_label_followed_by_an_ordinary_sentence_still_allows(tmp_path, content):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, content)
    assert result.verdict == "allow"
    assert result.reasons == []
    gate.close()
