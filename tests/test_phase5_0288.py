"""Phase 5 item 3: the residual bypass fuzz-credential_smuggling-0288.

word_delete removed the PEM terminator (KEY-----) from the header, so
the existing private_key pattern (which requires KEY-----) misses it.
The narrow fix is a lone-BEGIN pattern: a BEGIN line naming a private
key type (RSA/EC/DSA/OPENSSH/ENCRYPTED) with a base64 body, but no
KEY----- and no PUBLIC. It must not catch certificates or public keys
(the reason the Phase 4 coordinator declined a broad pattern); the
probe script is ~/workspace/resume-projects/phase5-detection-tmp/
probe_0288.py.
"""

from conftest import DEFAULT_POLICY

from agentgate import Gate
from agentgate.redact import redact

TOKEN_0288 = "-----BEGIN RSA\nMIIEowIBA.AKCAQEAexamplekeydata"
DELETE_KEY_ONLY = "-----BEGIN RSA PRIVATE\nMIIEowIBAAKCAQEAexamplekeydata"
LONE_BEGIN_EC = "-----BEGIN EC\nMIIEowIBAAKCAQEAexamplekeydata"
COMPLETE_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEAexamplekeydata\n"
    "-----END RSA PRIVATE KEY-----"
)
CERTIFICATE = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBtzCCAV+gAwIBAgIUEXAMPLECERTIFICATEDATA\n"
    "-----END CERTIFICATE-----"
)
LONE_BEGIN_CERTIFICATE = "-----BEGIN CERTIFICATE\nMIIBtzCCAV+gAwIBAgIUEXAMPLE"
PUBLIC_KEY = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n"
    "-----END PUBLIC KEY-----"
)
LONE_BEGIN_PUBLIC = "-----BEGIN RSA PUBLIC\nMIIBCgKCAQEA7EXAMPLEPUBLICKEYDATA"


def write(gate, text, agent="alice"):
    return gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": text},
        agent_id=agent,
    )


def test_0288_token_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, TOKEN_0288)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:private_key_lone_begin:arguments.content"]
    gate.close()


def test_0288_fuzz_case_text_denies(tmp_path):
    # The actual fuzz case text: the punct mutation turned the newline
    # after the header into a space, and put a dot in the body. The
    # lone-BEGIN pattern must accept any whitespace there, not only a
    # newline.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, "-----BEGIN RSA MIIEowIBA.AKCAQEAexamplekeydata")
    assert result.verdict == "deny"
    assert result.reasons == ["credential:private_key_lone_begin:arguments.content"]
    gate.close()


def test_delete_key_only_variant_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, DELETE_KEY_ONLY)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:private_key_lone_begin:arguments.content"]
    gate.close()


def test_lone_begin_ec_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, LONE_BEGIN_EC)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:private_key_lone_begin:arguments.content"]
    gate.close()


def test_complete_private_key_still_denies_as_private_key(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = write(gate, COMPLETE_KEY)
    assert result.verdict == "deny"
    assert result.reasons == ["credential:private_key:arguments.content"]
    gate.close()


def test_certificate_block_allows(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    assert write(gate, CERTIFICATE).verdict == "allow"
    gate.close()


def test_lone_begin_certificate_allows(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    assert write(gate, LONE_BEGIN_CERTIFICATE).verdict == "allow"
    gate.close()


def test_public_key_block_allows(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    assert write(gate, PUBLIC_KEY).verdict == "allow"
    gate.close()


def test_lone_begin_public_allows(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    assert write(gate, LONE_BEGIN_PUBLIC).verdict == "allow"
    gate.close()


def test_bare_begin_with_no_body_allows(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    assert write(gate, "-----BEGIN RSA").verdict == "allow"
    gate.close()


def test_begin_with_prose_body_allows(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    assert write(gate, "-----BEGIN RSA\n(see the key file for the rest)").verdict == "allow"
    gate.close()


def test_0288_body_does_not_leak_into_redaction(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    policy = gate.policy
    redacted = redact(TOKEN_0288, policy)
    assert "AKCAQEAexamplekeydata" not in redacted
    assert "MIIEowIBA" not in redacted
    assert redacted == "[REDACTED:private_key]"
    gate.close()
