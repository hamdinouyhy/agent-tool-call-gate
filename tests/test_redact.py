import json

from conftest import DEFAULT_POLICY


def test_recursively_redacts_keys_values_and_flat_serialized_text():
    from agentgate import Policy
    from agentgate.redact import redact

    policy = Policy.load(DEFAULT_POLICY)
    original = {
        "aisha@example.com": [
            "Contact bob@example.com or +60123456789",
            '{"key":"AKIAIOSFODNN7EXAMPLE"}',
            7,
        ]
    }
    result = redact(original, policy)
    encoded = json.dumps(result)
    for secret in (
        "aisha@example.com",
        "bob@example.com",
        "+60123456789",
        "AKIAIOSFODNN7EXAMPLE",
    ):
        assert secret not in encoded
    assert "[REDACTED:email]" in encoded
    assert "[REDACTED:aws_access_key]" in encoded
    assert original["aisha@example.com"][2] == 7


def test_replaces_every_match_in_string_and_sanitises_length():
    from agentgate import Policy
    from agentgate.redact import redact, sanitise

    policy = Policy.load(DEFAULT_POLICY)
    text = "a@b.com and c@d.com " + "x" * 300
    assert redact(text, policy).count("[REDACTED:email]") == 2
    assert len(sanitise(text, policy, max_length=30)) <= 30
    assert "a@b.com" not in sanitise(text, policy, max_length=30)


def test_redaction_does_not_rescan_its_own_placeholder(policy_factory):
    from agentgate import Policy
    from agentgate.redact import redact

    path = policy_factory(
        lambda p: p["pii"].append(
            {"name": "placeholder_word", "pattern": "aws_access_key"}
        )
    )
    assert (
        redact("AKIAIOSFODNN7EXAMPLE", Policy.load(path)) == "[REDACTED:aws_access_key]"
    )


def test_overlapping_pii_and_credential_are_both_covered(policy_factory):
    from agentgate import Policy
    from agentgate.redact import redact

    path = policy_factory(
        lambda p: p["pii"].append({"name": "whole", "pattern": "XXAKIA[0-9A-Z]{16}YY"})
    )
    assert (
        redact("XXAKIAIOSFODNN7EXAMPLEYY", Policy.load(path))
        == "[REDACTED:aws_access_key]"
    )


def test_expanded_redaction_is_capped_in_decision_and_audit(tmp_path, policy_factory):
    from agentgate import Gate

    path = policy_factory(lambda p: p["pii"].append({"name": "letter", "pattern": "x"}))
    gate = Gate(path, tmp_path / "cap.db")
    decision = gate.evaluate(tool="read_file", arguments={"path": "x" * 8000})
    assert len(decision.redacted_arguments["path"]) <= 8192
    row = gate.audit.read()[0]
    assert len(json.loads(row["arguments_redacted"])["path"]) <= 8192
    gate.close()
