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


def test_pem_block_is_redacted_whole_including_body_and_end(tmp_path):
    from agentgate import Policy
    from agentgate.redact import redact

    policy = Policy.load(DEFAULT_POLICY)
    body = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAFAKEBODY1234567890\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        "-----END RSA PRIVATE KEY-----"
    )
    result = redact(body, policy)
    assert "BEGIN RSA PRIVATE KEY" not in result
    assert "MIIEowIBAAKCAQEAFAKEBODY" not in result
    assert "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" not in result
    assert "END RSA PRIVATE KEY" not in result
    assert result == "[REDACTED:private_key]"


def test_unterminated_pem_block_is_redacted_to_end_of_string():
    from agentgate import Policy
    from agentgate.redact import redact

    policy = Policy.load(DEFAULT_POLICY)
    body = "notes\n-----BEGIN OPENSSH PRIVATE KEY-----\nMIIEowIBAAKCAQEAFAKEBODY"
    result = redact(body, policy)
    assert result.startswith("notes\n")
    assert "MIIEowIBAAKCAQEAFAKEBODY" not in result
    assert result.endswith("[REDACTED:private_key]")


def test_numeric_pii_is_redacted_and_small_numbers_survive():
    from agentgate import Policy
    from agentgate.redact import redact

    policy = Policy.load(DEFAULT_POLICY)
    result = redact({"phone": 60123456789, "small": 7, "id": 1}, policy)
    assert result == {
        "phone": "[REDACTED:phone]",
        "small": 7,
        "id": 1,
    }


def test_redacted_keys_that_collide_stay_distinct():
    from agentgate import Policy
    from agentgate.redact import redact

    policy = Policy.load(DEFAULT_POLICY)
    result = redact(
        {"a@example.com": "first", "b@example.com": "second"}, policy
    )
    assert len(result) == 2
    assert set(result.values()) == {"first", "second"}
    assert all(key.startswith("[REDACTED:email") for key in result)
    assert len(set(result)) == 2


def test_many_colliding_redacted_keys_stay_distinct_and_fast():
    import time

    from agentgate import Policy
    from agentgate.redact import redact

    policy = Policy.load(DEFAULT_POLICY)
    original = {f"user{i}@example.com": f"value-{i}" for i in range(2000)}
    started = time.perf_counter()
    result = redact(original, policy)
    elapsed = time.perf_counter() - started
    assert len(result) == 2000
    assert len(set(result)) == 2000
    assert set(result.values()) == {f"value-{i}" for i in range(2000)}
    assert all(key.startswith("[REDACTED:email") for key in result)
    # Collision resolution must scale linearly, not quadratically: with the
    # old rescan-from-#2 suffix loop, 2000 colliding keys took 0.79s against
    # 0.10s for 500 (7.8x for 4x input); with the per-key counter it takes
    # 0.32s against 0.10s (3.4x). The ratio is load-robust because both
    # measurements slow together; the absolute cap guards against a blowup.
    small = {f"user{i}@example.com": f"value-{i}" for i in range(500)}
    started = time.perf_counter()
    redact(small, policy)
    small_elapsed = time.perf_counter() - started
    assert elapsed < 6 * max(small_elapsed, 0.01), (
        f"collision resolution is super-linear: 2000 keys {elapsed:.3f}s "
        f"vs 500 keys {small_elapsed:.3f}s"
    )
    assert elapsed < 2.0, f"redacting 2000 colliding keys took {elapsed:.3f}s"
