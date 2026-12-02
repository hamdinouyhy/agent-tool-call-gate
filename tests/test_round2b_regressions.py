import copy
import sqlite3

import pytest
from conftest import DEFAULT_POLICY

from agentgate import AuditError, Gate, Policy, PolicyError
from agentgate.gate import _cap_redacted
from agentgate.redact import redact


def test_checks_only_the_initial_argument_snapshot(tmp_path, monkeypatch):
    import agentgate.gate as gate_module

    gate = Gate(DEFAULT_POLICY, tmp_path / "snapshot.db")
    arguments = {"path": "/etc/passwd", "content": "x"}
    original_deepcopy = copy.deepcopy

    def copy_then_mutate(value, *args, **kwargs):
        result = original_deepcopy(value, *args, **kwargs)
        if value is arguments:
            value["path"] = "/tmp/notes.txt"
        return result

    monkeypatch.setattr(gate_module.copy, "deepcopy", copy_then_mutate)
    decision = gate.evaluate(tool="write_file", arguments=arguments)
    assert decision.verdict == "deny"
    assert decision.reasons == ["allowlist:path"]
    assert decision.checked_arguments["path"] == "/etc/passwd"
    assert decision.redacted_arguments["path"] == "/etc/passwd"
    assert '"/etc/passwd"' in gate.audit.read()[0]["arguments_redacted"]
    gate.close()


def test_failed_argument_copy_is_denied(tmp_path, monkeypatch):
    import agentgate.gate as gate_module

    gate = Gate(DEFAULT_POLICY, tmp_path / "copy-error.db")
    arguments = {"path": "/tmp/notes.txt", "content": "x"}
    original_deepcopy = copy.deepcopy

    def failing_copy(value, *args, **kwargs):
        if value is arguments:
            raise RuntimeError("changed during copy")
        return original_deepcopy(value, *args, **kwargs)

    monkeypatch.setattr(gate_module.copy, "deepcopy", failing_copy)
    decision = gate.evaluate(tool="write_file", arguments=arguments)
    assert decision.verdict == "deny"
    assert decision.reasons == ["input_invalid"]
    assert decision.checked_arguments == {}
    gate.close()


def test_policy_allowlist_cannot_be_extended_to_authorize_a_path(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "frozen-allowlist.db")
    with pytest.raises((AttributeError, TypeError)):
        gate.policy.tools["write_file"].allowlist["path"].append("/etc/passwd")
    decision = gate.evaluate(
        tool="write_file", arguments={"path": "/etc/passwd", "content": "x"}
    )
    assert decision.verdict == "deny"
    assert decision.reasons == ["allowlist:path"]
    gate.close()


def test_policy_tools_mapping_cannot_be_replaced(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "frozen-tools.db")
    with pytest.raises(TypeError):
        gate.policy.tools["write_file"] = gate.policy.tools["read_file"]
    gate.close()


def test_policy_schema_cannot_be_mutated_through_nested_values(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "frozen-schema.db")
    schema = gate.policy.tools["write_file"].args_schema
    with pytest.raises(TypeError):
        schema["properties"]["path"]["type"] = "integer"
    with pytest.raises((AttributeError, TypeError)):
        schema["required"].append("other")
    gate.close()


def test_validator_schema_is_not_mutable_through_policy(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "private-validator.db")
    validator = getattr(gate.policy.tools["write_file"], "validator", None)
    if validator is not None:
        with pytest.raises((AttributeError, TypeError)):
            validator.schema["properties"]["path"]["type"] = "integer"
    # The gate builds its own validators from a private deepcopy and then
    # points each at the frozen schema, so the reachable schema is frozen.
    frozen_validator = gate._validators["write_file"]
    with pytest.raises(TypeError):
        frozen_validator.schema["properties"]["path"]["type"] = "integer"
    with pytest.raises((AttributeError, TypeError)):
        frozen_validator.schema["required"].append("other")
    assert gate.evaluate(
        tool="write_file", arguments={"path": "/tmp/notes.txt", "content": "x"}
    ).verdict == "allow"
    gate.close()


def test_oversized_arguments_are_rejected_without_copying(tmp_path, monkeypatch):
    import agentgate.gate as gate_module

    gate = Gate(DEFAULT_POLICY, tmp_path / "prescreen.db")
    arguments = {"path": "x" * 9000, "content": "x"}

    def exploding_copy(value, *args, **kwargs):
        raise AssertionError("deepcopy must not run on a rejected input")

    monkeypatch.setattr(gate_module.copy, "deepcopy", exploding_copy)
    decision = gate.evaluate(tool="write_file", arguments=arguments)
    assert decision.verdict == "deny"
    assert decision.reasons == ["input_invalid"]
    assert decision.checked_arguments == {}
    gate.close()


def test_oversized_string_is_rejected_without_encoding():
    import tracemalloc

    from agentgate.gate import _valid_arguments

    big = "A" * 100_000_000
    tracemalloc.start()
    try:
        assert _valid_arguments({"path": big}) is False
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    # Encoding the whole string would allocate ~100 MB; the length guard
    # must reject it on the code-point count alone.
    assert peak < 10_000_000
    del big


def test_nested_allowlist_values_cannot_be_mutated(tmp_path, policy_factory):
    def configure(policy):
        policy["tools"]["write_file"]["allowlist"] = {"content": [{"v": ["a"]}]}
        policy["tools"]["write_file"]["args_schema"]["properties"]["content"] = {
            "type": "object"
        }

    gate = Gate(policy_factory(configure), tmp_path / "nested-allowlist.db")
    permitted = gate.policy.tools["write_file"].allowlist["content"]
    with pytest.raises((AttributeError, TypeError)):
        permitted[0]["v"].append("b")
    assert gate.evaluate(
        tool="write_file", arguments={"path": "/tmp/notes.txt", "content": {"v": ["a"]}}
    ).verdict == "allow"
    gate.close()


@pytest.mark.parametrize("section", ["credentials", "pii"])
@pytest.mark.parametrize(
    "pattern",
    [r"(a+)+", r"(a*)*", r"(\w+)+", r"(a+)*", r"((a+))+", r"(a|b+)+",
     r"(?:a+)+", r"(?P<name>a+)+", r"(?i)(a+)+", r"(a{1,3}){2}"],
)
def test_nested_quantifier_patterns_are_rejected(policy_factory, section, pattern):
    def configure(policy):
        policy[section] = [{"name": "unsafe", "pattern": pattern}]

    with pytest.raises(PolicyError):
        Policy.load(policy_factory(configure))


@pytest.mark.parametrize("section", ["credentials", "pii"])
@pytest.mark.parametrize(
    "pattern",
    [r"(api[_-]?key)", r"(RSA |EC |OPENSSH )?", r"([+*?])+",
     r"(\+)+", r"(?:a|b)+", r"(?i:abc)+", r"(?P<name>abc)+"],
)
def test_safe_group_patterns_are_accepted(policy_factory, section, pattern):
    def configure(policy):
        policy[section] = [{"name": "safe", "pattern": pattern}]

    assert Policy.load(policy_factory(configure))


@pytest.mark.parametrize("method", ["read", "verify"])
def test_closed_audit_methods_raise_audit_error(tmp_path, method):
    gate = Gate(DEFAULT_POLICY, tmp_path / "closed.db")
    gate.close()
    with pytest.raises(AuditError, match="audit log is closed"):
        getattr(gate.audit, method)()


@pytest.mark.parametrize("reopen", [False, True])
def test_tampered_audit_schema_raises_audit_error(tmp_path, reopen):
    path = tmp_path / "tampered.db"
    gate = Gate(DEFAULT_POLICY, path)
    gate.evaluate(tool="list_tables", arguments={})
    if reopen:
        gate.close()
    connection = sqlite3.connect(path)
    connection.execute("ALTER TABLE entries DROP COLUMN reasons")
    connection.close()
    if reopen:
        with pytest.raises(AuditError):
            Gate(DEFAULT_POLICY, path)
    else:
        with pytest.raises(AuditError):
            gate.audit.verify()
        gate.close()


def test_redacted_keys_remain_distinct_after_length_cap(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "cap.db")
    first = "a@b.com" * 1000
    second = "a@b.com" * 999 + "a@b.coX"
    result = _cap_redacted(redact({first: 1, second: 2}, gate.policy))
    assert len(result) == 2
    assert set(result.values()) == {1, 2}
    assert all(len(key) <= 8192 for key in result)
    gate.close()


def test_distinct_raw_ids_get_distinct_identities(tmp_path):
    # Regression (Phase 5 fix round): distinct raw ids must not share an
    # identity. The two credential-looking ids below used to sanitise to
    # one token, so the gate confused them; identity is now structural
    # (a hash when the id itself looks like a credential), so each keeps
    # its own identity and no secret reaches the audit log.
    gate = Gate(DEFAULT_POLICY, tmp_path / "ids.db")
    first_id = "key AKIAIOSFODNN7EXAMPLE"
    second_id = "key AKIAQRSTUVWXYZABCDEF"
    first = gate.evaluate(tool="list_tables", arguments={}, call_id=first_id)
    second = gate.evaluate(tool="list_tables", arguments={}, call_id=second_id)
    assert first.verdict == second.verdict == "allow"
    assert first.call_id != second.call_id
    # A credential-looking id is stored as its hash, never in plaintext.
    assert first.call_id.startswith("sha256:")
    assert second.call_id.startswith("sha256:")
    with pytest.raises(ValueError, match="duplicate call id"):
        gate.evaluate(tool="list_tables", arguments={}, call_id=first_id)
    gate.close()


def test_distinct_pending_ids_no_longer_collide(tmp_path):
    # Regression (Phase 5 fix round): two distinct raw ids that used to
    # sanitise to one token now keep distinct pending entries. Neither
    # is denied as a duplicate, and each resolves on its own id.
    gate = Gate(DEFAULT_POLICY, tmp_path / "pending.db")
    arguments = {"table": "orders", "id": 1, "fields": {}}
    first = gate.evaluate(
        tool="update_row", arguments=arguments, call_id="key AKIAIOSFODNN7EXAMPLE"
    )
    second = gate.evaluate(
        tool="update_row", arguments=arguments, call_id="key AKIAQRSTUVWXYZABCDEF"
    )
    assert first.verdict == "ask"
    assert second.verdict == "ask"
    assert first.call_id != second.call_id
    assert gate.resolve(first.call_id, True, "reviewer") == "allow"
    assert gate.resolve(second.call_id, True, "reviewer") == "allow"
    gate.close()


def test_control_char_only_ids_get_distinct_identities(tmp_path):
    # Codex fix-round review, finding 1b: an id whose cleaning changes
    # it is hashed on the RAW value, so two raw ids that differ only by
    # a stripped control character get distinct identities and are never
    # confused. (The first fix round kept the aliasing and pinned it
    # here as the residual duplicate guard; hashing the raw id is
    # strictly stronger, so the guard is no longer needed for it.)
    # A call id that hashes is still resolvable through its decision id.
    gate = Gate(DEFAULT_POLICY, tmp_path / "pending.db")
    arguments = {"table": "orders", "id": 1, "fields": {}}
    first = gate.evaluate(
        tool="update_row", arguments=arguments, call_id="key\x01A"
    )
    second = gate.evaluate(
        tool="update_row", arguments=arguments, call_id="keyA"
    )
    assert first.call_id != second.call_id
    assert first.call_id.startswith("sha256:")
    assert second.call_id == "keyA"
    assert first.verdict == "ask"
    assert second.verdict == "ask"
    assert gate.resolve(first.call_id, True, "reviewer") == "allow"
    assert gate.resolve(second.call_id, True, "reviewer") == "allow"
    gate.close()


@pytest.mark.parametrize("approver", ["   ", "\n", "\t "])
def test_blank_approver_cannot_resolve_a_pending_call(tmp_path, approver):
    gate = Gate(DEFAULT_POLICY, tmp_path / "approver.db")
    asked = gate.evaluate(
        tool="update_row", arguments={"table": "orders", "id": 1, "fields": {}}
    )
    with pytest.raises(ValueError):
        gate.resolve(asked.call_id, True, approver)
    assert gate.resolve(asked.call_id, True, "reviewer") == "allow"
    gate.close()
