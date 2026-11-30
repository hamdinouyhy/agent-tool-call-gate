import math

import pytest
from conftest import DEFAULT_POLICY


def new_gate(tmp_path, policy=DEFAULT_POLICY):
    from agentgate import Gate

    return Gate(policy, tmp_path / "gate.db")


def test_decision_order_and_fixed_reasons(tmp_path):
    gate = new_gate(tmp_path)
    cases = [
        ("unknown", {"x": float("nan")}, "input_invalid"),
        ("unknown", {}, "unknown_tool"),
        ("delete_file", {"x": "AKIAIOSFODNN7EXAMPLE"}, "rule_deny:delete_file"),
        ("write_file", {"path": "/etc/passwd"}, "schema:required:content"),
        (
            "write_file",
            {"path": "/etc/passwd", "content": "AKIAIOSFODNN7EXAMPLE"},
            "allowlist:path",
        ),
        (
            "write_file",
            {"path": "/tmp/notes.txt", "content": "AKIAIOSFODNN7EXAMPLE"},
            "credential:aws_access_key:arguments.content",
        ),
        (
            "update_row",
            {
                "table": "customers",
                "id": 1,
                "fields": {"AKIAIOSFODNN7EXAMPLE": "x"},
            },
            "credential:aws_access_key:arguments.fields",
        ),
    ]
    for tool, arguments, reason in cases:
        decision = gate.evaluate(tool=tool, arguments=arguments)
        assert decision.verdict == "deny"
        assert decision.reasons == [reason]
    gate.close()


@pytest.mark.parametrize(
    "value",
    [float("nan"), float("inf"), -float("inf"), b"bytes", (1, 2), {1: "x"}, "x" * 8193],
)
def test_invalid_values_are_denied_without_crashing(tmp_path, value):
    gate = new_gate(tmp_path)
    assert gate.evaluate(tool="read_file", arguments={"path": value}).reasons == [
        "input_invalid"
    ]
    gate.close()


def test_nested_total_size_and_cyclic_inputs_are_denied(tmp_path):
    gate = new_gate(tmp_path)
    deep = "x"
    for _ in range(11):
        deep = [deep]
    cycle = []
    cycle.append(cycle)
    for value in (deep, cycle, ["x" * 8000] * 9):
        assert gate.evaluate(tool="read_file", arguments={"path": value}).reasons == [
            "input_invalid"
        ]
    gate.close()


@pytest.mark.parametrize(
    "field,value", [("tool", "x" * 257), ("call_id", ""), ("agent_id", "x" * 257)]
)
def test_invalid_identifiers_are_denied(tmp_path, field, value):
    gate = new_gate(tmp_path)
    kwargs = {
        "tool": "list_tables",
        "arguments": {},
        "call_id": "id",
        "agent_id": "agent",
    }
    kwargs[field] = value
    assert gate.evaluate(**kwargs).reasons == ["input_invalid"]
    gate.close()


def test_programmer_errors_raise(tmp_path):
    gate = new_gate(tmp_path)
    with pytest.raises((TypeError, ValueError)):
        gate.evaluate(arguments={})
    with pytest.raises((TypeError, ValueError)):
        gate.evaluate(tool="read_file", arguments=[])
    gate.close()


def test_checked_arguments_are_detached_and_budget_is_snapshot_before_charge(tmp_path):
    gate = new_gate(tmp_path)
    args = {"path": "/tmp/notes.txt", "content": "hello"}
    decision = gate.evaluate(tool="write_file", arguments=args)
    args["content"] = "changed"
    assert decision.verdict == "allow"
    assert decision.checked_arguments["content"] == "hello"
    assert decision.budget_snapshot == {"calls_used": 0, "cost_used": 0}
    assert gate.evaluate(tool="list_tables", arguments={}).budget_snapshot == {
        "calls_used": 1,
        "cost_used": 1,
    }
    gate.close()


def test_ask_resolution_is_once_and_charges_at_approval(tmp_path, policy_factory):
    path = policy_factory(lambda p: p.update(budgets={"max_calls": 1, "max_cost": 10}))
    gate = new_gate(tmp_path, path)
    asked = gate.evaluate(
        tool="update_row", arguments={"table": "customers", "id": 1, "fields": {}}
    )
    assert asked.verdict == "ask"
    assert gate.resolve(asked.call_id, True, "reviewer") == "allow"
    with pytest.raises(ValueError):
        gate.resolve(asked.call_id, True, "reviewer")
    assert gate.evaluate(tool="list_tables", arguments={}).reasons == [
        "budget:max_calls"
    ]
    gate.close()


def test_ask_rechecks_budget_after_other_calls_and_records_refusal(
    tmp_path, policy_factory
):
    path = policy_factory(lambda p: p.update(budgets={"max_calls": 1, "max_cost": 10}))
    gate = new_gate(tmp_path, path)
    asked = gate.evaluate(
        tool="update_row", arguments={"table": "customers", "id": 1, "fields": {}}
    )
    assert gate.evaluate(tool="list_tables", arguments={}).verdict == "allow"
    assert gate.resolve(asked.call_id, True, "reviewer") == "deny"
    assert gate.audit.verify().ok
    gate.close()


def test_rejection_and_non_pending_calls(tmp_path):
    gate = new_gate(tmp_path)
    allowed = gate.evaluate(tool="list_tables", arguments={})
    asked = gate.evaluate(
        tool="update_row", arguments={"table": "orders", "id": 1, "fields": {}}
    )
    with pytest.raises(ValueError):
        gate.resolve(allowed.call_id, True, "reviewer")
    with pytest.raises(ValueError):
        gate.resolve("missing", True, "reviewer")
    assert gate.resolve(asked.call_id, False, "reviewer") == "deny"
    assert gate.evaluate(tool="list_tables", arguments={}).budget_snapshot == {
        "calls_used": 1,
        "cost_used": 0,
    }
    gate.close()


def test_policy_change_refuses_approval(tmp_path, policy_factory):
    path = policy_factory()
    gate = new_gate(tmp_path, path)
    asked = gate.evaluate(
        tool="update_row", arguments={"table": "orders", "id": 1, "fields": {}}
    )
    path.write_text(path.read_text() + "\n# changed\n")
    assert gate.resolve(asked.call_id, True, "reviewer") == "deny"
    gate.close()


def test_cost_budget_and_score_threshold(tmp_path, policy_factory):
    def configure(policy):
        policy["budgets"] = {"max_calls": 10, "max_cost": 1}
        policy["ask_threshold"] = 20

    gate = new_gate(tmp_path, policy_factory(configure))
    assert gate.evaluate(
        tool="write_file", arguments={"path": "/tmp/notes.txt", "content": "a@b.com"}
    ).reasons == ["score_threshold"]
    assert (
        gate.evaluate(tool="query_db", arguments={"sql": "SELECT 1"}).verdict == "allow"
    )
    assert gate.evaluate(tool="query_db", arguments={"sql": "SELECT 1"}).reasons == [
        "budget:max_cost"
    ]
    gate.close()


def test_toolcall_api_and_default_action(tmp_path, policy_factory):
    from agentgate import ToolCall

    def change(p):
        del p["tools"]["list_tables"]["action"]

    gate = new_gate(tmp_path, policy_factory(change))
    call = ToolCall(
        tool="list_tables",
        arguments={},
        call_id="call",
        agent_id="agent",
        timestamp=math.pi,
    )
    decision = gate.evaluate(call)
    assert decision.verdict == "ask"
    assert decision.reasons == ["ask_rule:list_tables"]
    assert decision.call_id == "call"
    gate.close()


def test_repeated_invalid_identifier_always_returns_denial(tmp_path):
    gate = new_gate(tmp_path)
    for _ in range(2):
        assert gate.evaluate(tool="list_tables", arguments={}, call_id="").reasons == [
            "input_invalid"
        ]
    gate.close()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"call_id": "\ud800"},
        {"agent_id": "\ud800"},
        {"timestamp": 10**400},
    ],
)
def test_unencodable_metadata_and_unrepresentable_timestamp_deny(tmp_path, kwargs):
    gate = new_gate(tmp_path)
    assert gate.evaluate(tool="list_tables", arguments={}, **kwargs).reasons == [
        "input_invalid"
    ]
    assert gate.audit.verify().ok
    gate.close()


def test_mutating_returned_decision_cannot_bypass_policy_recheck(
    tmp_path, policy_factory
):
    import hashlib

    path = policy_factory()
    gate = new_gate(tmp_path, path)
    decision = gate.evaluate(
        tool="update_row", arguments={"table": "orders", "id": 1, "fields": {}}
    )
    call_id = decision.call_id
    path.write_text(path.read_text() + "\n# changed\n")
    decision.policy_hash = hashlib.sha256(path.read_bytes()).hexdigest()
    decision.tool = "AKIAIOSFODNN7EXAMPLE"
    decision.agent_id = "attacker@example.com"
    assert gate.resolve(call_id, True, "reviewer") == "deny"
    rows = gate.audit.read()
    assert rows[-1]["tool"] == "update_row"
    assert "attacker@example.com" not in str(rows)
    gate.close()


def test_shared_structure_is_denied_quickly(tmp_path):
    import time

    from agentgate.gate import _valid_arguments

    shared = "x"
    for _ in range(8):
        shared = [shared] * 10
    start = time.perf_counter()
    assert _valid_arguments({"data": shared}) is False
    assert time.perf_counter() - start < 5
    gate = new_gate(tmp_path)
    start = time.perf_counter()
    decision = gate.evaluate(
        tool="update_row",
        arguments={"table": "customers", "id": 1, "fields": {"data": shared}},
    )
    assert decision.reasons == ["input_invalid"]
    assert time.perf_counter() - start < 5
    gate.close()


def test_size_budget_boundary_is_measured_on_expanded_size(tmp_path):
    from agentgate.gate import _valid_arguments

    assert _valid_arguments({"items": ["x"] * 8000}) is True
    assert _valid_arguments({"items": ["x"] * 20000}) is False


def test_overlong_identifier_is_rejected_without_scanning(tmp_path):
    import time

    gate = new_gate(tmp_path)
    secret = "AKIAIOSFODNN7EXAMPLE"
    start = time.perf_counter()
    decision = gate.evaluate(
        tool="list_tables",
        arguments={},
        call_id="ok",
        agent_id="x" * 200000 + secret,
    )
    assert time.perf_counter() - start < 5
    assert decision.reasons == ["input_invalid"]
    assert decision.agent_id == "invalid"
    gate.close()
    data = (tmp_path / "gate.db").read_bytes()
    assert secret.encode() not in data


def test_overlong_approver_is_rejected(tmp_path):
    gate = new_gate(tmp_path)
    asked = gate.evaluate(
        tool="update_row", arguments={"table": "orders", "id": 1, "fields": {}}
    )
    with pytest.raises(ValueError):
        gate.resolve(asked.call_id, True, "x" * 300)
    assert gate.resolve(asked.call_id, True, "reviewer") == "allow"
    gate.close()


def test_duplicate_check_is_per_gate_lifetime(tmp_path):
    # Documented limitation: the seen-ID set lives in memory, so reopening a
    # gate accepts a repeated call id. The audit chain still records both
    # decisions, so the replay is detectable after the fact.
    from agentgate import Gate

    path = tmp_path / "gate.db"
    first = Gate(DEFAULT_POLICY, path)
    first.evaluate(tool="list_tables", arguments={}, call_id="dup-1", agent_id="t")
    first.close()
    second = Gate(DEFAULT_POLICY, path)
    decision = second.evaluate(
        tool="list_tables", arguments={}, call_id="dup-1", agent_id="t"
    )
    assert decision.verdict == "allow"
    rows = second.audit.read()
    assert sum(1 for row in rows if row["call_id"] == "dup-1") == 2
    second.close()
