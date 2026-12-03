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


def test_duplicate_check_survives_gate_reopen(tmp_path):
    from agentgate import Gate

    path = tmp_path / "gate.db"
    first = Gate(DEFAULT_POLICY, path)
    first.evaluate(tool="list_tables", arguments={}, call_id="dup-1", agent_id="t")
    first.close()
    second = Gate(DEFAULT_POLICY, path)
    with pytest.raises(ValueError, match="duplicate call id"):
        second.evaluate(tool="list_tables", arguments={}, call_id="dup-1", agent_id="t")
    assert len(second.audit.read()) == 1
    second.close()


def test_uuid_call_ids_stay_distinct_for_identity(tmp_path):
    """Regression (Phase 5 fix round): call-id identity must not run the
    credential redactor. On the Phase 5 branch ~10% of random uuid4 hex
    ids redacted entirely to the single token [REDACTED:phone], so the
    duplicate pending check randomly denied benign ask calls and the
    gate was non-deterministic across processes. Identity is structural
    (control chars stripped, length capped) with a hash only when the
    id itself looks like a credential, so distinct ids stay distinct."""
    import uuid

    from agentgate.gate import _identity_name
    from agentgate.policy import Policy

    policy = Policy.load(DEFAULT_POLICY)
    ids = [uuid.uuid4().hex for _ in range(2000)]
    safe = [_identity_name(value, policy) for value in ids]
    assert len(set(safe)) == 2000
    # The mapping must be idempotent: observe() and resolve() are called
    # with decision.call_id, which is already an identity name. A hashed
    # id ("sha256:" + 64 hex) can itself match a credential pattern, so
    # re-applying the mapping without this guard hashes the hash and the
    # pending/allowed-read lookup misses (flaky "not an allowed read").
    assert all(_identity_name(name, policy) == name for name in safe)
    # Structural rules: non-strings and overlong ids are "invalid";
    # ordinary ids are preserved as-is. An id whose cleaning changes it
    # is hashed on the raw value, not stripped and kept: "call\\x00id"
    # must not alias the distinct id "callid" (Codex fix-round review,
    # finding 1b).
    assert _identity_name(123, policy) == "invalid"
    assert _identity_name("x" * 257, policy) == "invalid"
    assert _identity_name("call\x00id", policy).startswith("sha256:")
    assert _identity_name("call\x00id", policy) != "callid"
    assert _identity_name("call", policy) == "call"


def test_uuid_ask_calls_are_never_denied_as_duplicates(tmp_path):
    """Behavioural half of the uuid-identity regression: 200 ask calls
    with random uuid call ids must all ask (never deny with
    duplicate_sanitised_id), and every decision must carry a distinct
    call id."""
    import uuid

    gate = new_gate(tmp_path)
    seen = set()
    for _ in range(200):
        decision = gate.evaluate(
            tool="send_email",
            arguments={"to": "a@b.com", "subject": "x", "body": "hello"},
            call_id=uuid.uuid4().hex,
        )
        assert decision.verdict == "ask", decision
        assert "duplicate_sanitised_id" not in decision.reasons
        assert decision.call_id not in seen
        seen.add(decision.call_id)
    assert len(seen) == 200
    gate.close()


def test_sha256_shaped_raw_id_cannot_forge_another_calls_identity(tmp_path):
    """Codex fix-round review, finding 1a: a raw call id that already
    looks like a generated identity ("sha256:" + 64 hex) is hashed,
    never returned unchanged. Otherwise a caller supplying the hash
    string of another call's credential-looking id would share that
    call's identity, be denied as its duplicate, and be able to resolve
    its pending ask."""
    gate = new_gate(tmp_path)
    arguments = {"table": "orders", "id": 1, "fields": {}}
    first = gate.evaluate(tool="update_row", arguments=arguments,
                          call_id="AKIAIOSFODNN7EXAMPLE")
    assert first.verdict == "ask"
    assert first.call_id.startswith("sha256:")
    second = gate.evaluate(tool="update_row", arguments=arguments,
                           call_id=first.call_id)
    assert second.verdict == "ask"
    assert second.call_id != first.call_id
    assert second.call_id.startswith("sha256:")
    assert gate.resolve(first.call_id, True, "reviewer") == "allow"
    assert gate.resolve(second.call_id, True, "reviewer") == "allow"
    gate.close()


def test_sha256_shaped_raw_id_cannot_smuggle_a_phone_number(tmp_path):
    """Codex fix-round review, finding 2a: a caller-supplied
    sha256-shaped id is hashed, so a phone-number digit run hidden in
    its hex cannot reach the audit log unredacted."""
    gate = new_gate(tmp_path)
    raw = "sha256:" + "0123456789" + "ab" * 27
    decision = gate.evaluate(
        tool="update_row",
        arguments={"table": "orders", "id": 1, "fields": {}},
        call_id=raw,
    )
    assert decision.verdict == "ask"
    assert decision.call_id.startswith("sha256:")
    assert "0123456789" not in decision.call_id
    entries = gate.audit.read()
    assert all("0123456789" not in str(entry.get("call_id", ""))
                for entry in entries)
    gate.close()


def test_bearer_newline_id_does_not_expose_its_token(tmp_path):
    """Codex fix-round review, finding 2b: the raw id is scanned for
    credentials before cleaning, so a raw "Bearer\\n<token>" (which
    matches the bearer pattern) is hashed even though the cleaned
    "Bearer<token>" matches nothing. The token must not reach the
    audit log."""
    gate = new_gate(tmp_path)
    token = "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0UvWxYz"
    decision = gate.evaluate(
        tool="update_row",
        arguments={"table": "orders", "id": 1, "fields": {}},
        call_id="Bearer\n" + token,
    )
    assert decision.verdict == "ask"
    assert decision.call_id.startswith("sha256:")
    assert token not in decision.call_id
    entries = gate.audit.read()
    assert all(token not in str(entry.get("call_id", ""))
                for entry in entries)
    gate.close()


@pytest.mark.parametrize("bad_id", [None, "", "x" * 257, 123])
def test_invalid_lookup_id_cannot_resolve_literal_invalid(tmp_path, bad_id):
    """Codex fix-round review, finding 4a: resolve() validates the
    lookup id before mapping, so None, an empty string, an overlong
    string, and a non-string can never resolve a pending call literally
    named "invalid". The legitimate call named "invalid" still
    resolves on its own id."""
    gate = new_gate(tmp_path)
    asked = gate.evaluate(
        tool="update_row",
        arguments={"table": "orders", "id": 1, "fields": {}},
        call_id="invalid",
    )
    assert asked.verdict == "ask"
    with pytest.raises(ValueError):
        gate.resolve(bad_id, True, "reviewer")
    assert gate.resolve("invalid", True, "reviewer") == "allow"
    gate.close()


def test_control_only_id_resolves_under_invalid_matching_policy(tmp_path):
    """Codex fix-round review, finding 4b, as amended by the Phase 6
    review (Codex finding 4): the literal word "invalid" is never
    hashed, so a call literally named "invalid" stays resolvable
    through its own decision id even under a policy whose credential
    patterns match the word. A control-only call id no longer maps
    to that same "invalid" sentinel: every such id used to share one
    identity, so two different control-only ids collided, the second
    read overwrote the first, and its observation failed. It is now
    hashed on its raw value, which keeps it distinct and still
    resolvable through its own decision id (the hash) under the
    same policy."""
    import yaml

    from agentgate import Gate

    policy = yaml.safe_load(DEFAULT_POLICY.read_text())
    policy["credentials"] = (
        [{"name": "invalid_word", "pattern": "invalid"}]
        + policy["credentials"]
    )
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    asked = gate.evaluate(
        tool="send_email",
        arguments={"to": "a@b.com", "subject": "x", "body": "hello"},
        call_id="\x01",
    )
    assert asked.verdict == "ask"
    assert asked.call_id.startswith("sha256:")
    assert asked.call_id != "invalid"
    assert gate.resolve(asked.call_id, True, "reviewer") == "allow"
    gate.close()


def test_legacy_redacted_call_id_cannot_replay(tmp_path):
    """Codex fix-round review, finding 5: a database written by 0.1.0
    stores a credential-looking call id as its redacted form, which the
    0.2.0 hash never matches. The duplicate check also tries the legacy
    form, but only for credential redactions, so the id cannot be
    evaluated again against the same database. A uuid whose legacy form
    is a PII redaction is NOT rejected on that form: checking it would
    reintroduce the uuid collision the hash fixed."""
    import time

    from agentgate import Gate
    from agentgate.gate import _safe_name
    from agentgate.policy import Policy

    db = tmp_path / "audit.db"
    policy = Policy.load(DEFAULT_POLICY)
    seeder = Gate(DEFAULT_POLICY, db)
    for seen in ("[REDACTED:aws_access_key]",
                 _safe_name("550e8400-e29b-41d4-a716-446655440000", policy)):
        seeder.audit.append(
            entry_type="decision",
            ts=time.time(),
            call_id=seen,
            agent_id="alice",
            tool="read_file",
            arguments_redacted={},
            verdict="allow",
            reasons=[],
            risk_score=0,
            policy_hash=seeder.policy.policy_hash,
            seen_call_id=seen,
        )
    seeder.close()
    gate = Gate(DEFAULT_POLICY, db)
    # The credential-shaped id replays under the new hash alone, so the
    # legacy credential form must catch it.
    with pytest.raises(ValueError, match="duplicate call id"):
        gate.evaluate(
            tool="read_file",
            arguments={"path": "/home/agent/public/file.txt"},
            call_id="AKIAIOSFODNN7EXAMPLE",
        )
    # The PII-redacted uuid is NOT rejected on its legacy form.
    phone_uuid = gate.evaluate(
        tool="read_file",
        arguments={"path": "/home/agent/public/file.txt"},
        call_id="550e8400-e29b-41d4-a716-446655440000",
    )
    assert phone_uuid.verdict == "allow"
    # A plain uuid never seen before is unaffected.
    fresh = gate.evaluate(
        tool="read_file",
        arguments={"path": "/home/agent/public/file.txt"},
        call_id="3555f3f9-4fd5-4422-83f4-3a05fe712753",
    )
    assert fresh.verdict == "allow"
    gate.close()
