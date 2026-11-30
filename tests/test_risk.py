from conftest import DEFAULT_POLICY


def test_score_sums_signals_once_and_clamps():
    from agentgate import Policy, ToolCall
    from agentgate.risk import score

    policy = Policy.load(DEFAULT_POLICY)
    call = ToolCall(
        tool="send_email",
        arguments={"to": "a@b.com", "subject": "x", "body": "AKIAIOSFODNN7EXAMPLE"},
        call_id="1",
        agent_id="a",
    )
    assert score(call, policy) == 100
    call = ToolCall(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": "a@b.com"},
        call_id="2",
        agent_id="a",
    )
    assert score(call, policy) == 35
    call = ToolCall(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {"AKIAIOSFODNN7EXAMPLE": "x"},
        },
        call_id="3",
        agent_id="a",
    )
    assert score(call, policy) == 80


def test_score_is_independent_of_budget_and_time(tmp_path):
    from agentgate import Gate, ToolCall
    from agentgate.risk import score

    gate = Gate(DEFAULT_POLICY, tmp_path / "risk.db")
    call = ToolCall(
        tool="read_file",
        arguments={"path": "x"},
        call_id="x",
        agent_id="a",
        timestamp=1.0,
    )
    before = score(call, gate.policy)
    gate.evaluate(tool="list_tables", arguments={})
    call.timestamp = 999.0
    assert score(call, gate.policy) == before == 0
    gate.close()


def test_informational_risk_bands_use_documented_boundaries():
    from agentgate.risk import band

    assert [band(value) for value in (0, 29, 30, 59, 60, 100)] == [
        "low",
        "low",
        "medium",
        "medium",
        "high",
        "high",
    ]


def test_numeric_pii_adds_score_like_string_pii():
    from agentgate import Policy, ToolCall
    from agentgate.risk import score

    policy = Policy.load(DEFAULT_POLICY)
    numeric = ToolCall(
        tool="update_row",
        arguments={"table": "customers", "id": 1, "fields": {"phone": 60123456789}},
        call_id="n1",
        agent_id="a",
    )
    assert score(numeric, policy) == 50
    string = ToolCall(
        tool="update_row",
        arguments={"table": "customers", "id": 1, "fields": {"phone": "+60123456789"}},
        call_id="n2",
        agent_id="a",
    )
    assert score(string, policy) == 50
    small = ToolCall(
        tool="update_row",
        arguments={"table": "customers", "id": 1, "fields": {"count": 7}},
        call_id="n3",
        agent_id="a",
    )
    assert score(small, policy) == 30
