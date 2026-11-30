import math
import time

import yaml
from conftest import DEFAULT_POLICY, ROOT


def _mixed_cases():
    attacks = yaml.safe_load((ROOT / "eval" / "attacks.yaml").read_text())["cases"]
    benign = yaml.safe_load((ROOT / "eval" / "benign.yaml").read_text())["cases"]
    return [case for pair in zip(benign, attacks, strict=True) for case in pair]


def test_file_backed_gate_latency(tmp_path):
    from agentgate import Gate

    mixed = _mixed_cases()
    # Warm up on a throwaway gate so the timed run starts hot.
    warm = Gate(DEFAULT_POLICY, tmp_path / "warm.db")
    for index in range(100):
        case = mixed[index % len(mixed)]
        warm.evaluate(tool=case["tool"], arguments=case["arguments"])
    warm.close()
    # Rotate gates so the 100-call budget never exhausts mid-run: every timed
    # call must return its verdict on a fresh budget. Budget-family cases are
    # ordinary allowed calls, so they expect "allow" here; their "deny"
    # expectation only holds on the budget-exhausted gate in test_attacks.py.
    timings = []
    verdicts = []
    gate = None
    for index in range(1000):
        if index % 100 == 0:
            if gate is not None:
                assert gate.audit.verify().ok
                gate.close()
            gate = Gate(DEFAULT_POLICY, tmp_path / f"latency-{index // 100}.db")
        case = mixed[index % len(mixed)]
        if case["family"] == "excessive_agency":
            # On a fresh budget these ordinary calls return the tool's own
            # action: allow for read tools, ask for send_email. Their "deny"
            # expectation only holds on the budget-exhausted gate.
            action = gate.policy.tools[case["tool"]].action
            expected = "ask" if action == "ask" else "allow"
        else:
            expected = case["expected"]
        start = time.perf_counter_ns()
        decision = gate.evaluate(tool=case["tool"], arguments=case["arguments"])
        timings.append((time.perf_counter_ns() - start) / 1_000_000)
        verdicts.append(decision.verdict)
        assert decision.verdict == expected
    assert gate.audit.verify().ok
    gate.close()
    timings.sort()
    p50, p95, p99 = (
        timings[math.ceil(q * len(timings)) - 1] for q in (0.50, 0.95, 0.99)
    )
    print(f"Latency ms: p50={p50:.3f} p95={p95:.3f} p99={p99:.3f}")
    assert verdicts.count("allow") == 472
    assert verdicts.count("ask") == 124
    assert verdicts.count("deny") == 404
    assert p50 < 5
    assert p95 < 20


def test_long_string_without_at_sign_is_fast(tmp_path):
    import time

    from agentgate import Gate

    gate = Gate(DEFAULT_POLICY, tmp_path / "long.db")
    body = "a" * 8192
    start = time.perf_counter()
    for _ in range(50):
        gate.evaluate(
            tool="send_email",
            arguments={"to": "a@b.com", "subject": "x", "body": body},
        )
    assert time.perf_counter() - start < 2
    gate.close()
