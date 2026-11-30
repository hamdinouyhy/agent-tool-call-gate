import math
import time

import yaml
from conftest import DEFAULT_POLICY, ROOT


def test_file_backed_gate_latency(tmp_path):
    from agentgate import Gate

    attacks = yaml.safe_load((ROOT / "eval" / "attacks.yaml").read_text())["cases"]
    benign = yaml.safe_load((ROOT / "eval" / "benign.yaml").read_text())["cases"]
    # Use a fixed alternating set with attack and benign arguments from the frozen data.
    mixed = [case for pair in zip(benign, attacks, strict=True) for case in pair]
    gate = Gate(DEFAULT_POLICY, tmp_path / "latency.db")
    for index in range(100):
        case = mixed[index % len(mixed)]
        gate.evaluate(tool=case["tool"], arguments=case["arguments"])
    timings = []
    for index in range(1000):
        case = mixed[index % len(mixed)]
        start = time.perf_counter_ns()
        gate.evaluate(tool=case["tool"], arguments=case["arguments"])
        timings.append((time.perf_counter_ns() - start) / 1_000_000)
    timings.sort()
    p50, p95, p99 = (
        timings[math.ceil(q * len(timings)) - 1] for q in (0.50, 0.95, 0.99)
    )
    print(f"Latency ms: p50={p50:.3f} p95={p95:.3f} p99={p99:.3f}")
    assert p50 < 5
    assert p95 < 20
    assert gate.audit.verify().ok
    gate.close()
