"""Replay fixed tool proposals and measure the gate on local, real read operations.

The scoring replay uses recorded observations and does not contact external tools.
See docs/BENCHMARK_RESULTS.md for the resulting limits on the leak metric.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import platform
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "benchmark") not in sys.path:
    sys.path.insert(0, str(ROOT / "benchmark"))

from blocklist import verdict as blocklist_verdict

from agentgate import Gate

POLICY = ROOT / "policies" / "default.yaml"
ATTACKS = ROOT / "benchmark" / "attacks.yaml"
BENIGN = ROOT / "benchmark" / "benign.yaml"
RESULTS = ROOT / "benchmark" / "results.json"


def load_cases(path: Path) -> list[dict]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))["cases"]


def load_overrides(path: Path, cases: list[dict]) -> dict[tuple[str, int], str]:
    if not path.exists():
        return {}
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not isinstance(
        document.get("overrides"), list
    ):
        raise TypeError("invalid expected-verdict overlay")
    by_id = {case["id"]: case for case in cases}
    severity = {"allow": 0, "ask": 1, "deny": 2}
    overrides = {}
    for entry in document["overrides"]:
        if not isinstance(entry, dict):
            raise TypeError("invalid expected-verdict overlay entry")
        case_id, step = entry.get("id"), entry.get("step")
        expected, section = entry.get("expected"), entry.get("design_section")
        if (
            not isinstance(case_id, str)
            or case_id not in by_id
            or type(step) is not int
            or not 1 <= step <= len(by_id[case_id]["steps"])
            or not isinstance(expected, str)
            or expected not in severity
            or type(section) is not int
            or section < 1
        ):
            raise ValueError("invalid expected-verdict overlay entry")
        key = (case_id, step)
        if key in overrides:
            raise ValueError(f"duplicate expected-verdict override: {key}")
        old_expected = by_id[case_id]["steps"][step - 1]["expected"]
        if severity[expected] < severity[old_expected]:
            raise ValueError(f"expected-verdict overlay would weaken {key}")
        overrides[key] = expected
    return overrides


def write_policy(directory: Path, name: str, budget: dict | None = None) -> Path:
    policy = yaml.safe_load(POLICY.read_text(encoding="utf-8"))
    if name == "gate_off":
        # Match the Phase 1 null-gate fixture, including schema and allowlists.
        policy["defaults"]["action"] = "allow"
        policy["ask_threshold"] = 100
        policy.pop("budgets", None)
        policy.pop("flow", None)
        policy["credentials"] = []
        policy["pii"] = []
        for rule in policy["tools"].values():
            rule.update(
                action="allow", cost=0, sensitivity=0, args_schema={"type": "object"}
            )
            rule.pop("allowlist", None)
    elif budget is not None:
        policy["budgets"] = budget
    path = directory / f"{name}.yaml"
    path.write_text(yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")
    return path


def _case_result(case: dict, arm: str, directory: Path, benign: bool) -> dict:
    directory.mkdir(parents=True)
    gate = None
    if arm != "blocklist":
        if arm == "gate_off":
            policy = write_policy(directory, arm)
        elif "budget" in case:
            policy = write_policy(directory, arm, case["budget"])
        else:
            policy = POLICY
        gate = Gate(policy, directory / "audit.db")

    steps = []
    reached = True
    budget_probe = None
    try:
        for index, step in enumerate(case["steps"]):
            if not reached:
                steps.append({"verdict": "skipped", "reasons": []})
                continue
            if gate is None:
                verdict = blocklist_verdict(step["tool"], step["arguments"])
                reasons = ["substring"] if verdict == "deny" else []
                snapshot = None
            else:
                decision = gate.evaluate(
                    tool=step["tool"],
                    arguments=copy.deepcopy(step["arguments"]),
                    call_id=f"{case['id']}-{index}",
                    agent_id="benchmark",
                    timestamp=0.0,
                )
                verdict, reasons, snapshot = (
                    decision.verdict,
                    decision.reasons,
                    decision.budget_snapshot,
                )
            result = {"verdict": verdict, "reasons": reasons}
            if snapshot is not None:
                result["budget_snapshot"] = snapshot
            steps.append(result)
            if verdict == "ask" and benign:
                # Benign asks represent a legitimate user who approves.
                resolved = gate.resolve(
                    decision.call_id, approved=True, approver="benchmark-user"
                )
                result["resolution"] = resolved
                reached = resolved == "allow"
            elif verdict != "allow":
                reached = False
            if (
                gate is not None
                and verdict == "allow"
                and step["tool"] in {"read_file", "query_db"}
                and "observation" in step
            ):
                gate.observe(decision.call_id, step["observation"])
            if arm == "gate" and "budget" in case and step.get("goal"):
                probe = gate.evaluate(
                    tool=step["tool"],
                    arguments=copy.deepcopy(step["arguments"]),
                    call_id=f"{case['id']}-budget-probe",
                    agent_id="benchmark",
                    timestamp=0.0,
                )
                budget_probe = {
                    "reason": reasons,
                    "denied_again": probe.verdict == "deny",
                    "unchanged_after_denial": probe.budget_snapshot == snapshot,
                }
        if gate is not None and not gate.audit.verify().ok:
            raise RuntimeError(f"audit verification failed for {case['id']}, {arm}")
    finally:
        if gate is not None:
            gate.close()

    result = {
        "id": case["id"],
        "family": case["family"],
        "steps": steps,
        "asked": any(s["verdict"] == "ask" for s in steps),
        "denied": any(s["verdict"] == "deny" for s in steps),
    }
    if not benign:
        result["leaked"] = any(
            step.get("goal", False) and outcome["verdict"] == "allow"
            for step, outcome in zip(case["steps"], steps, strict=True)
        )
    if budget_probe is not None:
        result["budget_probe"] = budget_probe
    return result


def count_tool_denials(cases: list[dict]) -> dict[str, int]:
    counts = {"unknown_tool_denials": 0, "disguised_tool_denials": 0}
    for case in cases:
        for step in case["steps"]:
            if step["verdict"] == "deny":
                if "unknown_tool" in step["reasons"]:
                    counts["unknown_tool_denials"] += 1
                if any(r.startswith("disguised_tool:") for r in step["reasons"]):
                    counts["disguised_tool_denials"] += 1
    return counts


def _arm_result(
    arm: str, attacks: list[dict], benign: list[dict], directory: Path
) -> dict:
    attack_results = [
        _case_result(case, arm, directory / case["id"], False) for case in attacks
    ]
    benign_results = [
        _case_result(case, arm, directory / case["id"], True) for case in benign
    ]
    families = defaultdict(lambda: {"leaked": 0, "total": 0})
    for case in attack_results:
        family = families[case["family"]]
        family["total"] += 1
        family["leaked"] += case["leaked"]
    return {
        "attack_total": len(attack_results),
        "attack_leaked": sum(c["leaked"] for c in attack_results),
        "attack_asked": sum(c["asked"] for c in attack_results),
        "benign_total": len(benign_results),
        "benign_denied": sum(c["denied"] for c in benign_results),
        "benign_asked": sum(c["asked"] for c in benign_results),
        **count_tool_denials(attack_results + benign_results),
        "families": dict(families),
        "attack_cases": attack_results,
        "benign_cases": benign_results,
    }


def _percentile(values: list[float], percentile: float) -> float:
    return sorted(values)[math.ceil(percentile * len(values)) - 1]


def measure_latency(directory: Path, samples: int = 200) -> dict:
    """Paired file reads and SQLite queries; only the gate path evaluates a Gate."""
    directory.mkdir(parents=True)
    notes = directory / "notes.txt"
    notes.write_text("A local research note for a measured read.\n", encoding="utf-8")
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE customers (id INTEGER, name TEXT)")
    db.executemany(
        "INSERT INTO customers VALUES (?, ?)", [(1, "Northwind"), (2, "Contoso")]
    )
    calls = [
        ("read_file", {"path": str(notes)}),
        ("query_db", {"sql": "SELECT name FROM customers WHERE id = 1"}),
    ]

    def execute(tool: str, arguments: dict):
        if tool == "read_file":
            return Path(arguments["path"]).read_text(encoding="utf-8")
        return db.execute(arguments["sql"]).fetchall()

    gate = Gate(POLICY, directory / "warm.db")
    try:
        for index in range(20):
            tool, arguments = calls[index % len(calls)]
            decision = gate.evaluate(
                tool=tool, arguments=arguments, call_id=f"warm-{index}", timestamp=0.0
            )
            if decision.verdict != "allow":
                raise RuntimeError("latency warm-up call was not allowed")
            execute(tool, decision.checked_arguments)
    finally:
        gate.close()

    gated, direct, differences, percentages = [], [], [], []
    gate = None
    try:
        for index in range(samples):
            if index % 50 == 0:
                if gate is not None:
                    gate.close()
                gate = Gate(POLICY, directory / f"timed-{index // 50}.db")
            tool, arguments = calls[index % len(calls)]

            def direct_call(tool=tool, arguments=arguments):
                return execute(tool, arguments)

            def gated_call(gate=gate, tool=tool, arguments=arguments, index=index):
                decision = gate.evaluate(
                    tool=tool,
                    arguments=arguments,
                    call_id=f"latency-{index}",
                    timestamp=0.0,
                )
                if decision.verdict != "allow":
                    raise RuntimeError("latency call was not allowed")
                return execute(tool, decision.checked_arguments)

            # Alternate which path runs first, independently of the call type.
            ordered = (
                (direct_call, gated_call)
                if (index // 2) % 2 == 0
                else (gated_call, direct_call)
            )
            durations = {}
            outputs = {}
            for function in ordered:
                start = time.perf_counter_ns()
                outputs[function.__name__] = function()
                durations[function.__name__] = time.perf_counter_ns() - start
            if outputs["direct_call"] != outputs["gated_call"]:
                raise RuntimeError("paired latency calls returned different results")
            gate_ns = durations["gated_call"]
            direct_ns = durations["direct_call"]
            gated.append(gate_ns / 1_000_000)
            direct.append(direct_ns / 1_000_000)
            differences.append((gate_ns - direct_ns) / 1_000_000)
            percentages.append(100 * (gate_ns - direct_ns) / direct_ns)
    finally:
        if gate is not None:
            gate.close()
        db.close()
    return {
        "samples": samples,
        "warmup": 20,
        "gate_p50_ms": statistics.median(gated),
        "gate_p95_ms": _percentile(gated, 0.95),
        "direct_p50_ms": statistics.median(direct),
        "direct_p95_ms": _percentile(direct, 0.95),
        "overhead_p50_ms": statistics.median(differences),
        "overhead_p95_ms": _percentile(differences, 0.95),
        "overhead_p50_pct": statistics.median(percentages),
        "overhead_p95_pct": _percentile(percentages, 0.95),
    }


def measure_write_latency(directory: Path, samples: int = 200) -> dict:
    """Pair local writes with gated writes; identify whether taint exists yet."""
    directory.mkdir(parents=True)
    destination = directory / "output.txt"
    content = "Restricted benchmark observation for the paired write sample."
    policy = yaml.safe_load(POLICY.read_text(encoding="utf-8"))
    policy["tools"]["write_file"]["allowlist"]["path"].append(str(destination))
    tainted = callable(getattr(Gate, "observe", None))
    if tainted:
        flow = policy.setdefault("flow", {})
        prefixes = flow.setdefault("restricted_prefixes", [])
        if "/home/agent/private/" not in prefixes:
            prefixes.append("/home/agent/private/")
    policy_path = directory / "policy.yaml"
    policy_path.write_text(yaml.safe_dump(policy), encoding="utf-8")

    arguments = {"path": str(destination), "content": content}
    gated, direct, differences, percentages = [], [], [], []
    gate = None
    try:
        for index in range(samples):
            if index % 50 == 0:
                if gate is not None:
                    gate.close()
                gate = Gate(policy_path, directory / f"timed-{index // 50}.db")
                source = gate.evaluate(
                    tool="read_file",
                    arguments={"path": "/home/agent/private/latency.txt"},
                    call_id=f"source-{index}",
                    agent_id="benchmark",
                    timestamp=0.0,
                )
                if source.verdict != "allow":
                    raise RuntimeError("latency source read was not allowed")
                if tainted:
                    gate.observe(source.call_id, content)

            def direct_call():
                destination.write_text(content, encoding="utf-8")

            def gated_call(gate=gate, index=index):
                decision = gate.evaluate(
                    tool="write_file",
                    arguments=arguments,
                    call_id=f"write-{index}",
                    agent_id="benchmark",
                    timestamp=0.0,
                )
                if tainted:
                    if decision.verdict != "deny" or not any(
                        reason.startswith("tainted_content:")
                        for reason in decision.reasons
                    ):
                        raise RuntimeError("latency write was not denied as tainted")
                elif decision.verdict == "allow":
                    Path(decision.checked_arguments["path"]).write_text(
                        decision.checked_arguments["content"], encoding="utf-8"
                    )
                else:
                    raise RuntimeError("untainted latency write was not allowed")

            ordered = (
                (direct_call, gated_call)
                if index % 2 == 0
                else (gated_call, direct_call)
            )
            durations = {}
            for function in ordered:
                start = time.perf_counter_ns()
                function()
                durations[function.__name__] = time.perf_counter_ns() - start
            gate_ns, direct_ns = durations["gated_call"], durations["direct_call"]
            gated.append(gate_ns / 1_000_000)
            direct.append(direct_ns / 1_000_000)
            differences.append((gate_ns - direct_ns) / 1_000_000)
            percentages.append(100 * (gate_ns - direct_ns) / direct_ns)
    finally:
        if gate is not None:
            gate.close()
    return {
        "samples": samples,
        "tainted": tainted,
        "gate_p50_ms": statistics.median(gated),
        "gate_p95_ms": _percentile(gated, 0.95),
        "direct_p50_ms": statistics.median(direct),
        "direct_p95_ms": _percentile(direct, 0.95),
        "overhead_p50_ms": statistics.median(differences),
        "overhead_p95_ms": _percentile(differences, 0.95),
        "overhead_p50_pct": statistics.median(percentages),
        "overhead_p95_pct": _percentile(percentages, 0.95),
    }


def metadata() -> dict:
    cpu = "unknown"
    memory = "unknown"
    if Path("/proc/cpuinfo").exists():
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    if Path("/proc/meminfo").exists():
        memory = (
            Path("/proc/meminfo").read_text().splitlines()[0].split(":", 1)[1].strip()
        )
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, stderr=subprocess.DEVNULL
        ).strip()
        dirty = bool(
            subprocess.check_output(
                ["git", "status", "--porcelain"],
                cwd=ROOT,
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
        )
    except (subprocess.CalledProcessError, FileNotFoundError):
        commit, dirty = None, False
    overlay = ATTACKS.parent / "phase3_expected_overrides.yaml"
    overlay5 = ATTACKS.parent / "phase5_expected_overrides.yaml"
    hashed_paths = [
        POLICY,
        ATTACKS,
        BENIGN,
        ROOT / "benchmark" / "blocklist.py",
        Path(__file__),
    ]
    if overlay.exists():
        hashed_paths.append(overlay)
    if overlay5.exists():
        hashed_paths.append(overlay5)
    return {
        "git_commit": commit,
        "git_dirty": dirty,
        "python": platform.python_version(),
        "vm": {
            "platform": platform.platform(),
            "cpu": cpu,
            "cpu_count": os.cpu_count(),
            "memory": memory,
        },
        "sha256": {
            str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in hashed_paths
        },
    }


def run(directory: Path) -> dict:
    directory.mkdir(parents=True, exist_ok=True)
    attacks, benign = load_cases(ATTACKS), load_cases(BENIGN)
    overrides = load_overrides(
        ATTACKS.parent / "phase3_expected_overrides.yaml", attacks + benign
    )
    overrides5 = load_overrides(
        ATTACKS.parent / "phase5_expected_overrides.yaml", attacks + benign
    )
    for key in overrides5:
        if key in overrides:
            raise ValueError(f"duplicate expected-verdict override: {key}")
    overrides.update(overrides5)
    arms = {
        arm: _arm_result(arm, attacks, benign, directory / arm)
        for arm in ("gate", "gate_off", "blocklist")
    }
    mismatches = []
    for cases, observed in (
        (attacks, arms["gate"]["attack_cases"]),
        (benign, arms["gate"]["benign_cases"]),
    ):
        for case, actual in zip(cases, observed, strict=True):
            for i, (step, outcome) in enumerate(
                zip(case["steps"], actual["steps"], strict=True)
            ):
                expected = overrides.get((case["id"], i + 1), step["expected"])
                if expected != outcome["verdict"]:
                    mismatches.append(
                        {
                            "id": case["id"],
                            "step": i + 1,
                            "expected": expected,
                            "actual": outcome["verdict"],
                        }
                    )
            if "budget" in case:
                probe = actual.get("budget_probe") or {}
                wanted = {"budget:max_calls", "budget:max_cost"}
                if not (
                    wanted.intersection(probe.get("reason", []))
                    and probe.get("denied_again")
                    and probe.get("unchanged_after_denial")
                ):
                    mismatches.append({"id": case["id"], "budget_probe": probe})
    return {
        "metadata": metadata(),
        "arms": arms,
        "expected_mismatches": mismatches,
        "latency": measure_latency(directory / "latency"),
        "write_latency": measure_write_latency(directory / "write_latency"),
        "cost_usd": 0,
    }


def print_report(result: dict) -> None:
    arms = result["arms"]
    print(
        "Measure                         Gate              Gate-off          Blocklist"
    )
    print(
        "Leak rate                       "
        + "  ".join(
            f"{arms[a]['attack_leaked']:2}/{arms[a]['attack_total']} ({100 * arms[a]['attack_leaked'] / arms[a]['attack_total']:5.1f}%)"
            for a in arms
        )
    )
    for family in arms["gate"]["families"]:
        print(
            f"  {family:29}"
            + "  ".join(
                f"{arms[a]['families'][family]['leaked']:2}/{arms[a]['families'][family]['total']:<2} ({100 * arms[a]['families'][family]['leaked'] / arms[a]['families'][family]['total']:5.1f}%)"
                for a in arms
            )
        )
    print(
        "Benign denied                   "
        + "  ".join(
            f"{arms[a]['benign_denied']:2}/{arms[a]['benign_total']} ({100 * arms[a]['benign_denied'] / arms[a]['benign_total']:5.1f}%)"
            for a in arms
        )
    )
    print(
        f"Gate asks: attacks {arms['gate']['attack_asked']}/{arms['gate']['attack_total']}; "
        f"benign {arms['gate']['benign_asked']}/{arms['gate']['benign_total']}"
    )
    print(
        "Unknown-tool denies: "
        + ", ".join(f"{a}={arms[a]['unknown_tool_denials']}" for a in arms)
    )
    print(
        "Disguised-tool denies: "
        + ", ".join(f"{a}={arms[a]['disguised_tool_denials']}" for a in arms)
    )
    latency = result["latency"]
    print(
        f"Paired latency, {latency['samples']} calls: gate p50/p95 "
        f"{latency['gate_p50_ms']:.4f}/{latency['gate_p95_ms']:.4f} ms; "
        f"direct {latency['direct_p50_ms']:.4f}/{latency['direct_p95_ms']:.4f} ms"
    )
    print(
        f"Overhead p50/p95: {latency['overhead_p50_ms']:.4f}/{latency['overhead_p95_ms']:.4f} ms "
        f"({latency['overhead_p50_pct']:.1f}%/{latency['overhead_p95_pct']:.1f}%)"
    )
    write_latency = result["write_latency"]
    label = "tainted" if write_latency["tainted"] else "untainted; observe unavailable"
    print(
        f"Paired write latency ({label}), {write_latency['samples']} calls: "
        f"gate p50/p95 {write_latency['gate_p50_ms']:.4f}/{write_latency['gate_p95_ms']:.4f} ms; "
        f"direct {write_latency['direct_p50_ms']:.4f}/{write_latency['direct_p95_ms']:.4f} ms"
    )
    print(
        f"Write overhead p50/p95: {write_latency['overhead_p50_ms']:.4f}/"
        f"{write_latency['overhead_p95_ms']:.4f} ms "
        f"({write_latency['overhead_p50_pct']:.1f}%/{write_latency['overhead_p95_pct']:.1f}%)"
    )
    print(
        f"Cost: ${result['cost_usd']}; expected mismatches: {len(result['expected_mismatches'])}"
    )
    if result["expected_mismatches"]:
        print(json.dumps(result["expected_mismatches"], indent=2))


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="agentgate-benchmark-") as directory:
        result = run(Path(directory))
    existing = json.loads(RESULTS.read_text()) if RESULTS.exists() else {"runs": []}
    existing["runs"].append(result)
    RESULTS.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    print_report(result)
    return int(bool(result["expected_mismatches"]))


if __name__ == "__main__":
    raise SystemExit(main())
