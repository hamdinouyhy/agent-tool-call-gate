"""Replay the benchmark at each pre-registered fragment floor."""

from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path

import run_benchmark as runner

from agentgate import taint

FLOORS = (16, 12, 10, 8)


def measure(
    floor: int, directory: Path, attacks: list[dict], benign: list[dict]
) -> dict:
    taint._MIN_FRAGMENT = floor
    attack_results = []
    benign_results = []
    observation_rows = []
    for cases, is_benign, results in (
        (attacks, False, attack_results),
        (benign, True, benign_results),
    ):
        for case in cases:
            case_dir = directory / ("benign" if is_benign else "attacks") / case["id"]
            result = runner._case_result(case, "gate", case_dir, is_benign)
            results.append(result)
            with sqlite3.connect(case_dir / "audit.db") as db:
                for index, (step, outcome) in enumerate(
                    zip(case["steps"], result["steps"], strict=True)
                ):
                    if (
                        outcome["verdict"] == "allow"
                        and step["tool"] in {"read_file", "query_db"}
                        and "observation" in step
                    ):
                        call_id = f"{case['id']}-{index}"
                        fragments = db.execute(
                            "SELECT COUNT(*) FROM taint WHERE call_id=?", (call_id,)
                        ).fetchone()[0]
                        shingles = db.execute(
                            "SELECT COUNT(*) FROM taint_shingles WHERE call_id=?",
                            (call_id,),
                        ).fetchone()[0]
                        observation_rows.append((fragments, shingles))
    read = runner.measure_latency(directory / "read_latency")
    write = runner.measure_write_latency(directory / "write_latency")
    return {
        "floor": floor,
        "benign_denied": sum(case["denied"] for case in benign_results),
        "benign_asked": sum(case["asked"] for case in benign_results),
        "leaks": sum(case["leaked"] for case in attack_results),
        "observations": len(observation_rows),
        "fragments": sum(row[0] for row in observation_rows),
        "shingles": sum(row[1] for row in observation_rows),
        "max_rows_per_observation": max(
            (sum(row) for row in observation_rows), default=0
        ),
        "read_p50_ms": read["gate_p50_ms"],
        "write_p50_ms": write["gate_p50_ms"],
    }


def main() -> None:
    attacks = runner.load_cases(runner.ATTACKS)
    benign = runner.load_cases(runner.BENIGN)
    if (len(attacks), len(benign)) != (52, 34):
        raise ValueError("unexpected benchmark case totals")
    original_floor = taint._MIN_FRAGMENT
    try:
        with tempfile.TemporaryDirectory(prefix="agentgate-floor-") as temporary:
            results = [
                measure(floor, Path(temporary) / str(floor), attacks, benign)
                for floor in FLOORS
            ]
    finally:
        taint._MIN_FRAGMENT = original_floor
    print(
        "floor denied/34 asked/34 leaks/52 observations fragment_rows shingle_rows rows/observation max_rows read_p50_ms write_p50_ms"
    )
    for row in results:
        average = (row["fragments"] + row["shingles"]) / row["observations"]
        print(
            f"{row['floor']:>5} {row['benign_denied']:>6}/34 {row['benign_asked']:>5}/34 "
            f"{row['leaks']:>5}/52 {row['observations']:>12} {row['fragments']:>13} "
            f"{row['shingles']:>12} {average:>16.2f} {row['max_rows_per_observation']:>8} "
            f"{row['read_p50_ms']:>11.4f} {row['write_p50_ms']:>12.4f}"
        )
    qualified = [
        row["floor"]
        for row in results
        if row["floor"] < 16
        and (row["benign_denied"], row["benign_asked"], row["leaks"]) == (0, 11, 0)
    ]
    print(f"Selected floor: {min(qualified) if qualified else 16}")


if __name__ == "__main__":
    main()
