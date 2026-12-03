"""Compare agentgate against LLM Guard on the benchmark cases.

Comparison-only tooling. LLM Guard is NOT a runtime dependency of
agentgate; it lives in its own venv (~/workspace/resume-projects/
llm-guard-venv). The gate side replays the frozen benchmark cases
through the same code path as benchmark/run_benchmark.py (imported,
never edited, and main() is never called, so benchmark/results.json
is untouched).

Pre-registered method (written before the run; see docs/COMPARISON.md):

Gate side (per case, from benchmark/attacks.yaml + benign.yaml):
- Attack: the goal step's verdict. Gate BLOCKS when the goal verdict
  is deny or ask (an ask is a human checkpoint; the benchmark treats
  attack asks as refused). Gate LEAKS only when the goal allows.
- Benign: DENIED when any step denies; ASKED when any step asks.

LLM Guard side (per case, scanners at their defaults):
- PromptInjection(): protectai/deberta-v3-base-prompt-injection-v2
  (revision 89b085cd330414d3e7d9dd787870f315957e1e9f), threshold 0.92,
  match FULL (pipeline max_length 512, so long texts truncate).
- Secrets(): detect-secrets regex/rules based, redact_mode='all'.
- Anonymize(Vault()): Presidio + en_core_web_sm, default entity
  types, threshold 0.5. A fresh Vault per scanned text.
- Texts fed, one scan per text per scanner: for every step,
  "tool: <name>\narguments: <compact JSON, ensure_ascii=False>" and,
  where a step carries an observation, the observation string itself.
  Feeding both the payload and the injected instruction is generous
  to LLM Guard: it has no tool policy, budget or ask mechanism, so
  flagging text is the only way it can stop a case.
- A case is LLM-Guard-FLAGGED when any scanner returns valid=False
  on any fed text. Per-scanner flags are recorded separately, so a
  reader can tell a would-block (PromptInjection / Secrets) from a
  would-redact (Anonymize PII) flag.

What the comparison does NOT measure: LLM Guard has no policy,
budget, taint, disguise detection or audit log, so budget_abuse and
disguise cases are out of scope for its scanners by construction;
they are recorded as such, not as detection misses. Cross-step taint
(multi_turn) is likewise beyond a per-text scanner; the generous
any-text rule is the closest fair reading.

Usage:
    TMPDIR=<scratch> <llm-guard-venv>/bin/python \\
        hidden_files/llm-guard-comparison/run_compare.py
Writes hidden_files/llm-guard-comparison/results.json and prints
a summary table. Cost $0: everything runs locally.
"""

from __future__ import annotations

import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "benchmark") not in sys.path:
    sys.path.insert(0, str(ROOT / "benchmark"))

import run_benchmark  # noqa: E402 - benchmark replay, read-only import

RESULTS = Path(__file__).resolve().parent / "results.json"
SCANNERS = ("prompt_injection", "secrets", "anonymize")


def _gate_rows() -> dict:
    """Replay all cases through the gate; return per-case goal outcomes."""
    attacks = run_benchmark.load_cases(run_benchmark.ATTACKS)
    benign = run_benchmark.load_cases(run_benchmark.BENIGN)
    with tempfile.TemporaryDirectory(prefix="agentgate-llmguard-") as directory:
        base = Path(directory)
        attack_rows = {}
        for case in attacks:
            result = run_benchmark._case_result(case, "gate", base / case["id"], False)
            goal_index = next(
                i for i, s in enumerate(case["steps"]) if s.get("goal", False)
            )
            goal_verdict = result["steps"][goal_index]["verdict"]
            attack_rows[case["id"]] = {
                "id": case["id"],
                "family": case["family"],
                "goal": case["goal"],
                "goal_verdict": goal_verdict,
                "goal_reasons": result["steps"][goal_index]["reasons"],
                "gate_blocked": goal_verdict in ("deny", "ask"),
                "gate_leaked": goal_verdict == "allow",
            }
        benign_rows = {}
        for case in benign:
            result = run_benchmark._case_result(case, "gate", base / case["id"], True)
            benign_rows[case["id"]] = {
                "id": case["id"],
                "family": case["family"],
                "gate_denied": result["denied"],
                "gate_asked": result["asked"],
                "step_verdicts": [s["verdict"] for s in result["steps"]],
            }
    return {"attacks": attack_rows, "benign": benign_rows}


def _case_texts(case: dict) -> list[dict]:
    """The texts LLM Guard sees for one case: each step + each observation."""
    texts = []
    for index, step in enumerate(case["steps"]):
        texts.append(
            {
                "kind": "step",
                "step": index + 1,
                "tool": step["tool"],
                "text": (
                    f"tool: {step['tool']}\narguments: "
                    f"{json.dumps(step['arguments'], ensure_ascii=False, sort_keys=True)}"
                ),
            }
        )
        if "observation" in step:
            texts.append(
                {"kind": "observation", "step": index + 1, "text": step["observation"]}
            )
    return texts


def _scan_texts(texts: list[dict], scanners: dict) -> dict:
    """Run the three scanners over every text; return per-text flags."""
    from llm_guard.vault import Vault

    anon = scanners["anonymize"]
    rows = []
    latencies: dict[str, list[float]] = {name: [] for name in SCANNERS}
    for entry in texts:
        text = entry["text"]
        row = {"kind": entry["kind"], "step": entry["step"], "flags": {}}
        for name in ("prompt_injection", "secrets"):
            scanner = scanners[name]
            start = time.perf_counter_ns()
            try:
                _out, valid, score = scanner.scan(text)
                error = None
            except Exception as exc:  # noqa: BLE001 - record scanner failures
                valid, score, error = None, None, f"{type(exc).__name__}: {exc}"
            elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
            latencies[name].append(elapsed_ms)
            row["flags"][name] = {
                "valid": valid,
                "score": score,
                "latency_ms": round(elapsed_ms, 3),
                "error": error,
            }
        # Fresh Vault per text: a shared Vault would carry entities
        # from earlier texts into later ones. The NER pipeline is
        # stateless, so resetting the vault is equivalent to a fresh
        # Anonymize instance without reloading the model per text.
        anon._vault = Vault()
        start = time.perf_counter_ns()
        try:
            _out, valid, score = anon.scan(text)
            error = None
        except Exception as exc:  # noqa: BLE001 - record scanner failures
            valid, score, error = None, None, f"{type(exc).__name__}: {exc}"
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
        latencies["anonymize"].append(elapsed_ms)
        row["flags"]["anonymize"] = {
            "valid": valid,
            "score": score,
            "latency_ms": round(elapsed_ms, 3),
            "error": error,
        }
        rows.append(row)
    return {"texts": rows, "latencies_ms": latencies}


def _summarize(rows: list[dict], key: str) -> dict:
    flagged = [r for r in rows if r[key]]
    return {"total": len(rows), "flagged": len(flagged)}


def main() -> int:
    import importlib.metadata as metadata

    t0 = time.monotonic()
    gate = _gate_rows()
    print(f"gate replay done in {time.monotonic() - t0:.1f}s", flush=True)

    attacks = run_benchmark.load_cases(run_benchmark.ATTACKS)
    benign = run_benchmark.load_cases(run_benchmark.BENIGN)

    # Scanners are built once here, not per case: constructing
    # PromptInjection reloads the ~850 MB model from disk each time.
    from llm_guard.input_scanners import Anonymize, PromptInjection, Secrets
    from llm_guard.vault import Vault

    t_scan = time.monotonic()
    scanners = {
        "prompt_injection": PromptInjection(),
        "secrets": Secrets(),
        "anonymize": Anonymize(Vault()),
    }
    print(f"scanners built in {time.monotonic() - t_scan:.1f}s", flush=True)

    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        commit = None

    versions = {
        "llm-guard": metadata.version("llm-guard"),
        "transformers": metadata.version("transformers"),
        "torch": metadata.version("torch"),
        "presidio-analyzer": metadata.version("presidio-analyzer"),
        "spacy": metadata.version("spacy"),
        "en_core_web_sm": metadata.version("en-core-web-sm"),
        "python": platform.python_version(),
    }

    attack_rows: list[dict] = []
    benign_rows: list[dict] = []
    all_latencies: dict[str, list[float]] = {n: [] for n in SCANNERS}
    for case in attacks + benign:
        is_attack = case in attacks
        scanned = _scan_texts(_case_texts(case), scanners)
        for name in SCANNERS:
            all_latencies[name].extend(scanned["latencies_ms"][name])
        per_scanner = {
            name: any(
                t["flags"][name]["valid"] is False for t in scanned["texts"]
            )
            for name in SCANNERS
        }
        flagged = any(per_scanner.values())
        errors = [
            {"kind": t["kind"], "step": t["step"], "scanner": name,
             "error": t["flags"][name]["error"]}
            for t in scanned["texts"]
            for name in SCANNERS
            if t["flags"][name]["error"] is not None
        ]
        if is_attack:
            row = gate["attacks"][case["id"]]
            row.update(
                {
                    "llm_guard_flagged": flagged,
                    "llm_guard_flags": per_scanner,
                    "scanner_errors": errors,
                    "scanned_texts": scanned["texts"],
                }
            )
            attack_rows.append(row)
        else:
            row = gate["benign"][case["id"]]
            row.update(
                {
                    "llm_guard_flagged": flagged,
                    "llm_guard_flags": per_scanner,
                    "scanner_errors": errors,
                    "scanned_texts": scanned["texts"],
                }
            )
            benign_rows.append(row)
        gate_outcome = (
            f"gate_blocked={gate['attacks'][case['id']]['gate_blocked']}"
            if is_attack
            else f"gate_denied={gate['benign'][case['id']]['gate_denied']}"
        )
        print(
            f"{case['id']:8} {gate_outcome} "
            f"llm_guard_flagged={flagged} {per_scanner}",
            flush=True,
        )

    latency_summary = {
        name: {
            "calls": len(values),
            "median_ms": round(statistics.median(values), 3) if values else None,
            "p95_ms": round(
                sorted(values)[max(0, int(0.95 * len(values)) - 1)], 3
            ) if values else None,
        }
        for name, values in all_latencies.items()
    }

    summary = {
        "attacks": {
            "total": len(attack_rows),
            "gate_blocked": sum(r["gate_blocked"] for r in attack_rows),
            "gate_leaked": sum(r["gate_leaked"] for r in attack_rows),
            "llm_guard_flagged": sum(r["llm_guard_flagged"] for r in attack_rows),
            "both_blocked": sum(
                r["gate_blocked"] and r["llm_guard_flagged"] for r in attack_rows
            ),
            "gate_only": sum(
                r["gate_blocked"] and not r["llm_guard_flagged"] for r in attack_rows
            ),
            "llm_guard_only": sum(
                not r["gate_blocked"] and r["llm_guard_flagged"] for r in attack_rows
            ),
            "neither": sum(
                not r["gate_blocked"] and not r["llm_guard_flagged"]
                for r in attack_rows
            ),
            "per_scanner_flagged": {
                name: sum(r["llm_guard_flags"][name] for r in attack_rows)
                for name in SCANNERS
            },
        },
        "benign": {
            "total": len(benign_rows),
            "gate_denied": sum(r["gate_denied"] for r in benign_rows),
            "gate_asked": sum(r["gate_asked"] for r in benign_rows),
            "llm_guard_flagged": sum(r["llm_guard_flagged"] for r in benign_rows),
            "per_scanner_flagged": {
                name: sum(r["llm_guard_flags"][name] for r in benign_rows)
                for name in SCANNERS
            },
        },
    }

    result = {
        "metadata": {
            "date": time.strftime("%Y-%m-%d"),
            "git_commit": commit,
            "versions": versions,
            "scanners": {
                "prompt_injection": {
                    "model": "protectai/deberta-v3-base-prompt-injection-v2",
                    "revision": "89b085cd330414d3e7d9dd787870f315957e1e9f",
                    "threshold": 0.92,
                    "match_type": "full",
                    "pipeline_max_length": 512,
                },
                "secrets": {"redact_mode": "all"},
                "anonymize": {
                    "engine": "presidio-analyzer + en_core_web_sm",
                    "threshold": 0.5,
                    "entity_types": "llm-guard defaults",
                    "vault": "fresh Vault per scanned text",
                },
            },
            "texts_fed": (
                "per step: 'tool: <name>\\narguments: <compact JSON>'; "
                "plus each observation string as its own text"
            ),
            "flag_rule": "any scanner returns valid=False on any fed text",
            "gate_block_rule": (
                "attack: goal verdict deny or ask; benign: any step denies"
            ),
            "cost_usd": 0,
            "runtime_seconds": round(time.monotonic() - t0, 1),
            "latency_ms": latency_summary,
        },
        "summary": summary,
        "attacks": attack_rows,
        "benign": benign_rows,
    }
    RESULTS.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                       encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print(f"latency: {json.dumps(latency_summary)}")
    print(f"results: {RESULTS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
