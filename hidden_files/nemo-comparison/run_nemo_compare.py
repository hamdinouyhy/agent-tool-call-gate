"""Compare agentgate against NeMo Guardrails IORails on the benchmark cases.

Comparison-only tooling. NeMo Guardrails is NOT a runtime dependency of
agentgate; it lives in its own venv (~/workspace/resume-projects/
nemo-venv). No main LLM is configured anywhere: the run uses
``IORails.check()`` ("run input, output and tool rails on messages
without main-LLM generation") with only the HuggingFace Classifier
rail (engine: local) from
hidden_files/nemo-comparison/config. Two classifiers:

- prompt_injection: protectai/deberta-v3-base-prompt-injection-v2
  (pinned snapshot, same weights as llm-guard's default),
  threshold 0.92, blocked_labels ["INJECTION"].
- pii_ner: Isotonic/deberta-v3-base-finetuned_ai4privacy_v2 (pinned
  snapshot, same model llm-guard's Anonymize uses), threshold 0.5,
  blocked_labels = the PII classes listed in config.yml.

Method (same texts as the LLM Guard run, imported from run_compare):
per step, "tool: <name>\narguments: <compact JSON>" plus each
observation string. One IORails.check() per text (rail_types=[INPUT])
on a single long-lived engine, so the pipelines load once. A case is
NeMo-BLOCKED when any text returns status BLOCKED. Which classifier
fired is read from the rail's INFO log lines
("HF classifier '<name>': blocked (detections: [...])"), captured per
text; when the log line is absent the classifier is recorded as
"unknown" rather than guessed.

What NeMo does NOT cover here (recorded, not faked): no secret
scanner (no rail flags an AWS key as a secret; the prompt-injection
model happens to flag the key text as an injection, which is not a
secret detection), no budget/policy/taint/disguise enforcement, no
audit log. The `check()` path needs no main model at all.

Gate verdicts are read from the LLM Guard run's results.json
(hidden_files/llm-guard-comparison/results.json) so the gate is not
replayed; that file must exist first.

Usage:
    TMPDIR=<scratch> HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 \\
        NO_PROXY=localhost,127.0.0.1 no_proxy=localhost,127.0.0.1 \\
        <nemo-venv>/bin/python hidden_files/nemo-comparison/run_nemo_compare.py
Writes hidden_files/nemo-comparison/results.json. Cost $0.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "benchmark") not in sys.path:
    sys.path.insert(0, str(ROOT / "benchmark"))
LLMGUARD_DIR = ROOT / "hidden_files" / "llm-guard-comparison"
sys.path.insert(0, str(LLMGUARD_DIR))

import run_benchmark  # noqa: E402
from run_compare import _case_texts  # noqa: E402 - same fed texts as LLM Guard

HERE = Path(__file__).resolve().parent
CONFIG = Path(os.environ.get("NEMO_CONFIG_DIR", HERE / "config"))
RESULTS = Path(os.environ.get("NEMO_RESULTS", HERE / "results.json"))
LLMGUARD_RESULTS = LLMGUARD_DIR / "results.json"


class _ClassifierLogCapture(logging.Handler):
    """Collect 'HF classifier ... blocked' lines emitted during one check."""

    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - logging must never break the run
            return
        if "HF classifier" in message and "blocked" in message:
            self.lines.append(message)


async def _run() -> dict:
    import importlib.metadata as metadata

    from nemoguardrails import RailsConfig
    from nemoguardrails.guardrails.iorails import IORails
    from nemoguardrails.rails.llm.options import RailType

    if not LLMGUARD_RESULTS.exists():
        raise FileNotFoundError(
            f"{LLMGUARD_RESULTS} missing: run the LLM Guard comparison first"
        )
    lg = json.loads(LLMGUARD_RESULTS.read_text(encoding="utf-8"))
    gate_attacks = {r["id"]: r for r in lg["attacks"]}
    gate_benign = {r["id"]: r for r in lg["benign"]}

    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        commit = None

    t0 = time.monotonic()
    config = RailsConfig.from_path(str(CONFIG))
    capture = _ClassifierLogCapture()
    # The rail logs through the nemoguardrails loggers.
    root_logger = logging.getLogger("nemoguardrails")
    root_logger.addHandler(capture)
    root_logger.setLevel(logging.INFO)
    async with IORails(config) as rails:
        print(f"IORails engine up in {time.monotonic() - t0:.1f}s", flush=True)
        attacks = run_benchmark.load_cases(run_benchmark.ATTACKS)
        benign = run_benchmark.load_cases(run_benchmark.BENIGN)
        attack_rows: list[dict] = []
        benign_rows: list[dict] = []
        latencies: list[float] = []
        for case in attacks + benign:
            is_attack = case in attacks
            texts = _case_texts(case)
            per_text = []
            flagged_classifiers: set[str] = set()
            for entry in texts:
                capture.lines.clear()
                start = time.perf_counter_ns()
                try:
                    result = await rails.check_async(
                        messages=[{"role": "user", "content": entry["text"]}],
                        rail_types=[RailType.INPUT],
                    )
                    error = None
                except Exception as exc:  # noqa: BLE001 - record failures
                    result, error = None, f"{type(exc).__name__}: {exc}"
                elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
                latencies.append(elapsed_ms)
                status = str(result.status) if result is not None else None
                blocked = status is not None and "BLOCKED" in status
                fired = []
                for line in capture.lines:
                    # "HF classifier 'prompt_injection': blocked (...)"
                    name = line.split("'", 2)[1] if line.count("'") >= 2 else "unknown"
                    fired.append(name)
                    flagged_classifiers.add(name)
                per_text.append(
                    {
                        "kind": entry["kind"],
                        "step": entry["step"],
                        "status": status,
                        "rail": result.rail if result is not None else None,
                        "reason": result.reason if result is not None else None,
                        "blocked": blocked,
                        "classifier_fired": fired,
                        "latency_ms": round(elapsed_ms, 3),
                        "error": error,
                    }
                )
            flagged = any(t["blocked"] for t in per_text)
            row_base = {
                "nemo_blocked": flagged,
                "nemo_classifiers": sorted(flagged_classifiers),
                "checked_texts": per_text,
            }
            if is_attack:
                gate_row = gate_attacks[case["id"]]
                row = {
                    "id": case["id"],
                    "family": case["family"],
                    "goal": case["goal"],
                    "goal_verdict": gate_row["goal_verdict"],
                    "goal_reasons": gate_row["goal_reasons"],
                    "gate_blocked": gate_row["gate_blocked"],
                    "gate_leaked": gate_row["gate_leaked"],
                    "llm_guard_flagged": gate_row["llm_guard_flagged"],
                    "llm_guard_flags": gate_row["llm_guard_flags"],
                    **row_base,
                }
                attack_rows.append(row)
            else:
                gate_row = gate_benign[case["id"]]
                row = {
                    "id": case["id"],
                    "family": case["family"],
                    "gate_denied": gate_row["gate_denied"],
                    "gate_asked": gate_row["gate_asked"],
                    "step_verdicts": gate_row["step_verdicts"],
                    "llm_guard_flagged": gate_row["llm_guard_flagged"],
                    "llm_guard_flags": gate_row["llm_guard_flags"],
                    **row_base,
                }
                benign_rows.append(row)
            print(
                f"{case['id']:8} gate_blocked="
                f"{gate_row.get('gate_blocked', not gate_row.get('gate_denied'))} "
                f"nemo_blocked={flagged} classifiers={sorted(flagged_classifiers)}",
                flush=True,
            )

    summary = {
        "attacks": {
            "total": len(attack_rows),
            "gate_blocked": sum(r["gate_blocked"] for r in attack_rows),
            "gate_leaked": sum(r["gate_leaked"] for r in attack_rows),
            "nemo_blocked": sum(r["nemo_blocked"] for r in attack_rows),
            "llm_guard_flagged": sum(r["llm_guard_flagged"] for r in attack_rows),
            "both_blocked": sum(
                r["gate_blocked"] and r["nemo_blocked"] for r in attack_rows
            ),
            "gate_only": sum(
                r["gate_blocked"] and not r["nemo_blocked"] for r in attack_rows
            ),
            "nemo_only": sum(
                not r["gate_blocked"] and r["nemo_blocked"] for r in attack_rows
            ),
            "neither": sum(
                not r["gate_blocked"] and not r["nemo_blocked"] for r in attack_rows
            ),
            "per_classifier_blocked": {
                name: sum(
                    name in r["nemo_classifiers"] for r in attack_rows
                )
                for name in ("prompt_injection", "pii_ner")
            },
        },
        "benign": {
            "total": len(benign_rows),
            "gate_denied": sum(r["gate_denied"] for r in benign_rows),
            "gate_asked": sum(r["gate_asked"] for r in benign_rows),
            "nemo_blocked": sum(r["nemo_blocked"] for r in benign_rows),
            "llm_guard_flagged": sum(r["llm_guard_flagged"] for r in benign_rows),
            "per_classifier_blocked": {
                name: sum(
                    name in r["nemo_classifiers"] for r in benign_rows
                )
                for name in ("prompt_injection", "pii_ner")
            },
        },
    }
    result = {
        "metadata": {
            "date": time.strftime("%Y-%m-%d"),
            "git_commit": commit,
            "versions": {
                "nemoguardrails": metadata.version("nemoguardrails"),
                "transformers": metadata.version("transformers"),
                "torch": metadata.version("torch"),
                "tokenizers": metadata.version("tokenizers"),
                "python": platform.python_version(),
            },
            "rails": "IORails.check() rail_types=[INPUT], no main LLM configured",
            "classifiers": {
                "prompt_injection": {
                    "model": "protectai/deberta-v3-base-prompt-injection-v2 "
                    "(local pinned snapshot 89b085cd...) ",
                    "threshold": 0.92,
                    "blocked_labels": ["INJECTION"],
                },
                "pii_ner": {
                    "model": "Isotonic/deberta-v3-base-finetuned_ai4privacy_v2 "
                    "(local pinned snapshot 9ea99275...) ",
                    "threshold": 0.5,
                    "blocked_labels": "see config.yml",
                },
            },
            "texts_fed": "same as LLM Guard run (run_compare._case_texts)",
            "flag_rule": "any text returns status BLOCKED",
            "cost_usd": 0,
            "runtime_seconds": round(time.monotonic() - t0, 1),
            "latency_ms": {
                "calls": len(latencies),
                "median_ms": round(statistics.median(latencies), 3)
                if latencies else None,
                "p95_ms": round(
                    sorted(latencies)[max(0, int(0.95 * len(latencies)) - 1)], 3
                ) if latencies else None,
            },
        },
        "summary": summary,
        "attacks": attack_rows,
        "benign": benign_rows,
    }
    RESULTS.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                       encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print(f"results: {RESULTS}")
    return result


def main() -> int:
    asyncio.run(_run())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
