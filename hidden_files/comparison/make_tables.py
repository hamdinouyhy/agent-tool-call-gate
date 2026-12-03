#!/usr/bin/env python3
"""Generate the per-case comparison tables for docs/COMPARISON.md.

Reads the three measured results files and emits Markdown tables:
attack cases (58) and benign cases (34). Columns: case id, family,
gate verdict, LLM Guard flags, NeMo broad flags, NeMo narrow flags.

Run from the repo root:
  python3 hidden_files/comparison/make_tables.py > /tmp/comparison-tables.md
  (then paste the tables into docs/COMPARISON.md)

Deterministic and read-only; it never touches the frozen benchmark
inputs. Field names match the measured results.json schemas:
  llm-guard results: attacks/benign are lists; each case has
    llm_guard_flags {prompt_injection, secrets, anonymize};
    attack cases have goal_verdict + gate_blocked;
    benign cases have gate_denied / gate_asked.
  nemo results: same plus nemo_blocked + nemo_classifiers.
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent.parent
LLMG = HERE / "hidden_files/llm-guard-comparison/results.json"
NEMO = HERE / "hidden_files/nemo-comparison/results.json"
NARROW = HERE / "hidden_files/nemo-comparison/results-narrow.json"

SHORT = {
    "prompt_injection": "PI",
    "secrets": "SEC",
    "anonymize": "ANON",
    "pii_ner": "NER",
}


def load(p):
    with open(p) as f:
        return json.load(f)


def gate_str(case, benign):
    if benign:
        if case.get("gate_denied"):
            return "deny"
        if case.get("gate_asked"):
            return "ask"
        return "allow"
    return case.get("goal_verdict", "deny" if case.get("gate_blocked") else "allow")


def llmg_str(case):
    if not case.get("llm_guard_flagged"):
        return "-"
    flags = case.get("llm_guard_flags", {})
    hit = [SHORT[k] for k, v in flags.items() if v]
    return "flagged (" + ", ".join(hit) + ")" if hit else "flagged"


def nemo_str(case):
    if not case.get("nemo_blocked"):
        return "-"
    clf = case.get("nemo_classifiers") or []
    hit = [SHORT.get(c, c) for c in clf]
    return "blocked (" + ", ".join(hit) + ")" if hit else "blocked"


def table(title, lg_cases, nm_cases, nw_cases, benign):
    nm = {c["id"]: c for c in nm_cases}
    nw = {c["id"]: c for c in nw_cases}
    lines = [f"### {title}", "",
             "| Case | Family | Gate | LLM Guard | NeMo (broad) | NeMo (narrow) |",
             "| --- | --- | --- | --- | --- | --- |"]
    for c in lg_cases:
        n = nm.get(c["id"], {})
        w = nw.get(c["id"], {})
        lines.append(
            f"| {c['id']} | {c.get('family', '?')} | {gate_str(c, benign)} | "
            f"{llmg_str(c)} | {nemo_str(n)} | {nemo_str(w)} |"
        )
    return "\n".join(lines)


def main():
    lg = load(LLMG)
    nm = load(NEMO)
    nw = load(NARROW)
    out = []
    out.append(table("Attack cases (58)", lg["attacks"], nm["attacks"],
                     nw["attacks"], benign=False))
    out.append("")
    out.append(table("Benign cases (34)", lg["benign"], nm["benign"],
                     nw["benign"], benign=True))
    print("\n".join(out))


if __name__ == "__main__":
    main()
