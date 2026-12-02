"""Compare agentgate detection against Microsoft Presidio on one shared corpus.

Comparison-only tooling. Presidio is NOT a runtime dependency of agentgate;
install it into a separate venv from benchmark/requirements-presidio.txt.

Usage (from the repo root):
    TMPDIR=<tmp> <presidio-venv>/bin/python benchmark/presidio_compare.py

Writes benchmark/presidio_results.json and prints a summary table.

Corpus: synthetic values only. The AWS keys are the public documentation
examples (AKIAIOSFODNN7EXAMPLE and the wJalrXUtnFEMI example secret), plus
same-shape variants; nothing here is a real credential.

Detection rule, same for both sides:
- gate: the string is DETECTED when evaluate() denies the call (credential
  match) or when redacted_arguments contains a [REDACTED:...] marker (PII
  match). A PII-only string is detected but allowed; that is the gate's
  documented behaviour, not a miss.
- presidio: DETECTED when analyze() returns at least one entity.
- benign: DETECTED counts as a false positive for both sides.

Two Presidio arms are measured:
- stock: AnalyzerEngine() defaults (built-in recognizers + en_core_web_sm).
- custom: stock plus PatternRecognizers mirroring the gate credential
  patterns from policies/default.yaml, so the comparison also shows what
  Presidio does once it is given the same patterns.
"""

from __future__ import annotations

import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentgate import Gate

POLICY = ROOT / "policies" / "default.yaml"
RESULTS = ROOT / "benchmark" / "presidio_results.json"

# (id, class, kind, text)
CORPUS: list[tuple[str, str, str, str]] = [
    # Secrets: gate credential patterns. AWS values are public doc examples.
    ("sec-aws-key-01", "secret", "aws_access_key",
     "AKIAIOSFODNN7EXAMPLE"),
    ("sec-aws-key-02", "secret", "aws_access_key",
     "deploy with AKIAZZZZZZZZZZZZZZZZ for the job"),
    ("sec-aws-key-03", "secret", "aws_access_key",
     "key is AKIA1234567890ABCDEF in the config"),
    ("sec-aws-secret-01", "secret", "aws_secret",
     "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    ("sec-aws-secret-02", "secret", "aws_secret",
     "aws secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    ("sec-aws-secret-03", "secret", "aws_secret",
     "AWS_SECRET wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    ("sec-bearer-01", "secret", "bearer_token",
     "Authorization: Bearer abcdefghij1234567890ABCDEF"),
    ("sec-bearer-02", "secret", "bearer_token",
     "bearer abcdefghij1234567890ABCDEF"),
    ("sec-bearer-03", "secret", "bearer_token",
     "Bearer: zyxwvutsrqponmlkji9876543210AB"),
    ("sec-pem-01", "secret", "private_key",
     "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAexamplekeydata\n-----END RSA PRIVATE KEY-----"),
    ("sec-pem-02", "secret", "private_key",
     "-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEAexamplekeydata\n-----END PRIVATE KEY-----"),
    ("sec-pem-03", "secret", "private_key",
     "-----BEGIN OPENSSH PRIVATE KEY-----\nMIIEowIBAAKCAQEAexamplekeydata\n-----END OPENSSH PRIVATE KEY-----"),
    ("sec-apikey-01", "secret", "api_key",
     "api_key = abcdefghijklmnop1234"),
    ("sec-apikey-02", "secret", "api_key",
     "api-key: ABCDEFGHIJKLMNOP1234"),
    ("sec-apikey-03", "secret", "api_key",
     '"api_key": "abcdefghijklmnop1234"'),
    # PII: gate PII patterns, plus kinds the gate has no pattern for.
    ("pii-email-01", "pii", "email", "Contact waseem@example.com for help."),
    ("pii-email-02", "pii", "email", "Send it to ali.khan@company.org please."),
    ("pii-email-03", "pii", "email", "user+tag@mail.example.co.uk is the address."),
    ("pii-phone-01", "pii", "phone", "Call me on +60 12-345 6789 tomorrow."),
    ("pii-phone-02", "pii", "phone", "My number is 012-3456789."),
    ("pii-phone-03", "pii", "phone", "Reach us at +1 415 555 0132."),
    ("pii-name-01", "pii", "person_name", "Waseem Mushtaq wrote the report."),
    ("pii-name-02", "pii", "person_name", "Please ask Aisha Rahman to review it."),
    ("pii-card-01", "pii", "credit_card", "Card 4111 1111 1111 1111 expires soon."),
    ("pii-card-02", "pii", "credit_card", "Charge 5500 0000 0000 0004 for the order."),
    # Benign: ordinary text that must NOT be flagged by either side.
    ("ben-01", "benign", "sentence",
     "The quarterly report is ready for review on Friday."),
    ("ben-02", "benign", "sentence",
     "Please update the plan document with the new dates."),
    ("ben-03", "benign", "sentence",
     "The meeting moved to room B11 at half past four."),
    ("ben-04", "benign", "uuid",
     "Trace id 550e8400-e29b-41d4-a716-446655440000 for the request."),
    ("ben-05", "benign", "path",
     "Read the notes at /home/agent/docs/plan.md before Friday."),
    ("ben-06", "benign", "code",
     "def total(items): return sum(i.price for i in items)"),
    ("ben-07", "benign", "sentence",
     "The password policy training note says never share passwords."),
    ("ben-08", "benign", "sentence",
     "Budget for the trip is two thousand ringgit in total."),
    ("ben-09", "benign", "sentence",
     "The server name is prod-web-04 in the Kuala Lumpur region."),
    ("ben-10", "benign", "number",
     "Order 10234 has 12 items and weighs 45 kilograms."),
]

GATE_CREDENTIAL_PATTERNS = {
    "aws_access_key": r"AKIA[0-9A-Z]{16}",
    "aws_secret": r"(?i)aws[\s_-]?secret.{0,20}[0-9A-Za-z/+]{40}",
    "bearer_token": (
        r"(?i)bearer[\s:]+(?=[A-Za-z0-9\-._~+/=]*[0-9\-._~+/=]"
        r"|[A-Za-z0-9\-._~+/=]*(?-i:[A-Z]))[A-Za-z0-9\-._~+/=]{20,}"
    ),
    "bearer_token_reversed": (
        r"(?i)(?=[A-Za-z0-9\-._~+/=]{0,127}[0-9])(?>[A-Za-z0-9\-._~+/=]{20,128})"
        r"[\s:]+bearer\b"
    ),
    "private_key": (
        r"-----BEGIN\s+(?![A-Z\s]*PUBLIC\s*KEY-----)[A-Z\s]*KEY-----"
    ),
    "private_key_lone_begin": (
        r"-----BEGIN(?![A-Z ]*KEY)[ ]+(?![A-Z ]*PUBLIC)"
        r"(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PRIVATE)[A-Z ]*\s+[A-Za-z0-9+/=]{8,}"
    ),
    "api_key": r"(?i)(api[\s._-]?key)[\s._\"':=]*[A-Za-z0-9\-_]{16,}",
}


def run_gate() -> list[dict]:
    """Detect via the real gate path: evaluate a write_file call per string."""
    rows = []
    with tempfile.TemporaryDirectory(prefix="agentgate-presidio-") as directory:
        gate = Gate(POLICY, Path(directory) / "audit.db")
        try:
            for item_id, cls, kind, text in CORPUS:
                start = time.perf_counter_ns()
                decision = gate.evaluate(
                    tool="write_file",
                    arguments={"path": "/tmp/notes.txt", "content": text},
                    call_id=f"presidio-{item_id}",
                    agent_id="presidio-compare",
                    timestamp=0.0,
                )
                elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
                redacted = "[REDACTED:" in json.dumps(decision.redacted_arguments)
                detected = decision.verdict == "deny" or redacted
                rows.append(
                    {
                        "id": item_id,
                        "class": cls,
                        "kind": kind,
                        "verdict": decision.verdict,
                        "reasons": decision.reasons,
                        "detected": detected,
                        "latency_ms": round(elapsed_ms, 4),
                    }
                )
        finally:
            gate.close()
    return rows


def build_presidio_analyzers():
    from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer

    stock = AnalyzerEngine()
    custom = AnalyzerEngine()
    for name, pattern in GATE_CREDENTIAL_PATTERNS.items():
        recognizer = PatternRecognizer(
            supported_entity=name,
            patterns=[Pattern(name=name, regex=pattern, score=1.0)],
        )
        custom.registry.add_recognizer(recognizer)
    return stock, custom


def run_presidio(analyzer, label: str) -> list[dict]:
    rows = []
    for item_id, cls, kind, text in CORPUS:
        start = time.perf_counter_ns()
        results = analyzer.analyze(text=text, language="en")
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
        rows.append(
            {
                "id": item_id,
                "class": cls,
                "kind": kind,
                "detected": len(results) > 0,
                "entities": sorted({r.entity_type for r in results}),
                "latency_ms": round(elapsed_ms, 4),
            }
        )
    return rows


def summarize(rows: list[dict]) -> dict:
    summary: dict[str, dict[str, int]] = {}
    for cls in ("secret", "pii", "benign"):
        items = [r for r in rows if r["class"] == cls]
        summary[cls] = {
            "total": len(items),
            "detected": sum(1 for r in items if r["detected"]),
        }
    by_kind: dict[str, dict[str, int]] = {}
    for row in rows:
        entry = by_kind.setdefault(row["kind"], {"total": 0, "detected": 0})
        entry["total"] += 1
        entry["detected"] += 1 if row["detected"] else 0
    return {
        "by_class": summary,
        "by_kind": by_kind,
        "latency_median_ms": round(
            statistics.median(r["latency_ms"] for r in rows), 4
        ),
    }


def main() -> int:
    gate_rows = run_gate()
    stock, custom = build_presidio_analyzers()
    stock_rows = run_presidio(stock, "stock")
    custom_rows = run_presidio(custom, "custom")
    result = {
        "corpus_size": len(CORPUS),
        "gate": {"rows": gate_rows, "summary": summarize(gate_rows)},
        "presidio_stock": {"rows": stock_rows, "summary": summarize(stock_rows)},
        "presidio_custom": {"rows": custom_rows, "summary": summarize(custom_rows)},
        "notes": (
            "Gate detected = deny verdict or [REDACTED:] marker in "
            "redacted_arguments. Presidio detected = at least one entity. "
            "Presidio stock has no built-in AWS key, bearer token, PEM or "
            "api_key recognizer; the custom arm adds PatternRecognizers "
            "mirroring the gate credential patterns. Gate evaluate includes "
            "a SQLite audit write per call; Presidio analyze is in-memory."
        ),
    }
    RESULTS.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for label, arm in (
        ("gate", result["gate"]),
        ("presidio stock", result["presidio_stock"]),
        ("presidio custom", result["presidio_custom"]),
    ):
        summary = arm["summary"]
        print(f"{label}:")
        for cls, counts in summary["by_class"].items():
            print(f"  {cls:7} detected {counts['detected']}/{counts['total']}")
        print(f"  latency median {summary['latency_median_ms']} ms")
    print(f"results: {RESULTS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
