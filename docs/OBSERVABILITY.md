# Observability: metrics, JSON decision logs, optional OpenTelemetry spans

The gate is deterministic and has no LLM in the core; observability
observes decisions, it never changes them. All three pieces are
opt-out or opt-in, add no new runtime dependency, and never carry a
secret (see [Privacy guarantee](#privacy-guarantee)).

## Metrics

A small in-process collector (`agentgate/metrics.py`, class `Metrics`).
No new dependency. Recording is a dict bump plus a bounded deque
append per decision.

```python
from agentgate import Gate

gate = Gate("policies/default.yaml", "agentgate.db")
gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
print(gate.metrics_text())
```

`Gate.metrics_snapshot()` returns a dict:

```python
{
    "total": 1,
    "by_tool": {
        "read_file": {
            "allow": 1, "deny": 0, "ask": 0, "count": 1,
            "latency_ms": {"count": 1, "mean": 2.1, "p50": 2.1,
                           "p95": 2.1, "p99": 2.1, "max": 2.1},
        }
    },
    "latency_ms": {"count": 1, "mean": 2.1, "p50": 2.1,
                   "p95": 2.1, "p99": 2.1, "max": 2.1},
}
```

- Counters are exact: one increment per returned decision, per tool
  and verdict (`allow` / `deny` / `ask`). A raised error (bad input,
  duplicate id, audit failure) produces no decision and is not counted.
  A human resolution (`Gate.resolve`) is not counted either: an `ask`
  is counted once, when `evaluate()` returns it, so the counts match
  the eval loop exactly.
- Tool keys are policy-defined names only. A call to a tool the policy
  does not define is bucketed under the fixed label `unknown_tool`:
  caller-chosen tool names never become metrics keys, and the number
  of buckets is bounded by the policy size plus one. Membership is
  decided from the raw tool name, so an unknown tool literally named
  like a policy tool's sanitised form (for example
  `[REDACTED:aws_access_key]`) still lands in `unknown_tool` instead
  of that tool's bucket (Phase 6 review). The audit log
  keeps the exact sanitised tool name.
- Latency is wall time of the core evaluation in milliseconds,
  including the audit write but excluding the observers' own time
  (the log handler, the span) and the tracer startup, so it stays
  comparable regardless of the logging sink or tracer. The OTel
  span's own duration covers the full call including the observers.
  A broken tracer can never break evaluation: span entry and exit
  failures are swallowed and the decision is returned anyway
  (Phase 6 review). Percentiles are computed from a bounded
  recent window: at most 1024 samples per tool and 1024 overall;
  older samples drop out, so a long-running gate does not grow memory
  without bound.
- `Gate.metrics_text()` renders the same snapshot as plain text.

Disabling metrics:

```python
gate = Gate("policies/default.yaml", "agentgate.db", metrics=False)
```

The gate still evaluates exactly the same way; `metrics_snapshot()`
and `metrics_text()` return zeros. A fresh gate also snapshots zeros.

Measured overhead (1000-case mixed eval loop, `:memory:` DB, median
of 3 runs, this VM, 3 Dec 2026): observability off 2.816 ms/call;
on with the default (no log handler attached) 2.822 ms/call — the
difference (+0.006 ms/call, +0.2%) is inside run-to-run noise. With a
live JSON log handler attached, 3.215 ms/call (+0.399 ms/call); that
cost is the handler writing the JSON lines, not the gate.

## JSON decision logs

One JSON line per decision, on the dedicated logger
`agentgate.decisions` (module `agentgate/decision_log.py`, standard
`logging` module). A line carries only safe fields:

```json
{"timestamp": "2026-12-03T03:32:22.217420+00:00", "verdict": "deny",
 "tool": "send_email", "reasons": ["credential:aws_access_key:arguments.body"],
 "risk_score": 100, "latency_ms": 86.802,
 "call_id_hash": "b69ffb05cd072cb2edc62fc7473d190d603451a93b48123311cc0364cecf7c00"}
```

- `verdict`, `tool` (a policy-defined name, or the fixed label
  `unknown_tool` for a tool the policy does not define), `reasons`
  (fixed reason codes), `risk_score`, `latency_ms`, and `call_id_hash`
  (SHA-256 of the already-sanitised call id). No arguments, no raw
  call id, no caller text — see [Privacy guarantee](#privacy-guarantee).
- The logger has no handlers by default and does not propagate to the
  root logger, so emitting is a no-op until you configure it, and a
  host app that configures root logging (`logging.basicConfig`) does
  not receive decision lines it never asked for. Enable it with the
  helper, which attaches a JSON-lines handler to stdout (calling it
  twice adds no duplicate handler):

```python
from agentgate import configure_decision_logging

configure_decision_logging()  # INFO to stdout
```

  or with the standard `logging` API, for example to send the lines
  to a file or to set a different level:

```python
import logging

logger = logging.getLogger("agentgate.decisions")
logger.setLevel(logging.INFO)
logger.addHandler(logging.FileHandler("decisions.jsonl"))
```

- Disable per gate: `Gate(..., log_decisions=False)` evaluates
  normally and emits nothing. Setting the logger level above INFO
  (the default `WARNING`) also silences it, and the emit path
  short-circuits cheaply in that case.
- Logging never breaks evaluation: with no handlers attached,
  `evaluate()` still returns its decision (tested), and even a log
  handler whose `emit()` raises cannot turn a decided call into an
  exception — the observers run inside an isolation boundary and
  their failures are swallowed (tested). The audit entry is already
  committed and the decision stands.

## OpenTelemetry spans (optional)

One span per `evaluate()`, named `agentgate.evaluate`, from module
`agentgate/tracing.py`. The core installs and runs with zero new
dependencies: the `opentelemetry` import is guarded with
`try/except ImportError`, and when the package is absent
(`agentgate.TRACING_AVAILABLE` is `False`) spans are skipped cleanly
with no error and no behaviour change.

When the OpenTelemetry API is installed, configure a tracer provider
and exporter the usual way; the gate picks it up with no code change:

```python
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.export import ConsoleSpanExporter  # or OTLP

provider = TracerProvider()
provider.add_span_processor(BatchSpanProcessor(ConsoleSpanExporter()))
trace.set_tracer_provider(provider)
```

Span attributes (safe only, never arguments or caller text):

| Attribute | Value |
|---|---|
| `agentgate.verdict` | `allow`, `deny`, or `ask` |
| `agentgate.tool` | policy-defined tool name, or `unknown_tool` |
| `agentgate.latency_ms` | core evaluation time, ms |
| `agentgate.risk_score` | integer 0-100 |

A failed `evaluate()` (duplicate call id, bad input) still ends its
span, but the span records no exception and no error status:
exception text can carry caller data, and a failed call has no
decision to report. The span ends with no attributes.

When only the API package is installed and no SDK/exporter is
configured, spans are created against the default no-op tracer and
discarded — standard OTel behaviour, no error.

Tests: `tests/test_observability.py` asserts spans appear with the
attributes above when the OTel SDK is installed (it uses the SDK's
in-memory exporter), and asserts a clean skip in a subprocess where
the `opentelemetry` import is blocked. The live-span test skips when
the SDK is not installed; install `opentelemetry-sdk` (test-only,
not a core dependency) to run it.

## Privacy guarantee

- **No secrets in logs or spans.** Decision log lines and span
  attributes contain only the verdict, a policy-defined tool name (or
  the fixed `unknown_tool` label), fixed reason codes, the risk score,
  the latency, and a hash of the call id. Reason codes are constructed
  identifiers (a policy pattern name plus a field path, or a fixed
  code), never caller text; a reason's field component is a
  schema-declared argument name, or the fixed token `field` when the
  key is caller-chosen or when the declared name itself matches a
  credential or PII pattern; a `rule_deny` / `ask_rule` reason uses
  the sanitised tool name, so a credential-shaped policy tool name
  never reaches a log line raw. Spans never record exceptions. The call id
  in the log is a SHA-256 hash, not the id itself.
- **No arguments anywhere in observability.** Metrics keys are tool
  names and verdicts only. Nothing in this feature reads argument
  values.
- **Tested, not just claimed.** `tests/test_observability.py`
  evaluates a call whose arguments contain a real-looking AWS access
  key and asserts the secret string appears nowhere in the captured
  log output, and that span attributes contain no secret either.
- The audit log is the separate, authoritative record (hash-chained
  SQLite, redacted arguments); observability is a lightweight
  operational view on top of it, not a second audit trail.
