"""Optional OpenTelemetry spans: one span per ``Gate.evaluate()``.

The core installs and runs with zero new dependencies. The
``opentelemetry`` import is guarded: when the API package is not
installed, :data:`TRACING_AVAILABLE` is False and every function here
is a no-op, so a gate without OTel behaves exactly like a gate with
it, minus the spans. When the API is installed but no SDK or exporter
is configured, spans are created against the default no-op tracer and
discarded, which is standard OTel behaviour.

A span carries only safe attributes: the verdict, the sanitised tool
name, the latency, and the risk score. It never carries arguments or
any caller text.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

try:
    from opentelemetry import trace as _trace
except ImportError:  # pragma: no cover - exercised by the blocked-import test
    _trace = None

TRACING_AVAILABLE = _trace is not None


@contextmanager
def decision_span() -> Iterator[Any]:
    """Start the ``agentgate.evaluate`` span, or yield None when OTel
    is unavailable. Exceptions propagate and are NOT recorded on the
    span: exception text can carry caller data (an argument value in a
    ``ValueError`` message, a handler error), and a failed call has no
    decision to report, so the span ends unattributed instead.

    A broken tracer must never break evaluation (Phase 6 review, Codex
    finding 7): span entry and span exit are both guarded, so an
    exception from ``get_tracer``/``start_as_current_span`` or from
    span teardown is swallowed and the caller gets ``None`` as the
    span. Core exceptions still propagate unchanged.
    """
    if _trace is None:
        yield None
        return
    span = None
    entered = None
    try:
        tracer = _trace.get_tracer("agentgate")
        entered = tracer.start_as_current_span(
            "agentgate.evaluate",
            record_exception=False,
            set_status_on_exception=False,
        )
        span = entered.__enter__()
    except Exception:  # noqa: BLE001
        # Deliberate: observability is observation only. A tracer that
        # fails on setup must not stop the gate deciding.
        span = None
        entered = None
    try:
        yield span
    finally:
        if entered is not None:
            try:
                entered.__exit__(None, None, None)
            except Exception:  # noqa: BLE001, S110
                # Deliberate: a teardown failure must not escape after
                # the audit row and metric are recorded.
                pass


def set_span_attributes(
    span: Any,
    *,
    verdict: str,
    tool: str,
    latency_ms: float,
    risk_score: int,
) -> None:
    """Set the safe decision attributes on a span; a no-op when the
    span is None (OTel unavailable)."""
    if span is None:
        return
    span.set_attributes(
        {
            "agentgate.verdict": verdict,
            "agentgate.tool": tool,
            "agentgate.latency_ms": round(latency_ms, 3),
            "agentgate.risk_score": risk_score,
        }
    )
