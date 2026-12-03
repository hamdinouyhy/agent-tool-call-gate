"""Structured JSON decision logs on a dedicated logger.

One JSON line per decision, on logger ``agentgate.decisions``. A line
carries only fields that are already safe: the verdict, the sanitised
tool name, the fixed reason codes, the risk score, the latency, and a
SHA-256 hash of the (already sanitised) call id. It never carries
arguments, raw call ids, or any caller text, so a secret in the call
cannot reach the log through this path.

The logger has no handlers by default, so emitting is a no-op until
the caller configures logging (standard ``logging`` module: set the
level and attach a handler, or call :func:`configure_decision_logging`
for a stdout JSON-lines handler). Emitting is skipped cheaply when
the logger is not enabled for INFO.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sys
from datetime import UTC, datetime

LOGGER_NAME = "agentgate.decisions"

_logger = logging.getLogger(LOGGER_NAME)
# Decision lines go only where the caller explicitly sends them: no
# propagation to the root logger, so a host app that configures root
# logging (logging.basicConfig) does not receive decision JSON it
# never asked for. Attach a handler with configure_decision_logging()
# or the standard logging API to receive them.
_logger.propagate = False


def get_decision_logger() -> logging.Logger:
    """The dedicated decision logger (``agentgate.decisions``)."""
    return _logger


def configure_decision_logging(
    level: int = logging.INFO, stream=None
) -> logging.Logger:
    """Attach a JSON-lines handler to the decision logger and set its level.

    The handler writes each log record's message (already a JSON line)
    to ``stream`` (stdout by default). Calling this twice adds no
    duplicate handler. Returns the logger, so callers can adjust it
    further with the standard ``logging`` API.
    """
    _logger.setLevel(level)
    if not any(
        isinstance(handler, logging.StreamHandler)
        and getattr(handler, "_agentgate_decisions", False)
        for handler in _logger.handlers
    ):
        handler = logging.StreamHandler(stream or sys.stdout)
        handler.setFormatter(logging.Formatter("%(message)s"))
        handler._agentgate_decisions = True  # type: ignore[attr-defined]
        _logger.addHandler(handler)
    return _logger


def emit_decision(
    *,
    verdict: str,
    tool: str,
    reasons: list[str],
    latency_ms: float,
    call_id: str,
    risk_score: int,
) -> None:
    """Emit one JSON decision line. Safe by construction: only the
    verdict, the sanitised tool name, fixed reason codes, the risk
    score, the latency, and a hash of the call id are recorded."""
    if not _logger.isEnabledFor(logging.INFO):
        return
    record = {
        "timestamp": datetime.now(UTC).isoformat(),
        "verdict": verdict,
        "tool": tool,
        "reasons": list(reasons),
        "risk_score": risk_score,
        "latency_ms": round(latency_ms, 3),
        # The call id is already the sanitised identity, but the log
        # carries only its hash: no caller-supplied id text ever lands
        # in a log line. Coerced to str first so a non-string id (only
        # reachable from a hand-built Decision, never from evaluate())
        # cannot raise inside the logger.
        "call_id_hash": hashlib.sha256(str(call_id).encode("utf-8")).hexdigest(),
    }
    _logger.info(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
