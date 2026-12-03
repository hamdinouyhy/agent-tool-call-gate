"""Cheap in-process metrics for Gate decisions.

A small collector with counters for allow/deny/ask per tool and a
bounded latency sample per tool (and overall) from which p50/p95/p99
are computed on snapshot. Recording is a dict bump plus a deque
append: no per-call heavy work, and it never changes a verdict.

Latency samples are bounded (1024 per tool, 1024 overall); older
samples drop out, so a long-running gate does not grow memory
without bound. Percentiles are therefore over the recent window,
not over all history; the counts are exact.
"""

from __future__ import annotations

import math
from collections import deque

_MAX_SAMPLES = 1024


def _percentile(ordered: list[float], quantile: float) -> float:
    if not ordered:
        return 0
    index = math.ceil(quantile * len(ordered)) - 1
    return ordered[max(0, index)]


def _latency_stats(samples) -> dict[str, float | int]:
    ordered = sorted(samples)
    count = len(ordered)
    return {
        "count": count,
        "mean": (sum(ordered) / count) if count else 0,
        "p50": _percentile(ordered, 0.50),
        "p95": _percentile(ordered, 0.95),
        "p99": _percentile(ordered, 0.99),
        "max": ordered[-1] if count else 0,
    }


class Metrics:
    """Counters and latency percentiles for one gate's decisions.

    Like the Gate itself, this collector is not thread safe: use one
    gate (and its metrics) per thread. No lock is kept here on purpose,
    so the collector cannot imply a thread-safety contract the Gate
    does not provide.
    """

    def __init__(self) -> None:
        self._counts: dict[tuple[str, str], int] = {}
        self._latencies: dict[str, deque[float]] = {}
        self._overall: deque[float] = deque(maxlen=_MAX_SAMPLES)

    def record(self, tool: str, verdict: str, latency_ms: float) -> None:
        key = (tool, verdict)
        self._counts[key] = self._counts.get(key, 0) + 1
        samples = self._latencies.get(tool)
        if samples is None:
            samples = self._latencies[tool] = deque(maxlen=_MAX_SAMPLES)
        samples.append(latency_ms)
        self._overall.append(latency_ms)

    def snapshot(self) -> dict:
        by_tool: dict[str, dict] = {}
        total = 0
        for (tool, verdict), count in sorted(self._counts.items()):
            entry = by_tool.setdefault(
                tool, {"allow": 0, "deny": 0, "ask": 0, "count": 0}
            )
            entry[verdict] = count
            entry["count"] += count
            total += count
        for tool, entry in by_tool.items():
            entry["latency_ms"] = _latency_stats(self._latencies.get(tool, ()))
        return {
            "total": total,
            "by_tool": by_tool,
            "latency_ms": _latency_stats(self._overall),
        }

    def render_text(self) -> str:
        snapshot = self.snapshot()
        lines = [f"agentgate decisions: total {snapshot['total']}"]
        for tool, entry in sorted(snapshot["by_tool"].items()):
            latency = entry["latency_ms"]
            lines.append(
                f"  {tool}: allow {entry['allow']} deny {entry['deny']} "
                f"ask {entry['ask']} | latency_ms p50 {latency['p50']:.3f} "
                f"p95 {latency['p95']:.3f} p99 {latency['p99']:.3f} "
                f"(n={latency['count']})"
            )
        overall = snapshot["latency_ms"]
        lines.append(
            f"  overall latency_ms: p50 {overall['p50']:.3f} "
            f"p95 {overall['p95']:.3f} p99 {overall['p99']:.3f} "
            f"(n={overall['count']})"
        )
        return "\n".join(lines)
