"""Optional LangChain callback; the framework class is loaded on first use."""

from __future__ import annotations

import json
import threading

from . import _gate_lock, _observe, _resolve
from .errors import GateApprovalRequiredError, GateBlockedError
from .langgraph import _sync_approval

_class_lock = threading.Lock()


def __getattr__(name: str):
    if name != "GateCallbackHandler":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _class_lock:
        if name not in globals():
            globals()[name] = _make_handler_class()
        return globals()[name]


def _make_handler_class():
    try:
        from langchain_core.callbacks import BaseCallbackHandler
    except ImportError as exc:
        raise ImportError(
            "LangChain integration requires langchain-core: pip install langchain-core"
        ) from exc

    class GateCallbackHandler(BaseCallbackHandler):
        """Fail closed on denied and unapproved LangChain tool calls."""

        raise_error = True

        def __init__(self, gate, *, on_ask=None, agent_id="langchain"):
            self.gate = gate
            self.on_ask = on_ask
            self.agent_id = agent_id
            self.decisions = []
            self._reads = {}
            self._lock = _gate_lock(gate)

        def on_tool_start(
            self, serialized, input_str, *, run_id, parent_run_id=None,
            tags=None, metadata=None, inputs=None, **kwargs,
        ):
            name = serialized.get("name") if isinstance(serialized, dict) else None
            if not isinstance(name, str) or not name:
                return
            if isinstance(inputs, dict):
                arguments = inputs
            else:
                try:
                    arguments = json.loads(input_str)
                except (TypeError, ValueError):
                    arguments = {}
                if not isinstance(arguments, dict):
                    arguments = {}
            with self._lock:
                decision = self.gate.evaluate(
                    tool=name, arguments=arguments, call_id=str(run_id), agent_id=self.agent_id
                )
                self.decisions.append(decision)
            if decision.verdict == "deny":
                raise GateBlockedError(decision)
            if decision.verdict == "ask":
                approval = _sync_approval(self.on_ask, decision)
                if not approval or not _resolve(self.gate, self._lock, decision, approval):
                    raise GateApprovalRequiredError(decision)
            elif decision.verdict != "allow":
                raise GateBlockedError(decision)
            if decision.tool in {"read_file", "query_db"}:
                with self._lock:
                    self._reads[str(run_id)] = decision

        def on_tool_end(self, output, *, run_id, **kwargs):
            with self._lock:
                decision = self._reads.pop(str(run_id), None)
            if decision is not None and isinstance(output, str):
                _observe(self.gate, self._lock, decision, output)

        def on_tool_error(self, error, *, run_id, **kwargs):
            with self._lock:
                self._reads.pop(str(run_id), None)

    GateCallbackHandler.__qualname__ = "GateCallbackHandler"
    return GateCallbackHandler
