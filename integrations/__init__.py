"""Optional framework integrations for the tool call gate."""

from __future__ import annotations

import importlib
import sqlite3
import threading
import weakref

__all__ = [
    "GateApprovalRequiredError",
    "GateBlockedError",
    "GateCallbackHandler",
    "gate_awrap_tool_call",
    "gate_wrap_tool_call",
    "gated_tool_node",
]

_EXPORTS = {
    "GateApprovalRequiredError": "errors",
    "GateBlockedError": "errors",
    "GateCallbackHandler": "langchain",
    "gate_awrap_tool_call": "langgraph",
    "gate_wrap_tool_call": "langgraph",
    "gated_tool_node": "langgraph",
}
_locks = weakref.WeakKeyDictionary()
_registry_lock = threading.Lock()


def __getattr__(name: str):
    module_name = _EXPORTS.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(f".{module_name}", __name__), name)
    globals()[name] = value
    return value


def _gate_lock(gate):
    """Prepare a Gate for framework worker threads and share its adapter lock.

    Gate's audit connection is created with SQLite's thread check enabled.
    Frameworks invoke tools on workers, so reopen that connection while keeping
    Gate's existing audit object, file lock, and in-memory state intact. All
    adapter operations for the same Gate use this lock.
    """
    from agentgate import Gate

    with _registry_lock:
        lock = _locks.get(gate)
        if lock is not None:
            return lock
        lock = threading.RLock()
        if isinstance(gate, Gate):
            audit = gate.audit
            old = audit._connection
            if old is None:
                raise ValueError("cannot integrate a closed Gate")
            database = old.execute("PRAGMA database_list").fetchone()[2]
            new = sqlite3.connect(
                database or ":memory:", isolation_level=None, check_same_thread=False
            )
            try:
                new.row_factory = old.row_factory
                if not database:
                    old.backup(new)
                new.execute("PRAGMA synchronous=NORMAL")
            except BaseException:
                new.close()
                raise
            old.close()
            audit._connection = new
        _locks[gate] = lock
        return lock


def _observe(gate, lock, decision, result: str) -> None:
    if decision.tool in {"read_file", "query_db"}:
        with lock:
            try:
                gate.observe(decision.call_id, result)
            except (ValueError, TypeError):
                pass


def _resolve(gate, lock, decision, approval) -> bool:
    approver = approval if isinstance(approval, str) and approval else "human"
    with lock:
        return gate.resolve(decision.call_id, approved=True, approver=approver) == "allow"
