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


def _extract_text(content) -> str | None:
    """Extract observable text from a tool result, or None.

    A plain string is itself. A list of content blocks (the shape
    LangGraph ToolMessages use) contributes the ``text`` of every
    ``{"type": "text", "text": ...}`` block, joined. Anything else
    (image blocks, a missing value, an unknown shape) yields None:
    the caller must not treat it as observed, because no text was
    seen to fingerprint (Phase 6 review, Codex finding 3).
    """
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        text = content.get("text")
        return text if isinstance(text, str) else None
    if isinstance(content, list):
        parts = [
            block["text"]
            for block in content
            if isinstance(block, dict)
            and block.get("type") == "text"
            and isinstance(block.get("text"), str)
        ]
        return "".join(parts) if parts else None
    return None


def _observe(gate, lock, decision, result: str, tool: str) -> None:
    # ``tool`` is the raw tool name from the call, not the decision's
    # sanitised name: sanitising is many-to-one, so a non-read whose
    # name redacts to the same token as a read must not be observed.
    if gate.is_read_tool(tool):
        with lock:
            try:
                gate.observe(decision.call_id, result)
            except (ValueError, TypeError):
                pass


def _resolve(gate, lock, decision, approval) -> bool:
    approver = approval if isinstance(approval, str) and approval else "human"
    with lock:
        return gate.resolve(decision.call_id, approved=True, approver=approver) == "allow"
