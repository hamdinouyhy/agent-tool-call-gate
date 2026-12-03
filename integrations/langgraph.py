"""LangGraph ToolNode wrappers, with no framework imports at module import time."""

from __future__ import annotations

import copy
import importlib
import inspect

from . import _gate_lock, _observe, _resolve


def _framework():
    try:
        importlib.import_module("langgraph")
    except ImportError as exc:
        raise ImportError("LangGraph integration requires langgraph: pip install langgraph") from exc
    try:
        from langchain_core.messages import ToolMessage
    except ImportError as exc:
        raise ImportError(
            "LangGraph integration requires langchain-core: pip install langchain-core"
        ) from exc
    try:
        from langgraph.prebuilt import ToolNode
    except ImportError as exc:
        raise ImportError("LangGraph integration requires langgraph: pip install langgraph") from exc
    return ToolNode, ToolMessage


def _checked_request(request, decision):
    """Send the gate's checked snapshot to the tool, not the original arguments."""
    call = {**request.tool_call, "args": decision.checked_arguments}
    if hasattr(request, "override"):
        return request.override(tool_call=call)
    checked = copy.copy(request)
    checked.tool_call = call
    return checked


def _evaluate(gate, lock, request, agent_id):
    call = request.tool_call
    with lock:
        return gate.evaluate(
            tool=call["name"], arguments=call["args"], call_id=call["id"], agent_id=agent_id
        )


def _blocked(message_type, request, decision):
    if decision.verdict == "deny":
        message = f"Gate deny: {', '.join(decision.reasons)}"
    else:
        message = "Gate approval required or approval was not granted"
    return message_type(content=message, tool_call_id=request.tool_call["id"], status="error")


def _sync_approval(on_ask, decision):
    approval = on_ask(decision) if on_ask is not None else False
    if inspect.isawaitable(approval):
        if inspect.iscoroutine(approval):
            approval.close()
        raise TypeError("A synchronous approval hook must not return an awaitable")
    return approval


def gate_wrap_tool_call(gate, *, on_ask=None, agent_id="langgraph"):
    """Create a synchronous LangGraph tool-call wrapper."""
    _, message_type = _framework()
    lock = _gate_lock(gate)

    def wrapper(request, execute):
        decision = _evaluate(gate, lock, request, agent_id)
        allowed = decision.verdict == "allow"
        if decision.verdict == "ask":
            approval = _sync_approval(on_ask, decision)
            allowed = bool(approval) and _resolve(gate, lock, decision, approval)
        if not allowed:
            return _blocked(message_type, request, decision)
        result = execute(_checked_request(request, decision))
        if isinstance(result, message_type) and isinstance(result.content, str):
            _observe(gate, lock, decision, result.content)
        return result

    return wrapper


def gate_awrap_tool_call(gate, *, on_ask=None, agent_id="langgraph"):
    """Create an async LangGraph wrapper; approval hooks may be awaitable."""
    _, message_type = _framework()
    lock = _gate_lock(gate)

    async def wrapper(request, execute):
        decision = _evaluate(gate, lock, request, agent_id)
        allowed = decision.verdict == "allow"
        if decision.verdict == "ask":
            approval = on_ask(decision) if on_ask is not None else False
            if inspect.isawaitable(approval):
                approval = await approval
            allowed = bool(approval) and _resolve(gate, lock, decision, approval)
        if not allowed:
            return _blocked(message_type, request, decision)
        result = await execute(_checked_request(request, decision))
        if isinstance(result, message_type) and isinstance(result.content, str):
            _observe(gate, lock, decision, result.content)
        return result

    return wrapper


def gated_tool_node(gate, tools, *, on_ask=None, agent_id="langgraph", name="tools"):
    """Create a ToolNode guarded for both sync and async invocations."""
    node_type, _ = _framework()
    return node_type(
        tools,
        name=name,
        wrap_tool_call=gate_wrap_tool_call(gate, on_ask=on_ask, agent_id=agent_id),
        awrap_tool_call=gate_awrap_tool_call(gate, on_ask=on_ask, agent_id=agent_id),
    )
