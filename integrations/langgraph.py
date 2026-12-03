"""LangGraph ToolNode wrappers, with no framework imports at module import time."""

from __future__ import annotations

import copy
import importlib
import inspect

from . import _extract_text, _gate_lock, _observe, _resolve


def _approved(approval) -> bool:
    """Whether an approval-hook result approves the call.

    The documented contract (docs/INTEGRATIONS.md) is that a hook
    returns ``False``, ``True``, or an approver name. Any other truthy
    value (a dict such as ``{"approved": False}``, the integer 1, a
    non-empty list) must NOT approve: ``bool()`` would accept it and
    execute the call (Phase 6 review, Codex finding 5).
    """
    return approval is True or (isinstance(approval, str) and approval != "")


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


def _checked_request(request, checked):
    """Send the gate's checked snapshot to the tool, not the original arguments."""
    call = {**request.tool_call, "args": checked}
    if hasattr(request, "override"):
        return request.override(tool_call=call)
    checked_req = copy.copy(request)
    checked_req.tool_call = call
    return checked_req


def _read_result(gate, lock, result, message_type, decision, tool):
    """Observe a read result, or withhold it when it cannot be observed.

    ``tool`` is the raw tool name from the request: classification uses
    the raw name, never the decision's sanitised name, which can
    collide across distinct tools.

    Returns the result to pass on, or an error message when a read
    result carries no extractable text: the gate cannot fingerprint
    it, so handing it to the agent would silently drop the taint a
    later write depends on (Phase 6 review, Codex finding 3). A
    non-message result (for example a Command) is passed through
    unchanged: the wrapper cannot inspect it, and that residual is
    documented in docs/INTEGRATIONS.md.
    """
    if not isinstance(result, message_type):
        return result
    text = _extract_text(result.content)
    if text is not None:
        _observe(gate, lock, decision, text, tool)
        return result
    if gate.is_read_tool(tool):
        return message_type(
            content="Gate withheld an unobservable read result",
            tool_call_id=result.tool_call_id,
            status="error",
        )
    return result


def _evaluate(gate, lock, request, agent_id, tool_name):
    # The caller snapshots the tool name before evaluation: the
    # request must not be re-read after execution, when shared graph
    # state may have changed it, or the result would be classified by
    # a name the gate never evaluated.
    with lock:
        return gate.evaluate(
            tool=tool_name,
            arguments=request.tool_call["args"],
            call_id=request.tool_call["id"],
            agent_id=agent_id,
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
        tool_name = request.tool_call["name"]
        decision = _evaluate(gate, lock, request, agent_id, tool_name)
        # Snapshot the checked arguments BEFORE the approval hook runs:
        # the hook receives the decision, and a hook that mutates
        # decision.checked_arguments must not change what executes
        # (Phase 6 review, Codex finding 1). The snapshot is a deep
        # copy, so nested values are frozen too.
        checked = copy.deepcopy(decision.checked_arguments)
        allowed = decision.verdict == "allow"
        if decision.verdict == "ask":
            approval = _sync_approval(on_ask, decision)
            allowed = _approved(approval) and _resolve(gate, lock, decision, approval)
        if not allowed:
            return _blocked(message_type, request, decision)
        result = execute(_checked_request(request, checked))
        return _read_result(
            gate, lock, result, message_type, decision, tool_name
        )

    return wrapper


def gate_awrap_tool_call(gate, *, on_ask=None, agent_id="langgraph"):
    """Create an async LangGraph wrapper; approval hooks may be awaitable."""
    _, message_type = _framework()
    lock = _gate_lock(gate)

    async def wrapper(request, execute):
        tool_name = request.tool_call["name"]
        decision = _evaluate(gate, lock, request, agent_id, tool_name)
        # Snapshot before the approval hook, as in the sync wrapper.
        checked = copy.deepcopy(decision.checked_arguments)
        allowed = decision.verdict == "allow"
        if decision.verdict == "ask":
            approval = on_ask(decision) if on_ask is not None else False
            if inspect.isawaitable(approval):
                approval = await approval
            allowed = _approved(approval) and _resolve(gate, lock, decision, approval)
        if not allowed:
            return _blocked(message_type, request, decision)
        result = await execute(_checked_request(request, checked))
        return _read_result(
            gate, lock, result, message_type, decision, tool_name
        )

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
