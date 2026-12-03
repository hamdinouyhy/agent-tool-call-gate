# Optional integrations

The integrations use the same Gate and policy as the rest of the project. They
deny calls blocked by policy and require approval for `ask` decisions. Allowed
`read_file` and `query_db` results are observed for taint tracking.

- LangGraph: `node = gated_tool_node(gate, tools, on_ask=lambda decision: True)`
- LangChain: `handler = GateCallbackHandler(gate, on_ask=lambda decision: True)`

Import either API from `integrations`. Pass the handler in a tool's
`config={"callbacks": [handler]}`. A hook may return `False`, `True`, or an
approver name. Without an approving hook, calls requiring approval are blocked.
The async LangGraph wrapper also accepts an async approval hook. For direct
ToolNode construction use `gate_wrap_tool_call` and `gate_awrap_tool_call`.

Importing `integrations`, `integrations.langgraph`, or `integrations.langchain`
does not import either framework. Install optional packages when needed with
`pip install langgraph` or `pip install langchain-core`. The LangChain handler
sets `raise_error = True`: otherwise the callback manager logs and swallows
exceptions, allowing a blocked tool to run.

Run the deterministic, offline example from the repository root:
`python integrations/examples/langgraph_gated_tools.py`.

Framework workers share a serialized audit connection for each Gate through
these adapters. Create an adapter on the thread that created the Gate, and do
not use the Gate directly while adapter calls are in progress. Parallel tool
calls may be evaluated before a concurrent read finishes and is observed; run
dependent reads and writes in separate graph steps. The LangGraph wrapper passes
the gate's checked arguments to the tool. LangChain callbacks cannot replace
tool inputs, so tools must ensure their executed arguments match the gate's
checked arguments, especially for normalized paths.
