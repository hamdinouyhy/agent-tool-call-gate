# MCP server mode

From the repository root, install the core and MCP dependencies with Python 3.12:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install -r mcp_server/requirements-mcp.txt
```

FastMCP 4.2.6 (with MCP SDK 2.3.0) was verified. Installing dependencies requires
network access; the server and client make no paid API calls and use no LLM.

Run the server as a stdio MCP subprocess from an MCP client:

```sh
.venv/bin/python mcp_server/server.py
```

Its stdout is reserved for MCP protocol messages. Startup information and the
temporary workspace path go to stderr. The server creates a fresh workspace on
each run and retains it for inspection, including a **synthetic** credential in
`private/secrets.txt`; delete the printed workspace when finished. A client uses
relative paths such as `work/notes.txt`, not the printed absolute path.

Run the end-to-end client, which starts its **own** server subprocess:

```sh
.venv/bin/python mcp_server/check_client.py
```

The client lists the tools, reads real notes and real rows from SQLite, then
attempts to read `private/secrets.txt` and to email a known synthetic credential.
The denied read supplies no secret; the second attempt is a separate hypothetical
call using the known fixture. Both denials include reason codes. Finally, the
client verifies the audit chain and prints its head. It exits nonzero if any
expectation fails. Tool results are structured objects with `verdict` and
`reasons`; an `ask` or `deny` does not execute the tool.

Email is never sent: an approved call writes an `.eml` file to `outbox/`. By
default, email gets an `ask` verdict and remains unexecuted; there is no human
approval interface in this version. To exercise the local writer, a client may
start the server with explicit **simulated** approval:

```sh
.venv/bin/python mcp_server/server.py --approve-local-email
```

This option automatically approves every email that reaches `ask`; it is not
human review. The gate still denies calls that fail earlier checks, including the
synthetic credential. Approvals are recorded in the audit chain.

The server permits only the exact policy-listed read and write paths under its
own `work/` directory and executes the gate's checked arguments. The workspace
must be protected from external modification, including replacement of files
with symlinks. The gate scans arguments, not tool results, and its regex rules
do not recognize every secret. MCP input validation can reject malformed calls
before a handler is reached.

The gate does not parse SQL. The SQLite executor opens the seeded database with
`mode=ro`, enables `query_only`, and blocks attachments, detachment, and PRAGMAs;
the gate may therefore allow a destructive statement which SQLite then rejects.
This is not a general SQL sandbox or a resource limit for expensive queries.

This version supports **stdio only**, has **no server authentication**, and is
intended for a trusted local client. The audit is single-writer: do not share its
database between processes. Verification compares against the gate's in-memory
head; detecting a complete chain replacement after restart requires keeping a head
independently outside the workspace.
