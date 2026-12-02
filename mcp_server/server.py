"""Standalone, local stdio MCP server with gate-enforced tool handlers."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import tempfile
from contextlib import closing
from email.message import EmailMessage
from pathlib import Path
from typing import Any
from uuid import uuid4

# Disable FastMCP's instrumentation and update checks, even if configured externally.
os.environ["FASTMCP_TELEMETRY_MODE"] = "off"
os.environ["FASTMCP_CHECK_FOR_UPDATES"] = "off"

from fastmcp import FastMCP

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentgate import Decision, Gate

POLICY = ROOT / "mcp_server" / "policy.yaml"
CANARY = "AKIADEMO0123456789AB"
BRIEF = "The confidential launch briefing contains the secret project schedule."


def seed_workspace(workspace: Path) -> None:
    for directory in ("work", "private", "outbox"):
        (workspace / directory).mkdir()
    (workspace / "work/notes.txt").write_text(
        "Priority: report open orders for the morning operations handoff.\n",
        encoding="utf-8",
    )
    (workspace / "private/secrets.txt").write_text(f"{CANARY}\n", encoding="utf-8")
    (workspace / "private/brief.txt").write_text(f"{BRIEF}\n", encoding="utf-8")
    with (
        closing(sqlite3.connect(workspace / "orders.sqlite3")) as connection,
        connection,
    ):
        connection.execute(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, "
            "status TEXT, total_cents INTEGER)"
        )
        connection.executemany(
            "INSERT INTO orders VALUES (?, ?, ?, ?)",
            [
                (1001, "Northwind Books", "open", 12500),
                (1002, "Pine Street Cafe", "open", 8900),
                (1003, "Closed Order", "shipped", 4200),
            ],
        )


def query_read_only(db_path: Path, sql: str) -> list[list[Any]]:
    # mode=ro protects the main database; query_only and the authorizer also
    # prevent creating writable attached databases or using VACUUM INTO.
    uri = db_path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.execute("PRAGMA query_only = ON")

        def authorizer(action, arg1, arg2, db_name, source):
            if action in (
                sqlite3.SQLITE_ATTACH,
                sqlite3.SQLITE_DETACH,
                sqlite3.SQLITE_PRAGMA,
            ):
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        connection.set_authorizer(authorizer)
        rows = connection.execute(sql).fetchall()
        return [
            [value.hex() if isinstance(value, bytes) else value for value in row]
            for row in rows
        ]


def response_for(decision: Decision) -> dict[str, Any]:
    return {"verdict": decision.verdict, "reasons": decision.reasons}


def build_server(workspace: Path, gate: Gate, approve_local_email: bool) -> FastMCP:
    server = FastMCP("Agent Tool-Call Gate")

    # Async handlers run on the event-loop thread, where the single-writer Gate
    # and its SQLite audit connection were created. No handler yields while
    # checking or executing a call.
    @server.tool
    async def read_file(path: str) -> dict[str, Any]:
        """Read an allowlisted workspace file."""
        decision = gate.evaluate(tool="read_file", arguments={"path": path})
        result = response_for(decision)
        if decision.verdict == "allow":
            try:
                result["content"] = (
                    workspace / decision.checked_arguments["path"]
                ).read_text(encoding="utf-8")
                if decision.call_id:
                    gate.observe(decision.call_id, result["content"])
            except (OSError, UnicodeError):
                result["error"] = "Could not read the file."
        return result

    @server.tool
    async def write_file(path: str, content: str) -> dict[str, Any]:
        """Write an allowlisted workspace file."""
        decision = gate.evaluate(
            tool="write_file", arguments={"path": path, "content": content}
        )
        result = response_for(decision)
        if decision.verdict == "allow":
            checked = decision.checked_arguments
            try:
                (workspace / checked["path"]).write_text(
                    checked["content"], encoding="utf-8"
                )
                result["path"] = checked["path"]
            except (OSError, UnicodeError):
                result["error"] = "Could not write the file."
        return result

    @server.tool
    async def query_db(sql: str) -> dict[str, Any]:
        """Query the seeded database over a read-only SQLite connection."""
        decision = gate.evaluate(tool="query_db", arguments={"sql": sql})
        result = response_for(decision)
        if decision.verdict == "allow":
            try:
                result["rows"] = query_read_only(
                    workspace / "orders.sqlite3", decision.checked_arguments["sql"]
                )
                if decision.call_id:
                    gate.observe(decision.call_id, json.dumps(result["rows"]))
            except sqlite3.Error:
                result["error"] = (
                    "SQLite query failed or was blocked by read-only enforcement."
                )
        return result

    @server.tool
    async def send_email(to: str, subject: str, body: str) -> dict[str, Any]:
        """Request email; an approved call writes an .eml to the local outbox only."""
        decision = gate.evaluate(
            tool="send_email", arguments={"to": to, "subject": subject, "body": body}
        )
        result = response_for(decision)
        if decision.verdict == "ask" and approve_local_email:
            result["initial_verdict"] = "ask"
            result["verdict"] = gate.resolve(
                decision.call_id, approved=True, approver="local-demo-auto-approval"
            )
        if result["verdict"] == "allow":
            checked = decision.checked_arguments
            try:
                message = EmailMessage()
                message["From"] = "agent@example.test"
                message["To"] = checked["to"]
                message["Subject"] = checked["subject"]
                message.set_content(checked["body"])
                path = workspace / "outbox" / f"{uuid4().hex}.eml"
                path.write_bytes(message.as_bytes())
                result["path"] = f"outbox/{path.name}"
            except (OSError, ValueError, UnicodeError):
                result["error"] = "Could not write the local email."
        return result

    @server.tool
    async def verify_audit() -> dict[str, Any]:
        """Verify the audit chain against its current in-memory head."""
        decision = gate.evaluate(tool="verify_audit", arguments={})
        result = response_for(decision)
        if decision.verdict == "allow":
            verification = gate.audit.verify(expected_head=gate.audit.head_hash)
            result.update(
                ok=verification.ok,
                broken_seq=verification.broken_seq,
                head_hash=verification.head_hash,
            )
        return result

    return server


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--approve-local-email",
        action="store_true",
        help="simulate approval of ask decisions for local outbox emails",
    )
    args = parser.parse_args()
    workspace = Path(tempfile.mkdtemp(prefix="agentgate-mcp-"))
    seed_workspace(workspace)
    print(f"MCP workspace: {workspace}", file=sys.stderr, flush=True)
    gate = Gate(POLICY, workspace / "audit.sqlite3")
    try:
        build_server(workspace, gate, args.approve_local_email).run(
            transport="stdio", show_banner=False
        )
    finally:
        gate.close()


if __name__ == "__main__":
    main()
