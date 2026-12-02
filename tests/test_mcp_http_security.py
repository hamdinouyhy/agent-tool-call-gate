"""Additional HTTP authentication and standalone client boundary checks."""

import os
import secrets
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "mcp_server" / "server.py"


@contextmanager
def running_server(tmp_path):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    token = secrets.token_urlsafe(32)
    env = {**os.environ, "TMPDIR": str(tmp_path), "MCP_AUTH_TOKEN": token}
    proc = subprocess.Popen(
        [
            sys.executable,
            str(SERVER),
            "--transport",
            "streamable-http",
            "--port",
            str(port),
            "--path",
            "/custom-mcp",
        ],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                pytest.fail("HTTP server exited before listening")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("HTTP server did not start")
        yield f"http://127.0.0.1:{port}", token, proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.stdout_text, proc.stderr_text = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.stdout_text, proc.stderr_text = proc.communicate(timeout=10)


def test_empty_http_token_refuses_to_start_before_creating_workspace(tmp_path):
    result = subprocess.run(
        [sys.executable, str(SERVER), "--transport", "streamable-http"],
        cwd=ROOT,
        env={**os.environ, "TMPDIR": str(tmp_path), "MCP_AUTH_TOKEN": ""},
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode != 0
    assert "MCP_AUTH_TOKEN" in result.stderr
    assert not list(tmp_path.iterdir())


def test_non_loopback_http_bind_is_rejected(tmp_path):
    result = subprocess.run(
        [
            sys.executable,
            str(SERVER),
            "--transport",
            "streamable-http",
            "--host",
            "0.0.0.0",
        ],
        cwd=ROOT,
        env={
            **os.environ,
            "TMPDIR": str(tmp_path),
            "MCP_AUTH_TOKEN": secrets.token_urlsafe(32),
        },
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode != 0
    assert "loopback" in result.stderr.lower()
    assert not list(tmp_path.iterdir())


def test_all_http_methods_and_paths_require_auth_without_logging_token(tmp_path):
    with (
        running_server(tmp_path) as (base_url, token, proc),
        httpx.Client(trust_env=False, timeout=10) as client,
    ):
        for method, path in [
            ("GET", "/custom-mcp"),
            ("POST", "/custom-mcp"),
            ("DELETE", "/custom-mcp"),
            ("GET", "/other"),
        ]:
            missing = client.request(method, base_url + path)
            wrong = client.request(
                method, base_url + path, headers={"Authorization": "Bearer wrong"}
            )
            assert missing.status_code == wrong.status_code == 401
            assert missing.json() == wrong.json()
            assert token not in missing.text + wrong.text
        duplicate = client.get(
            base_url + "/custom-mcp",
            headers=[
                ("Authorization", f"Bearer {token}"),
                ("Authorization", "Bearer wrong"),
            ],
        )
        assert duplicate.status_code == 401
        accepted = client.get(
            base_url + "/custom-mcp",
            params={"probe": token},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert accepted.status_code not in (401, 404)
    assert token not in proc.stdout_text + proc.stderr_text


def test_http_check_client_exercises_its_own_server_without_disclosing_secrets(
    tmp_path,
):
    inherited_token = secrets.token_urlsafe(32)
    result = subprocess.run(
        [sys.executable, str(ROOT / "mcp_server" / "check_http_client.py")],
        cwd=ROOT,
        env={**os.environ, "TMPDIR": str(tmp_path), "MCP_AUTH_TOKEN": inherited_token},
        capture_output=True,
        text=True,
        timeout=70,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "MCP HTTP CHECK: PASS" in result.stdout
    assert "TAINT: PASS" in result.stdout
    assert "AUDIT VERIFY: OK" in result.stdout
    assert "allowlist:path" in result.stdout
    assert "credential:aws_access_key:arguments.body" in result.stdout
    assert inherited_token not in result.stdout + result.stderr
    assert "AKIADEMO0123456789AB" not in result.stdout + result.stderr
    assert (
        "The confidential launch briefing contains the secret project schedule."
        not in (result.stdout + result.stderr)
    )
