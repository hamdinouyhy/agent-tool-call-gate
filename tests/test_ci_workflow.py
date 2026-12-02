"""Guard against the CI failure of 2 Dec 2026: the workflow installed only
requirements-dev.txt, so tests/test_mcp.py failed at collection with
ModuleNotFoundError: No module named 'mcp' (and the demo tests would have
failed next on the missing langgraph import). The workflow must install the
demo and MCP requirement files too, so the full suite runs in CI exactly as
it runs locally."""

from conftest import ROOT


def test_ci_installs_demo_and_mcp_requirements():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "demo/requirements-demo.txt" in workflow
    assert "mcp_server/requirements-mcp.txt" in workflow
