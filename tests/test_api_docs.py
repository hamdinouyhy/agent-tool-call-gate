"""Every example in docs/API.md must execute and match the recorded output.

Runs docs/api_examples.py against a temporary copy of the recorded
output and fails if the fresh output differs from the committed
docs/API_EXAMPLES_OUTPUT.md.
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_api_examples_match_recorded_output(tmp_path):
    recorded = ROOT / "docs" / "API_EXAMPLES_OUTPUT.md"
    assert recorded.is_file(), "docs/API_EXAMPLES_OUTPUT.md is missing"
    expected = recorded.read_text(encoding="utf-8")
    fresh = tmp_path / "API_EXAMPLES_OUTPUT.md"

    env = dict(os.environ, AGENTGATE_API_EXAMPLES_OUTPUT=str(fresh))
    result = subprocess.run(
        [sys.executable, "docs/api_examples.py"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    actual = fresh.read_text(encoding="utf-8")
    assert actual == expected, (
        "docs/API_EXAMPLES_OUTPUT.md is stale: re-run "
        ".venv/bin/python docs/api_examples.py and commit the result\n"
        + result.stdout
    )


def test_api_doc_has_no_em_or_en_dashes():
    for name in ("docs/API.md", "docs/API_EXAMPLES_OUTPUT.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "\u2014" not in text, f"{name} contains an em dash"
        assert "\u2013" not in text, f"{name} contains an en dash"
