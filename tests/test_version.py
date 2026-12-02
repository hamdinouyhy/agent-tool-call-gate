"""The package version matches the version declared in pyproject.toml."""

import tomllib
from pathlib import Path

import agentgate

ROOT = Path(__file__).resolve().parents[1]


def test_version_matches_pyproject():
    with open(ROOT / "pyproject.toml", "rb") as handle:
        project = tomllib.load(handle)
    assert agentgate.__version__ == project["project"]["version"]
