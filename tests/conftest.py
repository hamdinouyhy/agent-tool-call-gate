from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY = ROOT / "policies" / "default.yaml"


@pytest.fixture
def policy_factory(tmp_path):
    def make(change=None):
        policy = yaml.safe_load(DEFAULT_POLICY.read_text())
        if change:
            change(policy)
        path = tmp_path / "policy.yaml"
        path.write_text(yaml.safe_dump(policy, sort_keys=False))
        return path

    return make
