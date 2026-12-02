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


@pytest.fixture
def null_gate(tmp_path, policy_factory):
    from agentgate import Gate

    def configure(policy):
        policy["defaults"]["action"] = "allow"
        policy["ask_threshold"] = 100
        policy.pop("budgets", None)
        policy["credentials"] = []
        policy["pii"] = []
        for rule in policy["tools"].values():
            rule.update(action="allow", cost=0, sensitivity=0, args_schema={"type": "object"})
            rule.pop("allowlist", None)

    gate = Gate(policy_factory(configure), tmp_path / "null.db")
    yield gate
    gate.close()
