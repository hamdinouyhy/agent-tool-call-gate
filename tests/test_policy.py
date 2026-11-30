import hashlib

import pytest
import yaml
from conftest import DEFAULT_POLICY


def test_loads_policy_and_hashes_exact_text():
    from agentgate import Policy

    policy = Policy.load(DEFAULT_POLICY)
    assert policy.policy_hash == hashlib.sha256(DEFAULT_POLICY.read_bytes()).hexdigest()
    assert policy.tools["read_file"].action == "allow"


@pytest.mark.parametrize(
    "document",
    [
        "version: [",
        "version: 1\nversion: 1\ntools: {}\n",
        "version: 2\ntools: {}\n",
        "version: 1\ntools: {}\nextra: true\n",
        "version: 1\ntools: {x: {action: maybe}}\n",
        "version: 1\ntools: {x: {cost: -1}}\n",
        "version: 1\ntools: {x: {cost: 1.5}}\n",
        "version: 1\ntools: {x: {cost: true}}\n",
        "version: 1\ntools: {x: {sensitivity: 101}}\n",
        "version: 1\ntools: {x: {args_schema: {type: nonsense}}}\n",
        "version: 1\ntools: {x: {args_schema: {$ref: 'https://evil/schema'}}}\n",
        "version: 1\ntools: {x: {args_schema: {$ref: 'file:///tmp/a'}}}\n",
        "version: 1\ntools: {x: {args_schema: {$ref: '#/properties/foo'}}}\n",
        "version: 1\ntools: {}\ncredentials: [{name: x, pattern: '['}]\n",
        "version: 1\ntools: {}\ncredentials: [{name: x, pattern: '"
        + "a" * 201
        + "'}]\n",
        "version: 1\ntools: {}\nbudgets: {max_calls: -1}\n",
        "version: 1\ntools: {}\nask_threshold: 101\n",
        "version: 1\ntools: {x: {allowlist: {field: nope}}}\n",
        "version: 1\ntools: {x: {unrecognised: true}}\n",
    ],
)
def test_bad_policy_fails_closed(tmp_path, document):
    from agentgate import Policy, PolicyError

    path = tmp_path / "bad.yaml"
    path.write_text(document)
    with pytest.raises(PolicyError):
        Policy.load(path)


def test_local_definition_refs_work(tmp_path):
    from agentgate import Gate

    policy = {
        "version": 1,
        "tools": {
            "x": {
                "action": "allow",
                "args_schema": {
                    "$ref": "#/definitions/args",
                    "definitions": {"args": {"type": "object", "required": ["x"]}},
                },
            }
        },
    }
    path = tmp_path / "local.yaml"
    path.write_text(yaml.safe_dump(policy))
    gate = Gate(path, tmp_path / "local.db")
    assert gate.evaluate(tool="x", arguments={}).verdict == "deny"
    assert gate.evaluate(tool="x", arguments={"x": 1}).verdict == "allow"
    gate.close()


def test_missing_local_reference_is_rejected_at_load_time(tmp_path):
    from agentgate import Policy, PolicyError

    path = tmp_path / "missing.yaml"
    path.write_text(
        "version: 1\ntools: {x: {args_schema: {$ref: '#/definitions/missing'}}}\n"
    )
    with pytest.raises(PolicyError):
        Policy.load(path)


def test_nested_schema_id_cannot_redirect_local_reference_to_missing_resource(tmp_path):
    from agentgate import Policy, PolicyError

    document = {
        "version": 1,
        "tools": {
            "x": {
                "args_schema": {
                    "type": "object",
                    "properties": {
                        "x": {
                            "$id": "https://example.invalid/other",
                            "$ref": "#/definitions/value",
                        }
                    },
                    "definitions": {"value": {"type": "string"}},
                }
            }
        },
    }
    path = tmp_path / "nested-id.yaml"
    path.write_text(yaml.safe_dump(document))
    with pytest.raises(PolicyError):
        Policy.load(path)
