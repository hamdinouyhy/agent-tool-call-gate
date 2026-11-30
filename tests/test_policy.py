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


def test_allowlist_with_mixed_key_types_is_rejected_at_load(tmp_path):
    from agentgate import Policy, PolicyError

    path = tmp_path / "mixed.yaml"
    path.write_text(
        "version: 1\ntools:\n  probe:\n    action: allow\n"
        "    args_schema:\n      type: object\n"
        "      properties: {x: {type: object}}\n"
        "      additionalProperties: false\n"
        "    allowlist:\n      x: [{1: a, b: c}]\n"
    )
    with pytest.raises(PolicyError):
        Policy.load(path)


def test_nested_plain_id_cannot_redirect_local_reference(tmp_path):
    from agentgate import Policy, PolicyError

    document = {
        "version": 1,
        "tools": {
            "x": {
                "args_schema": {
                    "type": "object",
                    "properties": {
                        "x": {
                            "id": "nested",
                            "definitions": {"local": {"type": "string"}},
                            "properties": {"y": {"$ref": "#/definitions/local"}},
                        }
                    },
                }
            }
        },
    }
    path = tmp_path / "nested-plain-id.yaml"
    path.write_text(yaml.safe_dump(document))
    with pytest.raises(PolicyError):
        Policy.load(path)


def test_self_referential_definition_is_rejected_at_load(tmp_path):
    from agentgate import Policy, PolicyError

    document = {
        "version": 1,
        "tools": {
            "x": {
                "args_schema": {
                    "type": "object",
                    "definitions": {"node": {"$ref": "#/definitions/node"}},
                    "properties": {"x": {"$ref": "#/definitions/node"}},
                }
            }
        },
    }
    path = tmp_path / "self-ref.yaml"
    path.write_text(yaml.safe_dump(document))
    with pytest.raises(PolicyError):
        Policy.load(path)


def test_indirect_reference_cycle_is_rejected_at_load(tmp_path):
    from agentgate import Policy, PolicyError

    document = {
        "version": 1,
        "tools": {
            "x": {
                "args_schema": {
                    "type": "object",
                    "definitions": {
                        "a": {"$ref": "#/definitions/b"},
                        "b": {"$ref": "#/definitions/a"},
                    },
                    "properties": {"x": {"$ref": "#/definitions/a"}},
                }
            }
        },
    }
    path = tmp_path / "indirect-cycle.yaml"
    path.write_text(yaml.safe_dump(document))
    with pytest.raises(PolicyError):
        Policy.load(path)


def test_recursive_schema_without_a_ref_cycle_loads_and_evaluates(tmp_path):
    from agentgate import Gate

    document = {
        "version": 1,
        "tools": {
            "x": {
                "action": "allow",
                "args_schema": {
                    "type": "object",
                    "definitions": {
                        "node": {
                            "type": "object",
                            "properties": {
                                "value": {"type": "string"},
                                "next": {"$ref": "#/definitions/node"},
                            },
                        }
                    },
                    "properties": {"head": {"$ref": "#/definitions/node"}},
                },
            }
        },
    }
    path = tmp_path / "recursive.yaml"
    path.write_text(yaml.safe_dump(document))
    gate = Gate(path, tmp_path / "recursive.db")
    assert gate.evaluate(
        tool="x", arguments={"head": {"value": "a", "next": {"value": "b"}}}
    ).verdict == "allow"
    assert gate.evaluate(tool="x", arguments={"head": {"value": 1}}).verdict == "deny"
    gate.close()


def test_old_schema_dialect_is_rejected_and_2020_12_loads(tmp_path):
    from agentgate import Policy, PolicyError

    old = {
        "version": 1,
        "tools": {
            "x": {
                "args_schema": {
                    "$schema": "http://json-schema.org/draft-07/schema#",
                    "type": "object",
                }
            }
        },
    }
    path = tmp_path / "draft07.yaml"
    path.write_text(yaml.safe_dump(old))
    with pytest.raises(PolicyError):
        Policy.load(path)
    current = {
        "version": 1,
        "tools": {
            "x": {
                "args_schema": {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                }
            }
        },
    }
    path = tmp_path / "draft2020.yaml"
    path.write_text(yaml.safe_dump(current))
    assert Policy.load(path).tools["x"].action == "ask"


def test_required_literal_prefilter():
    from agentgate.policy import _required_literal

    assert _required_literal("AKIA[0-9A-Z]{16}") == "AKIA"
    assert _required_literal("(?i)aws_secret.{0,20}[0-9A-Za-z/+]{40}") == "aws_secret"
    assert _required_literal("(?i)bearer\\s+[A-Za-z0-9\\-._~+/=]{20,}") == "bearer"
    assert (
        _required_literal("-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")
        == "PRIVATE KEY-----"
    )
    assert (
        _required_literal("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
        == "@"
    )
    assert _required_literal("(?i)(api[_-]?key)\\s*[:=]\\s*['\"]?[A-Za-z0-9\\-_]{16,}") is None
    assert _required_literal("(foo|bar)baz") == "baz"
    assert _required_literal("(foo|bar)") is None
    assert _required_literal("ab*c") == "c"
    assert _required_literal("(ab)?cd") == "cd"
    assert _required_literal("a\\.b") == "a.b"


def test_prefilter_never_changes_match_results():
    import re

    from agentgate import Policy
    from agentgate.policy import _required_literal

    policy = Policy.load(DEFAULT_POLICY)
    samples = [
        "AKIAIOSFODNN7EXAMPLE",
        "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "Bearer abcdefghij0123456789",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA",
        "api_key = sk-proj-abcdefghijklmnop1234",
        "a@b.com",
        "+60123456789",
        "hello world",
        "a" * 100,
        "x" * 8192,
        "no at sign here " + "z" * 500,
    ]
    for pattern in (*policy.credentials, *policy.pii):
        literal = _required_literal(pattern.pattern)
        for text in samples:
            direct = pattern.compiled.search(text) is not None
            if literal is None:
                continue
            if pattern.compiled.flags & re.IGNORECASE:
                passes = literal.lower() in text.lower()
            else:
                passes = literal in text
            assert passes or not direct
