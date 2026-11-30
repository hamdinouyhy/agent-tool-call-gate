"""Load and validate policy text without permissive fallbacks."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml
from jsonschema import exceptions, validators


class PolicyError(ValueError):
    """The policy cannot be safely loaded."""


class _UniqueLoader(yaml.SafeLoader):
    pass


def _construct_mapping(loader, node, deep=False):
    loader.flatten_mapping(node)
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            if key in result:
                raise PolicyError("duplicate policy key")
            result[key] = loader.construct_object(value_node, deep=deep)
        except TypeError as exc:
            raise PolicyError("invalid policy key") from exc
    return result


_UniqueLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
)


@dataclass(frozen=True)
class Pattern:
    name: str
    pattern: str
    compiled: re.Pattern[str]


@dataclass(frozen=True)
class ToolRule:
    action: str
    description: str
    cost: int
    sensitivity: int
    args_schema: dict[str, Any]
    allowlist: dict[str, list[Any]]
    validator: Any


@dataclass(frozen=True)
class Policy:
    version: int
    default_action: str
    ask_threshold: int
    max_calls: int | None
    max_cost: int | None
    tools: dict[str, ToolRule]
    credentials: tuple[Pattern, ...]
    pii: tuple[Pattern, ...]
    policy_hash: str
    path: Path

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        path = Path(path)
        try:
            raw = path.read_bytes()
            document = yaml.load(raw, Loader=_UniqueLoader)
            return _build_policy(document, path, hashlib.sha256(raw).hexdigest())
        except PolicyError:
            raise
        except (OSError, ValueError, TypeError, yaml.YAMLError, RecursionError) as exc:
            raise PolicyError("could not load policy") from exc


def _object(value: Any, allowed: set[str], label: str) -> dict:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise PolicyError(f"{label} must be a mapping")
    if set(value) - allowed:
        raise PolicyError(f"unknown field in {label}")
    return value


def _integer(value: Any, label: str, maximum: int | None = None) -> int:
    if type(value) is not int or value < 0 or (maximum is not None and value > maximum):
        raise PolicyError(f"invalid {label}")
    return value


def _action(value: Any) -> str:
    if not isinstance(value, str) or value not in {"allow", "deny", "ask"}:
        raise PolicyError("invalid action")
    return value


def _patterns(value: Any) -> tuple[Pattern, ...]:
    if not isinstance(value, list):
        raise PolicyError("patterns must be a list")
    result = []
    names = set()
    for item in value:
        item = _object(item, {"name", "pattern"}, "pattern")
        name, expression = item.get("name"), item.get("pattern")
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", name)
            or name in names
        ):
            raise PolicyError("invalid pattern name")
        if not isinstance(expression, str) or len(expression) > 200:
            raise PolicyError("invalid pattern")
        try:
            compiled = re.compile(expression)
        except re.error as exc:
            raise PolicyError("invalid pattern") from exc
        names.add(name)
        result.append(Pattern(name, expression, compiled))
    return tuple(result)


def _check_refs(value: Any, root: dict) -> None:
    if isinstance(value, dict):
        if isinstance(value.get("$id"), str) or isinstance(value.get("id"), str):
            root = value
        for key, child in value.items():
            if key in {"$ref", "$dynamicRef", "$recursiveRef"}:
                if not isinstance(child, str) or not child.startswith("#/definitions/"):
                    raise PolicyError("only local definition references are allowed")
                target: Any = root
                for segment in unquote(child[2:]).split("/"):
                    if re.search(r"~(?![01])", segment):
                        raise PolicyError("invalid reference")
                    segment = segment.replace("~1", "/").replace("~0", "~")
                    if isinstance(target, dict) and segment in target:
                        target = target[segment]
                    elif (
                        isinstance(target, list)
                        and segment.isascii()
                        and segment.isdigit()
                        and int(segment) < len(target)
                    ):
                        target = target[int(segment)]
                    else:
                        raise PolicyError("unresolved reference")
                if not isinstance(target, (dict, bool)):
                    raise PolicyError("reference must target a schema")
            _check_refs(child, root)
    elif isinstance(value, list):
        for child in value:
            _check_refs(child, root)


def _build_policy(document: Any, path: Path, digest: str) -> Policy:
    doc = _object(
        document,
        {
            "version",
            "defaults",
            "ask_threshold",
            "budgets",
            "tools",
            "credentials",
            "pii",
        },
        "policy",
    )
    if type(doc.get("version")) is not int or doc["version"] != 1:
        raise PolicyError("unsupported version")
    defaults = _object(doc.get("defaults", {}), {"action"}, "defaults")
    default_action = _action(defaults.get("action", "ask"))
    threshold = _integer(doc.get("ask_threshold", 60), "ask threshold", 100)
    budgets = _object(doc.get("budgets", {}), {"max_calls", "max_cost"}, "budgets")
    max_calls = (
        _integer(budgets["max_calls"], "max calls") if "max_calls" in budgets else None
    )
    max_cost = (
        _integer(budgets["max_cost"], "max cost") if "max_cost" in budgets else None
    )
    tool_map = doc.get("tools")
    if not isinstance(tool_map, dict) or any(
        not isinstance(name, str) or not name or len(name) > 256 for name in tool_map
    ):
        raise PolicyError("tools must be a mapping of names")
    tools = {}
    for name, raw_rule in tool_map.items():
        rule = _object(
            raw_rule,
            {
                "action",
                "description",
                "cost",
                "sensitivity",
                "args_schema",
                "allowlist",
            },
            "tool",
        )
        action = _action(rule.get("action", default_action))
        description = rule.get("description", "")
        if not isinstance(description, str):
            raise PolicyError("invalid description")
        cost = _integer(rule.get("cost", 0), "cost")
        sensitivity = _integer(rule.get("sensitivity", 0), "sensitivity", 100)
        schema = rule.get("args_schema", {})
        if not isinstance(schema, dict):
            raise PolicyError("schema must be an object")
        _check_refs(schema, schema)
        try:
            validator_cls = validators.validator_for(schema)
            validator_cls.check_schema(schema)
            validator = validator_cls(schema, registry=validators.SPECIFICATIONS)
        except (exceptions.SchemaError, ValueError, TypeError) as exc:
            raise PolicyError("invalid schema") from exc
        allowlist = rule.get("allowlist", {})
        if not isinstance(allowlist, dict):
            raise PolicyError("allowlist must be a mapping")
        for field, permitted in allowlist.items():
            if (
                not isinstance(field, str)
                or not field
                or not all(part for part in field.split("."))
                or not isinstance(permitted, list)
            ):
                raise PolicyError("invalid allowlist")
            try:
                json.dumps(permitted, allow_nan=False)
            except (ValueError, TypeError) as exc:
                raise PolicyError("invalid allowlist values") from exc
        tools[name] = ToolRule(
            action, description, cost, sensitivity, schema, allowlist, validator
        )
    return Policy(
        1,
        default_action,
        threshold,
        max_calls,
        max_cost,
        tools,
        _patterns(doc.get("credentials", [])),
        _patterns(doc.get("pii", [])),
        digest,
        path,
    )
