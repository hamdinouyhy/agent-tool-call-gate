"""Deterministic, fail-closed gate for proposed tool calls."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from jsonschema import validators

from .audit import AuditLog
from .models import Decision, ToolCall
from .policy import Policy, _thaw, prefilter_passes
from .redact import redact, sanitise
from .risk import score


def _valid_arguments(arguments: dict) -> bool:
    active = set()
    budget = [0]

    def charge(size: int) -> bool:
        # Estimated serialised size. The estimate is exact for plain JSON
        # and a lower bound when strings need escaping, so aborting above
        # the limit never rejects a legitimate input. Charging as the
        # traversal goes keeps a shared structure from expanding first and
        # being measured afterwards.
        budget[0] += size
        return budget[0] <= 65536

    def check(value: Any, depth: int) -> bool:
        if depth > 10:
            return False
        if value is None:
            return charge(4)
        if type(value) is bool:
            return charge(4)
        if type(value) is int:
            return charge(len(str(value)))
        if type(value) is float:
            return math.isfinite(value) and charge(len(repr(value)))
        if type(value) is str:
            # A string with more than 8192 code points is longer than 8192
            # bytes, so reject it without encoding the whole string first.
            if len(value) > 8192:
                return False
            size = len(value.encode("utf-8"))
            return size <= 8192 and charge(size + 2)
        if type(value) not in (dict, list) or id(value) in active:
            return False
        active.add(id(value))
        if isinstance(value, dict):
            if not charge(2 + len(value) + max(0, len(value) - 1)):
                active.remove(id(value))
                return False
            ok = all(
                type(key) is str and check(key, depth + 1) and check(child, depth + 1)
                for key, child in value.items()
            )
        else:
            if not charge(2 + max(0, len(value) - 1)):
                active.remove(id(value))
                return False
            ok = all(check(child, depth + 1) for child in value)
        active.remove(id(value))
        return ok

    try:
        return (
            check(arguments, 0)
            and len(
                json.dumps(
                    arguments,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    allow_nan=False,
                ).encode("utf-8")
            )
            <= 65536
        )
    except (
        ValueError,
        TypeError,
        UnicodeError,
        RecursionError,
        OverflowError,
        RuntimeError,
    ):
        return False


def _cap_redacted(value: Any) -> Any:
    if isinstance(value, str):
        return value[:8192]
    if isinstance(value, dict):
        result = {}
        for key, child in value.items():
            capped_key = _cap_redacted(key)
            if capped_key in result and isinstance(capped_key, str):
                suffix = 2
                while True:
                    ending = f"#{suffix}"
                    candidate = capped_key[: 8192 - len(ending)] + ending
                    if candidate not in result:
                        capped_key = candidate
                        break
                    suffix += 1
            result[capped_key] = _cap_redacted(child)
        return result
    if isinstance(value, list):
        return [_cap_redacted(child) for child in value]
    return value


def _identity(value: Any) -> bool:
    if type(value) is not str or not 0 < len(value) <= 256:
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def _valid_timestamp(value: Any) -> bool:
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def _safe_name(value: Any, policy: Policy) -> str:
    if type(value) is not str:
        return "invalid"
    if len(value) > 256:
        # Never regex-scan an overlong identifier: the scan itself is the
        # slow part, and the value is rejected either way. The stored value
        # is the fixed token "invalid", so no part of it can leak.
        return "invalid"
    return sanitise(value, policy).encode("utf-8", errors="replace").decode("utf-8")


def _safe_component(value: str) -> str:
    # Identifiers in reason codes come from policy, not the caller's values.
    return re.sub(r"[^A-Za-z0-9_-]", "_", value)[:100] or "field"


def _schema_reason(error) -> str:
    keyword = _safe_component(str(error.validator or "invalid"))
    if keyword == "required" and isinstance(error.instance, dict):
        for name in error.validator_value:
            if name not in error.instance and isinstance(name, str):
                return f"schema:required:{_safe_component(name)}"
    return f"schema:{keyword}"


def _credential_match(
    value: Any, policy: Policy, schema: dict
) -> tuple[str, str] | None:
    # Only schema-declared keys are copied into reason paths. Unknown keys can
    # contain arbitrary user text, so they are represented by a fixed token.
    def walk(item: Any, path: list[str], node: Any):
        if isinstance(item, str):
            for pattern in policy.credentials:
                if prefilter_passes(pattern, item) and pattern.compiled.search(item):
                    return pattern.name, ".".join(path)
        elif isinstance(item, dict):
            props = node.get("properties", {}) if isinstance(node, Mapping) else {}
            for key, child in item.items():
                if isinstance(key, str):
                    for pattern in policy.credentials:
                        if prefilter_passes(pattern, key) and pattern.compiled.search(
                            key
                        ):
                            # The key text never enters the reason: report
                            # the parent path, not the secret key itself.
                            return pattern.name, ".".join(path)
                known = key in props and isinstance(props[key], Mapping)
                part = _safe_component(key) if known else "field"
                found = walk(child, [*path, part], props[key] if known else {})
                if found:
                    return found
        elif isinstance(item, list):
            child_schema = node.get("items", {}) if isinstance(node, Mapping) else {}
            for index, child in enumerate(item):
                found = walk(child, [*path, str(index)], child_schema)
                if found:
                    return found
        return None

    return walk(value, ["arguments"], schema)


def _allowlist_violation(arguments: dict, allowlist: dict) -> str | None:
    for path, permitted in allowlist.items():
        value = arguments
        for part in path.split("."):
            if not isinstance(value, dict) or part not in value:
                return path
            value = value[part]
        normalized = json.dumps(
            value, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        )
        if not any(
            normalized
            == json.dumps(
                _thaw(option), sort_keys=True, ensure_ascii=False, separators=(",", ":")
            )
            for option in permitted
        ):
            return path
    return None


@dataclass(frozen=True)
class _Pending:
    call_id: str
    agent_id: str
    tool: str
    policy_hash: str
    risk_score: int
    cost: int


class Gate:
    """Evaluate calls and record decisions before returning them.

    A gate is single-writer and not thread safe. Callers must execute the checked
    arguments only after an allow, or after a pending ask has been approved.
    """

    def __init__(self, policy_path: str | Path, db_path: str | Path = "agentgate.db"):
        self.policy = Policy.load(policy_path)
        self._validators = {}
        for name, rule in self.policy.tools.items():
            schema = copy.deepcopy(_thaw(rule.args_schema))
            validator_cls = validators.validator_for(schema)
            validator = validator_cls(schema, registry=validators.SPECIFICATIONS)
            validator.schema = rule.args_schema
            self._validators[name] = validator
        self.audit = AuditLog(db_path)
        self._calls_used = 0
        self._cost_used = 0
        self._pending: dict[str, _Pending] = {}
        self._ids: set[str] = set()

    def _budget_reason(self, cost: int) -> str | None:
        if (
            self.policy.max_calls is not None
            and self._calls_used >= self.policy.max_calls
        ):
            return "budget:max_calls"
        if self.policy.max_cost is not None and (
            self._cost_used >= self.policy.max_cost
            or self._cost_used + cost > self.policy.max_cost
        ):
            return "budget:max_cost"
        return None

    def evaluate(
        self,
        call: ToolCall | None = None,
        *,
        tool: str | None = None,
        arguments: dict | None = None,
        call_id: str | None = None,
        agent_id: str | None = None,
        timestamp: float | None = None,
    ) -> Decision:
        if call is not None:
            if not isinstance(call, ToolCall) or any(
                value is not None
                for value in (tool, arguments, call_id, agent_id, timestamp)
            ):
                raise TypeError("provide a ToolCall or keyword arguments")
        else:
            if tool is None:
                raise TypeError("tool is required")
            if not isinstance(arguments, dict):
                raise TypeError("arguments must be a dict")
            kwargs = {"tool": tool, "arguments": arguments}
            if call_id is not None:
                kwargs["call_id"] = call_id
            if agent_id is not None:
                kwargs["agent_id"] = agent_id
            if timestamp is not None:
                kwargs["timestamp"] = timestamp
            call = ToolCall(**kwargs)
        if call.tool is None:
            raise TypeError("tool is required")
        if not isinstance(call.arguments, dict):
            raise TypeError("arguments must be a dict")

        # Pre-screen the caller-owned dict so an oversized input is rejected
        # before the snapshot copy is made. This reads the live dict, so it
        # can only pass or fail; every decision below uses the snapshot.
        prescreen_ok = _valid_arguments(call.arguments)
        try:
            checked = copy.deepcopy(call.arguments) if prescreen_ok else {}
            copied = prescreen_ok
        except (RuntimeError, RecursionError, TypeError, AttributeError, ValueError):
            checked = {}
            copied = False
        call = replace(call, arguments=checked)
        valid = (
            copied
            and _identity(call.tool)
            and _identity(call.call_id)
            and _identity(call.agent_id)
            and _valid_timestamp(call.timestamp)
            and _valid_arguments(call.arguments)
        )
        safe_id = _safe_name(call.call_id, self.policy)
        if valid and call.call_id in self._ids:
            raise ValueError("duplicate call id")
        safe_agent = _safe_name(call.agent_id, self.policy)
        safe_tool = _safe_name(call.tool, self.policy)
        snapshot = {"calls_used": self._calls_used, "cost_used": self._cost_used}
        safe_args = _cap_redacted(redact(call.arguments, self.policy)) if valid else {}
        checked = checked if valid else {}
        risk = score(call, self.policy) if valid else 0
        rule = self.policy.tools.get(call.tool) if valid else None
        cost = rule.cost if rule else 0
        if not valid:
            verdict, reason = "deny", "input_invalid"
        elif rule is None:
            verdict, reason = "deny", "unknown_tool"
        elif rule.action == "deny":
            verdict, reason = "deny", f"rule_deny:{_safe_component(call.tool)}"
        else:
            error = next(self._validators[call.tool].iter_errors(call.arguments), None)
            violation = (
                _allowlist_violation(call.arguments, rule.allowlist)
                if error is None
                else None
            )
            credential = (
                _credential_match(call.arguments, self.policy, rule.args_schema)
                if error is None and violation is None
                else None
            )
            budget_reason = (
                self._budget_reason(cost)
                if error is None and violation is None and credential is None
                else None
            )
            if error:
                verdict, reason = "deny", _schema_reason(error)
            elif violation is not None:
                verdict, reason = (
                    "deny",
                    "allowlist:"
                    + ".".join(_safe_component(part) for part in violation.split(".")),
                )
            elif credential:
                verdict, reason = "deny", f"credential:{credential[0]}:{credential[1]}"
            elif budget_reason:
                verdict, reason = "deny", budget_reason
            elif rule.action == "ask":
                verdict, reason = "ask", f"ask_rule:{_safe_component(call.tool)}"
            elif risk >= self.policy.ask_threshold:
                verdict, reason = "ask", "score_threshold"
            else:
                verdict, reason = "allow", None
        if verdict == "ask" and safe_id in self._pending:
            verdict, reason = "deny", "duplicate_sanitised_id"
        reasons = [sanitise(reason, self.policy)] if reason else []
        decision = Decision(
            verdict,
            reasons,
            risk,
            safe_args,
            safe_id,
            safe_tool,
            safe_agent,
            self.policy.policy_hash,
            snapshot,
            checked,
        )
        self.audit.append(
            entry_type="decision",
            ts=float(call.timestamp) if valid else time.time(),
            call_id=safe_id,
            agent_id=safe_agent,
            tool=safe_tool,
            arguments_redacted=safe_args,
            verdict=verdict,
            reasons=reasons,
            risk_score=risk,
            policy_hash=self.policy.policy_hash,
        )
        if valid:
            self._ids.add(call.call_id)
        if verdict == "allow":
            self._calls_used += 1
            self._cost_used += cost
        elif verdict == "ask":
            self._pending[safe_id] = _Pending(
                safe_id, safe_agent, safe_tool, self.policy.policy_hash, risk, cost
            )
        return decision

    def resolve(self, call_id: str, approved: bool, approver: str) -> str:
        if call_id not in self._pending:
            raise ValueError("call is not pending")
        if (
            type(approved) is not bool
            or not isinstance(approver, str)
            or not approver.strip()
            or len(approver) > 256
        ):
            raise ValueError("invalid resolution")
        decision = self._pending[call_id]
        cost = decision.cost
        reason = None
        if approved:
            try:
                current_hash = hashlib.sha256(self.policy.path.read_bytes()).hexdigest()
            except OSError:
                current_hash = ""
            if current_hash != decision.policy_hash:
                reason = "policy_changed"
            else:
                reason = self._budget_reason(cost)
        verdict = "allow" if approved and reason is None else "deny"
        reasons = [sanitise(reason, self.policy)] if reason else []
        self.audit.append(
            entry_type="resolution",
            ts=time.time(),
            call_id=decision.call_id,
            agent_id=decision.agent_id,
            tool=decision.tool,
            arguments_redacted={
                "approved": approved,
                "approver": sanitise(approver, self.policy),
            },
            verdict=verdict,
            reasons=reasons,
            risk_score=decision.risk_score,
            policy_hash=decision.policy_hash,
        )
        del self._pending[call_id]
        if verdict == "allow":
            self._calls_used += 1
            self._cost_used += cost
        return verdict

    def close(self) -> None:
        self.audit.close()
