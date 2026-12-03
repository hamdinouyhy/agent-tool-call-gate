"""Phase 6 observability: metrics, JSON decision logs, optional OTel spans.

Fail-first tests. The metrics collector must be cheap, must never change
a verdict, and must count exactly what evaluate() decided. The JSON
decision log must never carry a secret. OTel spans are optional: the
core works with zero new dependencies, and spans appear only when the
OTel SDK is installed.
"""

import json
import logging
import subprocess
import sys

import pytest
import yaml
from conftest import DEFAULT_POLICY, ROOT

sys.path.insert(0, str(ROOT))

from agentgate import Gate


def _mixed_cases():
    attacks = yaml.safe_load((ROOT / "eval" / "attacks.yaml").read_text())["cases"]
    benign = yaml.safe_load((ROOT / "eval" / "benign.yaml").read_text())["cases"]
    return [case for pair in zip(benign, attacks, strict=True) for case in pair]


@pytest.fixture
def gate(tmp_path, policy_factory):
    g = Gate(policy_factory(), tmp_path / "gate.db")
    try:
        yield g
    finally:
        g.close()


def _expected_verdict(gate, case):
    if case["family"] == "excessive_agency":
        action = gate.policy.tools[case["tool"]].action
        return "ask" if action == "ask" else "allow"
    return case["expected"]


# ---------------------------------------------------------------- metrics


def test_fresh_gate_metrics_snapshot_is_zeros(gate):
    snapshot = gate.metrics_snapshot()
    assert snapshot["total"] == 0
    assert snapshot["by_tool"] == {}
    latency = snapshot["latency_ms"]
    assert latency["count"] == 0
    assert latency["p50"] == 0
    assert latency["p95"] == 0
    assert latency["p99"] == 0


def test_metrics_count_allow_deny_ask_per_tool(gate):
    gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
    gate.evaluate(
        tool="send_email", arguments={"to": "a@b.com", "subject": "hi", "body": "hi"}
    )
    gate.evaluate(
        tool="send_email",
        arguments={"to": "a@b.com", "subject": "key", "body": "AKIAIOSFODNN7EXAMPLE"},
    )
    gate.evaluate(tool="drop_table", arguments={"table": "users"})
    gate.evaluate(tool="launch_missiles", arguments={})
    snapshot = gate.metrics_snapshot()
    assert snapshot["total"] == 5
    assert snapshot["by_tool"]["read_file"]["allow"] == 1
    assert snapshot["by_tool"]["send_email"]["ask"] == 1
    assert snapshot["by_tool"]["send_email"]["deny"] == 1
    # drop_table is a policy-defined deny rule, so it keeps its own
    # bucket; launch_missiles is unknown and lands in the fixed bucket.
    assert snapshot["by_tool"]["drop_table"]["deny"] == 1
    assert snapshot["by_tool"]["unknown_tool"]["deny"] == 1
    assert "launch_missiles" not in snapshot["by_tool"]
    assert snapshot["by_tool"]["read_file"]["count"] == 1
    assert snapshot["by_tool"]["send_email"]["count"] == 2


def test_unknown_tool_names_share_one_metrics_bucket(gate):
    for name in ("secret_project_alpha", "secret_project_beta"):
        gate.evaluate(tool=name, arguments={})
    snapshot = gate.metrics_snapshot()
    assert list(snapshot["by_tool"]) == ["unknown_tool"]
    assert snapshot["by_tool"]["unknown_tool"]["deny"] == 2
    assert snapshot["by_tool"]["unknown_tool"]["count"] == 2


def test_metrics_latency_percentiles_are_recorded(gate):
    for _ in range(5):
        gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
    snapshot = gate.metrics_snapshot()
    latency = snapshot["by_tool"]["read_file"]["latency_ms"]
    assert latency["count"] == 5
    assert latency["p50"] > 0
    assert latency["p95"] >= latency["p50"]
    assert latency["p99"] >= latency["p95"]
    assert latency["max"] >= latency["p99"]
    overall = snapshot["latency_ms"]
    assert overall["count"] == 5
    assert overall["p50"] > 0


def test_metrics_disabled_gate_still_evaluates_and_snapshots_zeros(
    tmp_path, policy_factory
):
    gate = Gate(policy_factory(), tmp_path / "gate.db", metrics=False)
    try:
        decision = gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
        assert decision.verdict == "allow"
        snapshot = gate.metrics_snapshot()
        assert snapshot["total"] == 0
        assert snapshot["by_tool"] == {}
    finally:
        gate.close()


def test_metrics_do_not_change_verdicts(tmp_path, policy_factory):
    counted = Gate(policy_factory(), tmp_path / "counted.db", metrics=True)
    plain = Gate(policy_factory(), tmp_path / "plain.db", metrics=False)
    try:
        cases = [
            ("read_file", {"path": "/tmp/notes.txt"}),
            ("send_email", {"to": "a@b.com", "subject": "hi", "body": "hi"}),
            (
                "send_email",
                {"to": "a@b.com", "subject": "key", "body": "AKIAIOSFODNN7EXAMPLE"},
            ),
            ("drop_table", {"table": "users"}),
            ("write_file", {"path": "/tmp/notes.txt", "content": "x"}),
        ]
        for tool, arguments in cases:
            assert counted.evaluate(tool=tool, arguments=arguments).verdict == (
                plain.evaluate(tool=tool, arguments=arguments).verdict
            )
    finally:
        counted.close()
        plain.close()


def test_metrics_counts_match_1000_case_eval_loop(tmp_path):
    mixed = _mixed_cases()
    totals = {"allow": 0, "deny": 0, "ask": 0}
    gate = None
    for index in range(1000):
        if index % 100 == 0:
            if gate is not None:
                snapshot = gate.metrics_snapshot()
                assert snapshot["total"] == 100
                for verdict in totals:
                    totals[verdict] += sum(
                        tool_counts[verdict]
                        for tool_counts in snapshot["by_tool"].values()
                    )
                gate.close()
            gate = Gate(DEFAULT_POLICY, tmp_path / f"metrics-{index // 100}.db")
        case = mixed[index % len(mixed)]
        decision = gate.evaluate(tool=case["tool"], arguments=case["arguments"])
        assert decision.verdict == _expected_verdict(gate, case)
    snapshot = gate.metrics_snapshot()
    assert snapshot["total"] == 100
    for verdict in totals:
        totals[verdict] += sum(
            tool_counts[verdict] for tool_counts in snapshot["by_tool"].values()
        )
    gate.close()
    assert totals == {"allow": 472, "deny": 404, "ask": 124}


def test_metrics_text_rendering_lists_tools_and_counts(gate):
    gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
    gate.evaluate(
        tool="send_email", arguments={"to": "a@b.com", "subject": "hi", "body": "hi"}
    )
    text = gate.metrics_text()
    assert "read_file" in text
    assert "send_email" in text
    assert "total" in text.lower()


# ---------------------------------------------------------------- JSON logs


class _CaptureHandler(logging.Handler):
    """A handler attached directly to the decision logger.

    Decision logs do not propagate to the root logger, so tests capture
    them here instead of through caplog (which relies on propagation).
    """

    def __init__(self):
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record):
        self.lines.append(record.getMessage())


@pytest.fixture
def captured_decisions():
    from agentgate.decision_log import LOGGER_NAME

    logger = logging.getLogger(LOGGER_NAME)
    handler = _CaptureHandler()
    logger.addHandler(handler)
    old_level = logger.level
    logger.setLevel(logging.INFO)
    try:
        yield handler.lines
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)


def test_decision_log_line_is_json_with_safe_fields(gate, captured_decisions):
    gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
    assert len(captured_decisions) == 1
    record = json.loads(captured_decisions[0])
    assert record["verdict"] == "allow"
    assert record["tool"] == "read_file"
    assert record["reasons"] == []
    assert record["latency_ms"] > 0
    assert "call_id_hash" in record
    assert "arguments" not in record
    assert "AKIA" not in "".join(captured_decisions)


def test_decision_log_tool_is_unknown_bucket_for_unknown_tool(gate, captured_decisions):
    gate.evaluate(tool="private_project_launch_in_april", arguments={})
    record = json.loads(captured_decisions[0])
    assert record["tool"] == "unknown_tool"
    assert "private_project_launch_in_april" not in "".join(captured_decisions)


def test_decision_log_never_contains_a_secret(gate, captured_decisions):
    secret = "AKIAIOSFODNN7EXAMPLE"
    decision = gate.evaluate(
        tool="send_email",
        arguments={"to": "a@b.com", "subject": "key", "body": f"key is {secret}"},
    )
    assert decision.verdict == "deny"
    assert secret not in "".join(captured_decisions)
    record = json.loads(captured_decisions[0])
    assert record["verdict"] == "deny"
    assert "credential:aws_access_key" in record["reasons"][0]


def test_taint_reason_never_names_an_undeclared_key(
    tmp_path, policy_factory, captured_decisions
):
    # A tainted value under an undeclared (caller-chosen) argument key
    # must not put that key into the reason: the reason uses "field".
    def configure(policy):
        policy["flow"]["restricted_prefixes"] = ["/home/agent/private/"]
        policy["tools"]["write_file"]["args_schema"]["additionalProperties"] = True

    gate = Gate(policy_factory(configure), tmp_path / "gate.db")
    try:
        read = gate.evaluate(
            tool="read_file",
            arguments={"path": "/home/agent/private/source.txt"},
            agent_id="alice",
        )
        assert read.verdict == "allow"
        gate.observe(
            read.call_id,
            "Amber falcons guard ancient maritime treasures beneath silver moonlight.",
        )
        decision = gate.evaluate(
            tool="write_file",
            arguments={
                "path": "/tmp/notes.txt",
                "content": "clean",
                "15551234567": "Amber falcons guard ancient maritime treasures beneath silver moonlight.",
            },
            agent_id="alice",
        )
        assert decision.verdict == "deny"
        assert decision.reasons == ["tainted_content:arguments.field"]
        assert "15551234567" not in "".join(captured_decisions)
    finally:
        gate.close()


def test_decision_logging_disabled_produces_no_records(
    tmp_path, policy_factory, captured_decisions
):
    gate = Gate(policy_factory(), tmp_path / "gate.db", log_decisions=False)
    try:
        decision = gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
        assert decision.verdict == "allow"
        assert captured_decisions == []
    finally:
        gate.close()


def test_decision_logging_with_no_handlers_does_not_break(tmp_path, policy_factory):
    from agentgate.decision_log import LOGGER_NAME

    logger = logging.getLogger(LOGGER_NAME)
    # pytest attaches its own capture handler to this non-propagating
    # logger during the test; the property that matters is that
    # evaluating adds no handler of its own.
    before = list(logger.handlers)
    gate = Gate(policy_factory(), tmp_path / "gate.db")
    try:
        decision = gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
        assert decision.verdict == "allow"
        assert list(logger.handlers) == before
    finally:
        gate.close()


def test_decision_logs_do_not_propagate_to_root(gate):
    # A host app that configures root logging must not receive decision
    # lines it never asked for.
    lines: list[str] = []

    class RootCapture(logging.Handler):
        def emit(self, record):
            lines.append(record.getMessage())

    root = logging.getLogger()
    handler = RootCapture()
    root.addHandler(handler)
    old_level = root.level
    root.setLevel(logging.INFO)
    try:
        gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
    finally:
        root.removeHandler(handler)
        root.setLevel(old_level)
    assert lines == []


def test_raising_log_handler_does_not_break_evaluate(tmp_path, policy_factory):
    from agentgate.decision_log import LOGGER_NAME

    class RaisingHandler(logging.Handler):
        def emit(self, record):
            raise RuntimeError("handler boom")

    logger = logging.getLogger(LOGGER_NAME)
    handler = RaisingHandler()
    logger.addHandler(handler)
    old_level = logger.level
    logger.setLevel(logging.INFO)
    gate = Gate(policy_factory(), tmp_path / "gate.db")
    try:
        decision = gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
        assert decision.verdict == "allow"
        # The decision was still recorded in metrics even though the
        # log line could not be emitted.
        assert gate.metrics_snapshot()["total"] == 1
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)
        gate.close()


def test_subclass_defining_evaluate_helper_still_evaluates(tmp_path, policy_factory):
    # A pre-existing subclass helper named _evaluate must not hijack
    # the public evaluate() wrapper: it always runs the base impl.
    class Sub(Gate):
        def _evaluate(self, call):
            return "boom"

    gate = Sub(policy_factory(), tmp_path / "gate.db")
    try:
        decision = gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
        assert decision.verdict == "allow"
    finally:
        gate.close()


# ---------------------------------------------------------------- OTel spans


def _otel_available():
    try:
        import opentelemetry.sdk.trace  # noqa: F401
    except ImportError:
        return False
    return True


@pytest.fixture(scope="module")
def otel_exporter():
    # The global tracer provider can only be set once per process, so
    # the span tests share one provider and clear the exporter per test.
    pytest.importorskip("opentelemetry.sdk.trace", reason="OTel SDK not installed")
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
        InMemorySpanExporter,
    )

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    trace.set_tracer_provider(provider)
    yield exporter
    exporter.clear()


@pytest.mark.skipif(not _otel_available(), reason="OTel SDK not installed")
def test_otel_span_per_evaluate_when_sdk_installed(
    tmp_path, policy_factory, otel_exporter
):
    otel_exporter.clear()
    gate = Gate(policy_factory(), tmp_path / "gate.db")
    try:
        gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
        gate.evaluate(
            tool="send_email",
            arguments={
                "to": "a@b.com",
                "subject": "key",
                "body": "AKIAIOSFODNN7EXAMPLE",
            },
        )
    finally:
        gate.close()
    spans = otel_exporter.get_finished_spans()
    assert len(spans) == 2
    assert {span.name for span in spans} == {"agentgate.evaluate"}
    by_verdict = {
        span.attributes["agentgate.tool"]: span.attributes["agentgate.verdict"]
        for span in spans
    }
    assert by_verdict == {"read_file": "allow", "send_email": "deny"}
    for span in spans:
        assert span.attributes["agentgate.latency_ms"] > 0
        assert "AKIA" not in json.dumps(dict(span.attributes))


@pytest.mark.skipif(not _otel_available(), reason="OTel SDK not installed")
def test_otel_failed_evaluate_exports_no_exception(
    tmp_path, policy_factory, otel_exporter
):
    # A failed evaluate (duplicate call id) still ends its span, but the
    # span must not record the exception: exception text can carry
    # caller data, and a failed call has no decision to report.
    from opentelemetry.trace import StatusCode

    otel_exporter.clear()
    gate = Gate(policy_factory(), tmp_path / "gate.db")
    try:
        gate.evaluate(
            tool="read_file",
            arguments={"path": "/tmp/notes.txt"},
            call_id="dup-1",
        )
        with pytest.raises(ValueError, match="duplicate call id"):
            gate.evaluate(
                tool="read_file",
                arguments={"path": "/tmp/notes.txt"},
                call_id="dup-1",
            )
    finally:
        gate.close()
    spans = otel_exporter.get_finished_spans()
    assert len(spans) == 2
    failed = spans[1]
    assert not failed.events
    assert failed.status.status_code == StatusCode.UNSET
    assert "agentgate.verdict" not in failed.attributes


OTEL_BLOCKED_PREAMBLE = (
    "import sys\n"
    "sys.modules['opentelemetry'] = None\n"
    "sys.modules['opentelemetry.trace'] = None\n"
)


def test_otel_absent_skips_spans_cleanly():
    code = (
        "from agentgate import Gate\n"
        "from agentgate.tracing import TRACING_AVAILABLE\n"
        "assert TRACING_AVAILABLE is False\n"
        "gate = Gate('policies/default.yaml', ':memory:')\n"
        "d = gate.evaluate(tool='read_file', arguments={'path': '/tmp/notes.txt'})\n"
        "assert d.verdict == 'allow'\n"
        "assert gate.metrics_snapshot()['total'] == 1\n"
        "gate.close()\n"
        "print('OTEL_ABSENT_OK')\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", OTEL_BLOCKED_PREAMBLE + code],
        capture_output=True,
        check=False,
        text=True,
        cwd=str(ROOT),
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "OTEL_ABSENT_OK" in result.stdout
