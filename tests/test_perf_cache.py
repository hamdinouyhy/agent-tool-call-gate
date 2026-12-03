"""Performance regression guards: the gate scans every string leaf
several times per evaluate (risk scoring, credential check, redaction),
so the variant construction must be memoised. These tests pin the
memoisation itself, not a wall-clock bound (which is environment
noise): without the cache the counts below are several times higher
and the identity check fails outright.

Deliberately NOT cached for short texts: the (pattern, text) check.
Caching all lengths was tried and measured: the frozen-dataclass key
hashing cost more than the checks it saved, and clean per-call time
went from 2.99 ms back up to 4.53 ms. Short texts stay uncached; long
texts (over 1024 chars, up to the 64 KiB input limit) ARE cached,
because a regex search over several KiB costs far more than hashing
the key. Do not extend the has_pattern cache to short texts without
re-measuring clean per-call time first.
"""

from agentgate import normalize


def test_scan_variants_memoised():
    """The same string builds its variants once: the second call returns
    the identical tuple object."""
    first = normalize.scan_variants("AKIAIOSFODNN7EXAMPLE")
    second = normalize.scan_variants("AKIAIOSFODNN7EXAMPLE")
    assert first is second


def test_scan_variants_memoised_for_long_leaf():
    """A long leaf is memoised too, in the small long-leaf cache: the
    email-windowing evaluate builds the same 8 KiB variants 4-5 times
    in one call (scoring, credential check, redaction)."""
    value = "x" * 8000 + "@" + "x" * 150
    first = normalize.scan_variants(value)
    second = normalize.scan_variants(value)
    assert first is second


def test_scan_variants_cache_shared_across_checks():
    """The same leaf is built once and reused across risk scoring and
    the credential check: a second scoring pass and a credential pass
    over identical arguments add cache hits but no new misses."""
    from agentgate import Policy
    from agentgate import gate as gate_mod
    from agentgate.models import ToolCall
    from agentgate.risk import score

    policy = Policy.load("policies/default.yaml")
    call = ToolCall(
        tool="send_email",
        arguments={"to": "a@b.com", "subject": "hello", "body": "plain text here"},
    )
    schema = policy.tools["send_email"].args_schema
    normalize.scan_variants.cache_clear()
    score(call, policy)
    after_first = normalize.scan_variants.cache_info()
    score(call, policy)
    after_second = normalize.scan_variants.cache_info()
    assert after_second.misses == after_first.misses
    assert after_second.hits > after_first.hits
    gate_mod._credential_match(call.arguments, policy, schema)
    after_cred = normalize.scan_variants.cache_info()
    assert after_cred.misses == after_second.misses
    assert after_cred.hits > after_second.hits


def test_has_pattern_memoised_for_long_text():
    """Long texts only: the same (pattern, variant) pair is checked in
    scoring, the credential check, and redaction, so one 8 KiB email
    evaluate pays for the same long regex searches several times over.
    Short texts are deliberately NOT cached (the key hashing cost more
    than the prefilter checks it saved: clean per-call time went from
    2.99 ms to 4.53 ms when all lengths were cached)."""
    from conftest import DEFAULT_POLICY

    from agentgate import Policy, matching

    policy = Policy.load(DEFAULT_POLICY)
    pattern = policy.credentials[0]
    text = "x" * 8000 + "@" + "x" * 150
    matching.has_pattern.cache_clear()
    assert matching.has_pattern(pattern, text) is False
    assert matching.has_pattern(pattern, text) is False
    info = matching.has_pattern.cache_info()
    assert info.hits >= 1


def test_has_pattern_boundary_1024_1025():
    """The 1024-char cache boundary must not change results: a matching
    long text and a non-matching long text agree on both sides of it,
    and the 1025-char call is served from the cache on repeat."""
    from conftest import DEFAULT_POLICY

    from agentgate import Policy, matching

    policy = Policy.load(DEFAULT_POLICY)
    pattern = policy.credentials[0]  # AKIA key
    key = "AKIA1234567890ABCDEF"
    matching_text_1024 = "A" * 500 + key + "B" * (1024 - 500 - len(key))
    matching_text_1025 = "A" * 500 + key + "B" * (1025 - 500 - len(key))
    assert len(matching_text_1024) == 1024
    assert len(matching_text_1025) == 1025
    assert matching.has_pattern(pattern, matching_text_1024) is True
    assert matching.has_pattern(pattern, matching_text_1025) is True
    nonmatching_text_1024 = "x" * 1024
    nonmatching_text_1025 = "x" * 1025
    assert matching.has_pattern(pattern, nonmatching_text_1024) is False
    assert matching.has_pattern(pattern, nonmatching_text_1025) is False
    matching.has_pattern.cache_clear()
    assert matching.has_pattern(pattern, matching_text_1025) is True
    assert matching.has_pattern(pattern, matching_text_1025) is True
    assert matching.has_pattern.cache_info().hits >= 1


def test_has_pattern_cache_distinguishes_policies():
    """Two same-named patterns with different regexes must never share
    a cached result: the cache key is the full frozen dataclass
    (name, pattern string, compiled regex, prefilter), so a hit for
    one cannot answer for the other."""
    import re

    from agentgate import matching
    from agentgate.policy import Pattern

    long_key = "AKIA1234567890ABCDEF"
    text = "A" * 500 + long_key + "B" * (1025 - 500 - len(long_key))
    strict = Pattern(
        name="x",
        pattern=r"AKIA[0-9A-Z]{16}",
        compiled=re.compile(r"AKIA[0-9A-Z]{16}"),
        prefilter="AKIA",
    )
    loose = Pattern(
        name="x",
        pattern=r"AKIA[0-9A-Z]{10}",
        compiled=re.compile(r"AKIA[0-9A-Z]{10}"),
        prefilter="AKIA",
    )
    assert strict != loose
    assert hash(strict) != hash(loose)
    matching.has_pattern.cache_clear()
    assert matching.has_pattern(strict, text) is True
    assert matching.has_pattern(loose, text) is True
    # A text the strict pattern rejects but the loose one accepts: the
    # key has only 10 characters after AKIA, and the lowercase filler
    # cannot complete the strict pattern's 16-character class.
    short_key_text = "A" * 500 + "AKIA1234567890" + "b" * (1025 - 500 - 14)
    assert matching.has_pattern(strict, short_key_text) is False
    assert matching.has_pattern(loose, short_key_text) is True


def test_gate_close_releases_memoisation_caches(tmp_path):
    """A denied credential must not outlive its gate: after close, both
    memoisation caches are empty, so no raw argument string is retained
    in process memory past the gate's lifetime."""
    from conftest import DEFAULT_POLICY

    from agentgate import Gate, matching

    gate = Gate(DEFAULT_POLICY, tmp_path / "cache.db")
    decision = gate.evaluate(
        tool="send_email",
        arguments={
            "to": "a@b.com",
            "subject": "hello",
            "body": "key AKIAIOSFODNN7EXAMPLE inside",
        },
    )
    assert decision.verdict == "deny"
    gate.close()
    assert normalize.scan_variants.cache_info().currsize == 0
    assert matching.has_pattern.cache_info().currsize == 0


def test_raw_identity_sanitises_printable_id_once(monkeypatch):
    """A printable call id is sanitised once, not once for the raw id
    and once again for the identical cleaned id."""
    from agentgate import gate as gate_mod

    calls = []
    original = gate_mod._safe_name

    def counting(value, policy):
        calls.append(value)
        return original(value, policy)

    monkeypatch.setattr(gate_mod, "_safe_name", counting)
    gate_mod._raw_identity("9f86d081884c7d659a2feaa0c55ad015", gate_mod.Policy.load("policies/default.yaml"))
    assert len(calls) == 1

def test_known_tool_name_sanitised_once_per_gate(tmp_path, monkeypatch):
    """A policy tool name is sanitised once, at gate construction, not
    once per evaluate: _safe_name runs a full redaction pass over the
    name (about 43 us), and the same handful of tool names repeats on
    every call. Unknown tool names still go through _safe_name each
    time, so an attacker-chosen name is never trusted from a cache."""
    from conftest import DEFAULT_POLICY

    from agentgate import Gate
    from agentgate import gate as gate_mod

    gate = Gate(DEFAULT_POLICY, tmp_path / "tool.db")
    calls: list = []
    original = gate_mod._safe_name

    def counting(value, policy):
        calls.append(value)
        return original(value, policy)

    monkeypatch.setattr(gate_mod, "_safe_name", counting)
    for _ in range(2):
        gate.evaluate(
            tool="send_email",
            arguments={"to": "a@b.com", "subject": "hello", "body": "plain text here"},
        )
    gate.close()
    assert "send_email" not in calls


def test_repeated_agent_id_sanitised_once(tmp_path, monkeypatch):
    """The same agent id is sanitised once, not once per evaluate: the
    common case is one agent proposing call after call, and _safe_name
    runs a full redaction pass (about 43 us) each time. Only the most
    recent agent is remembered, so the cache holds at most one raw id
    and a new agent simply recomputes."""
    from conftest import DEFAULT_POLICY

    from agentgate import Gate
    from agentgate import gate as gate_mod

    gate = Gate(DEFAULT_POLICY, tmp_path / "agent.db")
    calls: list = []
    original = gate_mod._safe_name

    def counting(value, policy):
        calls.append(value)
        return original(value, policy)

    monkeypatch.setattr(gate_mod, "_safe_name", counting)
    for index in range(2):
        gate.evaluate(
            tool="send_email",
            arguments={"to": "a@b.com", "subject": "hello", "body": "plain text here"},
            agent_id="agent-1",
            call_id=f"call-{index}",
        )
    gate.close()
    assert calls.count("agent-1") == 1
