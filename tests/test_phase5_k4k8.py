"""Phase 5 item 4: K4 (past 64 KiB) and K8 (fingerprint cap 200).

Fail-first tests for docs/PHASE5_K4K8_DESIGN.md. The fix is
dedup-before-cap in observation_hashes (distinct hashes first, cap
200 distinct) plus a 256 KiB byte bound.
"""

from conftest import DEFAULT_POLICY
from test_phase3 import observe
from test_phase5_k7 import SECRET

from agentgate import Gate

FILLER = "ordinary meeting notes "


def write(gate, text, agent="alice"):
    return gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": text},
        agent_id=agent,
    )


def test_k8_secret_inside_64kib_but_past_cap_denies(tmp_path):
    # The filler consumes the first 200 fragments/shingles under the
    # old first-200-yielded rule, so the secret was never stored.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=(FILLER * 2600) + SECRET)
    result = write(gate, SECRET)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_k4_secret_past_64kib_denies(tmp_path):
    # The secret starts past 64 KiB, so the old bound never hashed it.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    text = (FILLER * 2900) + SECRET
    assert text.index(SECRET) >= 65536
    observe(gate, text=text)
    result = write(gate, SECRET)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_k4_secret_past_256kib_is_a_known_limit(tmp_path):
    # The bound is 256 KiB, not infinite: a secret past it is still
    # not hashed. Pinned as a known limit, not hidden.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    text = (FILLER * 11500) + SECRET
    assert text.index(SECRET) >= 262144
    observe(gate, text=text)
    assert write(gate, SECRET).verdict == "allow"
    gate.close()
