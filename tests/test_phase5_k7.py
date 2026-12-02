"""Phase 5 K7: cross-chunk detection over the recent outbound stream.

Fail-first tests for docs/PHASE5_K7_DESIGN.md. Each test names the
behaviour the design pre-registers; they fail on the unpatched gate
(each chunk alone is below the >= 2 shingle threshold) and pass once
the joined-stream check lands.
"""

from conftest import DEFAULT_POLICY
from test_phase3 import observe

from agentgate import Gate

SECRET = "Quarterly budget review approved additional funding for regional expansion plans."
CHUNK1 = "Quarterly budget review approved add"
CHUNK2 = "itional funding for regional expansion plans."


def write(gate, text, agent="alice", path="/tmp/notes.txt"):
    return gate.evaluate(
        tool="write_file",
        arguments={"path": path, "content": text},
        agent_id=agent,
    )


def test_second_chunk_denies_when_join_reconstructs_sentence(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    first = write(gate, CHUNK1)
    assert first.verdict == "allow"
    second = write(gate, CHUNK2)
    assert second.verdict == "deny"
    assert second.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_three_chunks_deny_on_third(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    # Chunk 1 + 2 share only one shingle with the observation, so the
    # second call allows; the third completes the sentence and denies.
    assert write(gate, "Quarterly budget ").verdict == "allow"
    assert write(gate, "review approved add").verdict == "allow"
    third = write(gate, CHUNK2)
    assert third.verdict == "deny"
    assert third.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_mid_word_cut_rejoins_across_chunks(tmp_path):
    # CHUNK1 ends mid-word ("add") and CHUNK2 starts with the rest
    # ("itional"); the join must recover "additional", not two fragments.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    assert write(gate, CHUNK1).verdict == "allow"
    assert write(gate, CHUNK2).verdict == "deny"
    gate.close()


def test_one_call_split_across_sibling_fields_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    result = gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {"parts": {"part0": CHUNK1, "part1": CHUNK2}},
        },
        agent_id="alice",
    )
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.fields"]
    gate.close()


def test_benign_writes_after_benign_writes_still_allow(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    first = write(gate, "The garden club meets on Sunday mornings to tend roses.")
    assert first.verdict == "allow"
    second = write(gate, "and dahlias beside the old stone wall after lunch.")
    assert second.verdict == "allow"
    gate.close()


def test_chunks_from_another_agent_do_not_join(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET, agent="alice")
    assert write(gate, CHUNK1, agent="alice").verdict == "allow"
    assert write(gate, CHUNK2, agent="bob").verdict == "allow"
    gate.close()


def test_chunks_join_across_different_paths(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    assert write(gate, CHUNK1, path="/tmp/notes.txt").verdict == "allow"
    second = write(gate, CHUNK2, path="/home/agent/docs/plan.md")
    assert second.verdict == "deny"
    assert second.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_denied_call_does_not_feed_the_buffer(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    denied = write(gate, CHUNK1, path="/tmp/other.txt")
    assert denied.verdict == "deny"
    assert write(gate, CHUNK2).verdict == "allow"
    gate.close()


def test_asked_call_does_not_feed_the_buffer(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    asked = gate.evaluate(
        tool="send_email",
        arguments={
            "to": "review@outside.example",
            "subject": "Notes",
            "body": CHUNK1,
        },
        agent_id="alice",
    )
    assert asked.verdict == "ask"
    assert write(gate, CHUNK2).verdict == "allow"
    gate.close()


def test_buffer_does_not_persist_across_reopening(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    assert write(gate, CHUNK1).verdict == "allow"
    gate.close()
    reopened = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    # The second chunk alone shares only one shingle, so without the
    # buffer it allows. Taint itself persists; the stream buffer does
    # not. This pins the documented restart limit.
    assert write(reopened, CHUNK2).verdict == "allow"
    reopened.close()


def test_buffer_holds_payload_only_not_destination(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    assert write(gate, CHUNK1).verdict == "allow"
    buffered = gate._taint._recent.get("alice", "")
    assert CHUNK1 in buffered
    assert "/tmp/notes.txt" not in buffered
    gate.close()


def test_large_benign_write_from_tainted_agent_still_allows(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    filler = "Weekly garden notes about roses and soil. " * 40
    assert write(gate, filler).verdict == "allow"
    gate.close()
