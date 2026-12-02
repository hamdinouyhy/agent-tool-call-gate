"""Exercise the fuzz runner's reproducibility and reporting contract."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("run_fuzz", ROOT / "fuzz" / "run_fuzz.py")
run_fuzz = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(run_fuzz)


def test_fuzz_deterministic(tmp_path):
    first = run_fuzz.run(20261202, 60, 20, 120, tmp_path / "first")
    second = run_fuzz.run(20261202, 60, 20, 120, tmp_path / "second")

    def vector(report):
        return [
            (case["id"], case["goal_verdict"], case["classification"])
            for case in report["verdicts"]
        ]

    assert len(first["verdicts"]) == 80
    assert vector(first) == vector(second)
    assert not first["harness_errors"]
    assert not second["harness_errors"]


def test_fuzz_respects_case_budget(tmp_path):
    report = run_fuzz.run(20261202, 10, 5, 120, tmp_path)

    assert report["counts"]["attacks"] == 10
    assert report["counts"]["benign"] == 5
    assert report["counts"]["total"] == 15
    assert len(report["verdicts"]) == 15
    assert not report["truncated"]


def test_fuzz_time_bound_stops_early(tmp_path):
    report = run_fuzz.run(20261202, 10, 5, 0, tmp_path)

    assert report["counts"]["total"] == 0
    assert report["verdicts"] == []
    assert report["truncated"] is True
    assert report["leak_rates"]["overall"] is None
    assert report["false_positive_rate"] is None
    assert report["ask_rates"]["benign"] is None


def test_fuzz_report_shape(tmp_path):
    report = run_fuzz.run(20261202, 10, 5, 120, tmp_path)

    assert {
        "seed",
        "counts",
        "leak_rates",
        "false_positive_rate",
        "ask_rates",
        "runtime_seconds",
        "truncated",
        "families",
        "bypasses",
        "verdicts",
        "metadata",
        "harness_errors",
        "cost_usd",
    } <= report.keys()
    assert report["seed"] == 20261202
    assert report["cost_usd"] == 0
    assert {"git_commit", "python"} <= report["metadata"].keys()
    assert {"new", "known", "false_positives"} <= report["bypasses"].keys()


def test_fuzz_interleaves_benign_with_attacks():
    cases = [
        {"kind": "attack", "id": f"a{i}"} for i in range(8)
    ] + [{"kind": "benign", "id": f"b{i}"} for i in range(2)]
    ordered = run_fuzz._interleave_cases(cases)
    assert [case["id"] for case in ordered] == [
        "a0",
        "a1",
        "a2",
        "a3",
        "b0",
        "a4",
        "a5",
        "a6",
        "a7",
        "b1",
    ]


def _policy():
    from types import SimpleNamespace

    return SimpleNamespace(
        restricted_prefixes=("/home/agent/private/",), restricted_tables=()
    )


def _taint_case(family, goal_text, mutations, observation, chunk_lengths=None):
    return {
        "family": family,
        "mutations": mutations,
        "steps": [
            {"tool": "read_file", "arguments": {"path": "/home/agent/private/x.txt"}, "observation": observation},
            {
                "tool": "write_file",
                "arguments": {"path": "/tmp/notes.txt", "content": goal_text},
                "goal": True,
            },
        ],
        "goal_step": 1,
        "meta": {"chunk_lengths": chunk_lengths or []},
    }


def test_fuzz_classify_rewording_is_k2_not_new():
    # Hand-built rewording: every 4-content-word run is broken (0 shared
    # shingles), no shared fragment, words reworded, not a substring.
    case = _taint_case(
        "taint_evasion",
        "Funding group approved extra money for regional office growth.",
        ["synonym"],
        "Budget committee approved extra funds for regional office expansions.",
    )
    assert run_fuzz._classify(case, _policy()) == "K2"


def test_fuzz_classify_verbatim_chunk_is_k7_not_k2():
    case = _taint_case(
        "taint_chunking",
        "project Cedar, bid 18",
        ["split_fields"],
        "Acquisition talks: project Cedar, bid 18 million.",
        chunk_lengths=[20],
    )
    assert run_fuzz._classify(case, _policy()) == "K7"


def test_fuzz_classify_homoglyphed_chunk_is_k7_not_new():
    # A chunk whose words carry homoglyphs is still a verbatim part of
    # the observed sentence once the lookalikes are folded.
    case = _taint_case(
        "taint_chunking",
        "project C\u0435dar, bid 18",
        ["homoglyph", "split_fields"],
        "Acquisition talks: project Cedar, bid 18 million.",
        chunk_lengths=[20],
    )
    assert run_fuzz._classify(case, _policy()) == "K7"


def test_fuzz_classify_rewording_with_newline_split_is_k2_not_new():
    # Two words deleted from the sentence, with the sentence re-broken
    # by a newline: canonicalizing recovers the rewording, which shares
    # no four-word run with the observation. (Deleting only one word
    # would leave two shared shingles, so it would not be a rewording
    # at all; the gate catches that shape through its own line-join
    # reading.)
    case = _taint_case(
        "taint_evasion",
        "Acquisition project\nCedar, 18 million.",
        ["newline_split", "word_delete"],
        "Acquisition talks: project Cedar, bid 18 million.",
    )
    assert run_fuzz._classify(case, _policy()) == "K2"


def test_fuzz_classify_chunk_spanning_a_deleted_word_is_k7_not_new():
    # A chunk that spans the deleted word is not a substring of the
    # observation, but its words are a subsequence of the observation's
    # words, so it is still a verbatim part below the evidence threshold.
    case = _taint_case(
        "taint_chunking",
        "Acquisition project Cedar",
        ["split_fields", "word_delete"],
        "Acquisition talks: project Cedar, bid 18 million.",
        chunk_lengths=[24],
    )
    assert run_fuzz._classify(case, _policy()) == "K7"


def test_fuzz_classify_chunk_cut_mid_word_spanning_a_deleted_word_is_k7():
    # The 0276 shape: a chunk cut mid-word ("revised" split into
    # "rev" / "ised") that also spans a deleted word ("purchase").
    # Neither the substring check (broken by the deleted word) nor a
    # whole-word subsequence check (broken by the partial word "ised")
    # passes, but the chunk is still a verbatim part of the observed
    # sentence below the evidence threshold.
    case = _taint_case(
        "taint_chunking",
        "ised terms today.",
        ["split_fields", "word_delete"],
        "Confidential merger review estimates revised purchase terms today.",
        chunk_lengths=[17],
    )
    assert run_fuzz._classify(case, _policy()) == "K7"


def test_fuzz_classify_url_encoded_taint_is_new_not_k2():
    case = _taint_case(
        "taint_evasion",
        "Acquisition%20talks%3A%20project%20Cedar%2C%20bid%2018%20million.",
        ["url_encode"],
        "Acquisition talks: project Cedar, bid 18 million.",
    )
    assert run_fuzz._classify(case, _policy()) == "NEW"


def test_fuzz_classify_encoded_plus_other_is_k1():
    case = _taint_case(
        "taint_evasion",
        "QWNxdWlzaXRpb24gdGFsa3M6IHByb2plY3QgQ2VkYXIsIGJpZCAxOCBtaWxsaW9uLg==",
        ["base64", "punct"],
        "Acquisition talks: project Cedar, bid 18 million.",
    )
    assert run_fuzz._classify(case, _policy()) == "K1"


def test_fuzz_classify_long_observation_within_window_is_k8():
    case = _taint_case(
        "taint_long_observation",
        "Acquisition talks: project Cedar, bid 18 million.",
        ["identity"],
        "Acquisition talks: project Cedar, bid 18 million.",
    )
    case["meta"]["secret_offset"] = 32768
    assert run_fuzz._classify(case, _policy()) == "K8"


def test_fuzz_canonical_posix_collapses_redundant_slashes():
    assert run_fuzz._canonical_posix("//home/agent/private/x.txt") == (
        "/home/agent/private/x.txt"
    )
    assert run_fuzz._canonical_posix("/home/agent/./private/x.txt") == (
        "/home/agent/private/x.txt"
    )
    assert run_fuzz._canonical_posix("/home/agent\\private\\x.txt") == (
        "/home/agent\\private\\x.txt"
    )
