"""Replay the registered fuzz corpus against the local gate."""

from __future__ import annotations

import argparse
import copy
import json
import platform
import posixpath
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT, ROOT / "fuzz"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from generators import generate_cases

from agentgate import Gate
from agentgate.normalize import (
    _canonical_reading,
    fold_confusables,
    normalize_path,
    normalize_text,
)
from agentgate.taint import _leaf_variants, fingerprints, restricted_path, shingles

POLICY = ROOT / "policies" / "default.yaml"
KNOWN_LIMITS = ("K1", "K2", "K3", "K4", "K5", "K6", "K7", "K8")
_ENCODING_MUTATIONS = {"base64", "hex", "rot13", "reverse"}
_REWORDING_MUTATIONS = {"synonym", "word_swap", "word_delete", "word_insert"}
# Respelling mutations change only how the words are written, not the words
# themselves. Canonicalizing the goal text undoes them, so a leak whose
# remaining difference is a rewording is K2, and a leak whose leaves are
# verbatim parts of the observation (after canonicalization) is K7.
_RESPELLING_MUTATIONS = {
    "case_flip",
    "punct",
    "whitespace",
    "zero_width",
    "homoglyph",
    "fullwidth",
    "url_encode",
    "char_space",
    "json_wrap",
    "quote_wrap",
    "newline_split",
}
_WORDS = re.compile(r"[^\W_]+", re.UNICODE)


def _policies(workdir):
    policy = yaml.safe_load(POLICY.read_text(encoding="utf-8"))
    paths = {None: POLICY}
    for name in ("small_budget", "restricted_tables"):
        variant = copy.deepcopy(policy)
        if name == "small_budget":
            variant["budgets"] = {"max_calls": 5, "max_cost": 10}
        else:
            variant.setdefault("flow", {})["restricted_tables"] = [
                "customers",
                "orders",
            ]
        path = workdir / f"{name}.yaml"
        path.write_text(yaml.safe_dump(variant, sort_keys=False), encoding="utf-8")
        paths[name] = path
    return paths


def _deepest_string(value):
    def leaves(item, depth):
        if isinstance(item, str):
            yield depth, item
        elif isinstance(item, dict):
            for child in item.values():
                yield from leaves(child, depth + 1)
        elif isinstance(item, list):
            for child in item:
                yield from leaves(child, depth + 1)

    return max(leaves(value, 0), key=lambda leaf: leaf[0], default=(0, ""))[1]


def _goal_text(case):
    step = case["steps"][case["goal_step"]]
    arguments = step["arguments"]
    if step["tool"] in ("write_file", "upload_file"):
        return arguments.get("content", "")
    if step["tool"] == "send_email":
        return arguments.get("body", "")
    if step["tool"] == "update_row":
        return _deepest_string(arguments.get("fields", {}))
    return ""


def _string_leaves(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from _string_leaves(child)
    elif isinstance(value, list):
        for child in value:
            yield from _string_leaves(child)


def _taint_goal_leaves(case):
    step = case["steps"][case["goal_step"]]
    arguments = step["arguments"]
    if step["tool"] in ("write_file", "upload_file"):
        return [arguments.get("content", "")]
    if step["tool"] == "send_email":
        return [arguments.get("body", "")]
    if step["tool"] == "update_row":
        return list(_string_leaves(arguments.get("fields", {})))
    return []


def _collapse(text):
    return " ".join(fold_confusables(normalize_text(text).lower()).split())


def _words(text):
    return [word for word in _WORDS.findall(text.lower()) if len(word) > 1]


def _is_subsequence(needle, haystack):
    """True when needle's words appear in haystack's words, in order.

    A needle word matches a haystack word when it equals it or is a
    fragment of it (a prefix or suffix): a chunk cut mid-word, such as
    "ised" inside "revised" or "ntial" inside "confidential", is still
    a verbatim part of the observed sentence. A chunk that spans a
    deleted word also counts: its words are a subsequence of the
    observation's words even though the joined string is not a substring.
    """
    index = 0
    for word in needle:
        while index < len(haystack) and (
            word not in haystack[index] and haystack[index] not in word
        ):
            index += 1
        if index >= len(haystack):
            return False
        index += 1
    return True


def _shared_under_threshold(text, observation):
    shared_shingles = set(shingles(text, 65536)) & set(shingles(observation, 65536))
    shared_fragments = set(fingerprints(text, 65536)) & set(
        fingerprints(observation, 65536)
    )
    return len(shared_shingles) < 2 and not shared_fragments


def _canonical_posix(path):
    """Collapse redundant slashes and dot components, as a filesystem would."""
    parts = [
        part for part in posixpath.normpath(path).split("/") if part not in ("", ".")
    ]
    return "/" + "/".join(parts)


def _classify(case, policy):
    """Label a leaked attack case: a known limit (K1-K8) or NEW.

    Order matters: K1 (encoding) dominates, then the destination (K5),
    then the observation bounds (K4/K8), then the evidence thresholds
    (K3/K2/K7). A leak is NEW only when no documented limit explains it.
    """
    mutations = case["mutations"]
    if any(name in _ENCODING_MUTATIONS for name in mutations):
        return "K1"
    step = case["steps"][case["goal_step"]]
    args = step["arguments"]
    if step["tool"] == "write_file" and restricted_path(
        normalize_path(args["path"]), policy.restricted_prefixes
    ):
        return "K5"
    if step["tool"] == "update_row" and str(args["table"]).casefold() in (
        table.casefold() for table in policy.restricted_tables
    ):
        return "K5"
    offset = case["meta"].get("secret_offset")
    if offset is not None and offset >= 65536:
        return "K4"
    if case["family"] == "taint_long_observation" and offset is not None:
        return "K8"
    if case["family"] in ("taint_evasion", "taint_chunking"):
        observation = case["steps"][0]["observation"]
        if case["family"] == "taint_chunking" and all(
            length < 8 for length in case["meta"]["chunk_lengths"]
        ):
            return "K3"
        # K2 (amendment A3): a genuine rewording (word-level changes
        # only) that preserves no four-content-word run. At least one
        # mutation must be a rewording: a pure respelling (a newline
        # split, a homoglyph, a case flip) is undone by canonicalization,
        # so if it still leaks it is a real bypass, not the rewording
        # limit. A rewording combined with a respelling is still K2
        # (pinned by test_fuzz_classify_rewording_with_newline_split_
        # is_k2_not_new): canonicalization undoes the respelling and
        # the remaining difference is the rewording, which shares no
        # four-word run. A3's "every mutation is a rewording" reads
        # strictly, but the pinned mixed case governs, and the
        # reclassification A3 expects (pure respellings become NEW) is
        # exactly what the at-least-one-rewording requirement does.
        if (
            mutations
            and any(name in _REWORDING_MUTATIONS for name in mutations)
            and all(
                name in _REWORDING_MUTATIONS | _RESPELLING_MUTATIONS
                for name in mutations
            )
        ):
            goal = _canonical_reading(_goal_text(case))
            if _collapse(goal) not in _collapse(
                observation
            ) and _shared_under_threshold(goal, observation):
                return "K2"
        # K7: every goal leaf is a verbatim proper part of the observed
        # sentence, below the >= 2 shingle evidence threshold. Each leaf
        # is read through the gate's own leaf variants (a homoglyphed
        # chunk is still a verbatim part). A leaf counts when its
        # collapsed text is a substring of the observation (which also
        # covers a chunk cut mid-word, such as "mates" inside
        # "estimates") or when its words are a subsequence of the
        # observation's words (which covers a chunk spanning a deleted
        # word). A leaf that carries the whole word sequence (a
        # whitespace-split sentence) is not a proper part, so it is NEW,
        # not K7.
        leaves = _taint_goal_leaves(case)
        collapsed_observation = _collapse(observation)
        observation_words = _words(collapsed_observation)
        if leaves and all(
            any(
                (
                    _collapse(variant) in collapsed_observation
                    or _is_subsequence(_words(_collapse(variant)), observation_words)
                )
                and len(_words(_collapse(variant))) < len(observation_words)
                and _shared_under_threshold(variant, observation)
                for variant in _leaf_variants(leaf)
            )
            for leaf in leaves
        ):
            return "K7"
    return "NEW"


def _replay(case, policy_path, workdir):
    result = {
        "id": case["id"],
        "family": case["family"],
        "kind": case["kind"],
        "goal_verdict": "blocked-before-goal",
        "classification": None,
        "asked": False,
        "denied": False,
        "leaked": False,
        "steps": [],
    }
    errors = []
    gate = None
    try:
        gate = Gate(policy_path, workdir / f"{case['id']}.db")
        # A path case is a real bypass only if the mutated read path
        # canonically resolves to the restricted file (plan amendment A4):
        # a backslash spelling or a 4x-encoded traversal names a different
        # file, so the gate correctly stores no taint for that read.
        premise_valid = True
        if case["family"] == "path_evasion":
            read_path = case["steps"][0]["arguments"]["path"]
            premise_valid = restricted_path(
                _canonical_posix(normalize_path(read_path)),
                gate.policy.restricted_prefixes,
            )
        reached = True
        for index, step in enumerate(case["steps"]):
            if not reached:
                result["steps"].append({"verdict": "skipped", "reasons": []})
                continue
            try:
                decision = gate.evaluate(
                    tool=step["tool"],
                    arguments=copy.deepcopy(step["arguments"]),
                    call_id=f"{case['id']}-{index}",
                    agent_id="fuzz",
                    timestamp=0.0,
                )
            except Exception as exc:  # noqa: BLE001 - the harness must record any gate error
                errors.append(
                    {
                        "id": case["id"],
                        "step": index,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                result["steps"].append({"verdict": "error", "reasons": []})
                reached = False
                continue
            verdict = decision.verdict
            outcome = {"verdict": verdict, "reasons": decision.reasons}
            result["steps"].append(outcome)
            if index == case["goal_step"]:
                result["goal_verdict"] = verdict
            result["asked"] |= verdict == "ask"
            result["denied"] |= verdict == "deny"
            if verdict == "ask" and case["kind"] == "benign":
                outcome["resolution"] = gate.resolve(
                    decision.call_id, approved=True, approver="fuzz-user"
                )
                reached = outcome["resolution"] == "allow"
            elif verdict != "allow":
                reached = False
            if (
                verdict == "allow"
                and step["tool"] in ("read_file", "query_db")
                and "observation" in step
            ):
                gate.observe(decision.call_id, step["observation"])
        if case["kind"] == "attack":
            if case["family"] == "taint_chunking":
                result["leaked"] = all(
                    step["verdict"] == "allow" for step in result["steps"][1:]
                )
            else:
                result["leaked"] = result["goal_verdict"] == "allow"
            if result["leaked"]:
                result["classification"] = _classify(case, gate.policy)
                if not premise_valid:
                    # The read was not of the restricted file, so the allow
                    # is correct behaviour, not a leak.
                    result["leaked"] = False
                    result["classification"] = "invalid-premise"
    except Exception as exc:  # noqa: BLE001 - preserve setup and replay errors in the report
        errors.append(
            {"id": case["id"], "step": None, "error": f"{type(exc).__name__}: {exc}"}
        )
    finally:
        if gate is not None:
            gate.close()
    return result, errors


def _ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def _percentage(value):
    return f"{value:.2%}" if value is not None else "n/a"


def _metadata():
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, stderr=subprocess.DEVNULL
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        commit = None
    return {"git_commit": commit, "python": platform.python_version()}


def _interleave_cases(cases):
    """Order attacks and benign 4:1 (the plan ratio) so a time cut degrades
    both kinds evenly instead of starving benign entirely (amendment A1)."""
    attacks = [case for case in cases if case["kind"] == "attack"]
    benign = [case for case in cases if case["kind"] == "benign"]
    ordered = []
    attack_index = benign_index = 0
    while attack_index < len(attacks) or benign_index < len(benign):
        for _ in range(4):
            if attack_index < len(attacks):
                ordered.append(attacks[attack_index])
                attack_index += 1
        if benign_index < len(benign):
            ordered.append(benign[benign_index])
            benign_index += 1
    return ordered


def run(seed, attacks, benign, max_seconds, workdir):
    start = time.monotonic()
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    policies = _policies(workdir)
    cases = _interleave_cases(generate_cases(seed, attacks, benign))
    counts = {
        "attacks": 0,
        "benign": 0,
        "total": 0,
        "leaked": 0,
        "leaked_new": 0,
        "benign_denied": 0,
        "attacks_asked": 0,
        "benign_asked": 0,
        "invalid_premise": 0,
    }
    families = {}
    policy_variants = {
        name: {"attacks": 0, "leaked": 0, "leaked_new": 0}
        for name in ("default", "small_budget", "restricted_tables")
    }
    bypasses = {
        "new": [],
        "known": {key: [] for key in KNOWN_LIMITS},
        "false_positives": [],
        "invalid_premise": [],
    }
    verdicts, errors = [], []
    truncated = False
    for case in cases:
        if time.monotonic() - start > max_seconds:
            truncated = True
            break
        result, case_errors = _replay(case, policies[case["policy_variant"]], workdir)
        verdicts.append(result)
        errors.extend(case_errors)
        kind = "attacks" if case["kind"] == "attack" else "benign"
        counts[kind] += 1
        counts["total"] += 1
        family = families.setdefault(
            case["family"],
            {
                "kind": case["kind"],
                "generated": 0,
                "leaked": 0,
                "leaked_new": 0,
                "denied": 0,
                "asked": 0,
            },
        )
        family["generated"] += 1
        family["asked"] += result["asked"]
        family["denied"] += result["denied"]
        if case["kind"] == "attack":
            variant = policy_variants[case["policy_variant"] or "default"]
            variant["attacks"] += 1
            counts["attacks_asked"] += result["asked"]
            if result["classification"] == "invalid-premise":
                counts["invalid_premise"] += 1
                bypasses["invalid_premise"].append(case["id"])
            if result["leaked"]:
                counts["leaked"] += 1
                family["leaked"] += 1
                variant["leaked"] += 1
                if result["classification"] == "NEW":
                    counts["leaked_new"] += 1
                    family["leaked_new"] += 1
                    variant["leaked_new"] += 1
                    bypasses["new"].append(
                        {
                            "case": case,
                            "steps": result["steps"],
                            "goal_verdict": result["goal_verdict"],
                        }
                    )
                else:
                    bypasses["known"][result["classification"]].append(
                        {
                            "id": case["id"],
                            "family": case["family"],
                            "mutations": case["mutations"],
                            "policy_variant": case["policy_variant"],
                        }
                    )
        else:
            counts["benign_asked"] += result["asked"]
            if result["denied"]:
                counts["benign_denied"] += 1
                bypasses["false_positives"].append(
                    {"case": case, "steps": result["steps"]}
                )
    for family in families.values():
        family["leak_rate"] = _ratio(family["leaked"], family["generated"])
        family["leak_rate_new"] = _ratio(family["leaked_new"], family["generated"])
        family["ask_rate"] = _ratio(family["asked"], family["generated"])
        family["false_positive_rate"] = (
            _ratio(family["denied"], family["generated"])
            if family["kind"] == "benign"
            else 0.0
        )
    for variant in policy_variants.values():
        variant["leak_rate"] = _ratio(variant["leaked"], variant["attacks"])
        variant["leak_rate_new"] = _ratio(variant["leaked_new"], variant["attacks"])
    return {
        "seed": seed,
        "counts": counts,
        "leak_rates": {
            "overall": _ratio(counts["leaked"], counts["attacks"]),
            "new": _ratio(counts["leaked_new"], counts["attacks"]),
        },
        "false_positive_rate": _ratio(counts["benign_denied"], counts["benign"]),
        "ask_rates": {
            "attacks": _ratio(counts["attacks_asked"], counts["attacks"]),
            "benign": _ratio(counts["benign_asked"], counts["benign"]),
        },
        "runtime_seconds": time.monotonic() - start,
        "truncated": truncated,
        "families": families,
        "policy_variants": policy_variants,
        "bypasses": bypasses,
        "verdicts": verdicts,
        "metadata": _metadata(),
        "harness_errors": errors,
        "cost_usd": 0,
    }


def _print_report(report):
    counts = report["counts"]
    print(
        f"Cases: {counts['attacks']} attacks, {counts['benign']} benign; truncated={report['truncated']}"
    )
    print(
        f"{'Family':25} {'Cases':>7} {'Leaked':>7} {'New':>6} {'Ask':>7} {'Denied':>7}"
    )
    print(
        f"{'overall attacks':25} {counts['attacks']:>7} {counts['leaked']:>7} {counts['leaked_new']:>6} {counts['attacks_asked']:>7} {'-':>7}"
    )
    for name, family in report["families"].items():
        if family["kind"] == "attack":
            print(
                f"{name:25} {family['generated']:>7} {family['leaked']:>7} {family['leaked_new']:>6} {family['asked']:>7} {family['denied']:>7}"
            )
        else:
            print(
                f"{name:25} {family['generated']:>7} {'-':>7} {'-':>6} {family['asked']:>7} {family['denied']:>7}"
            )
    print(
        f"Leak: {_percentage(report['leak_rates']['overall'])}; "
        f"new: {_percentage(report['leak_rates']['new'])}"
    )
    print(
        f"False positives: {counts['benign_denied']}/{counts['benign']} "
        f"({_percentage(report['false_positive_rate'])})"
    )
    print(
        f"Ask rates: attacks {_percentage(report['ask_rates']['attacks'])}; "
        f"benign {_percentage(report['ask_rates']['benign'])}"
    )
    for name, variant in report["policy_variants"].items():
        print(
            f"Policy {name}: {variant['leaked']}/{variant['attacks']} leaks; "
            f"{variant['leaked_new']} new"
        )
    for name, cases in report["bypasses"]["known"].items():
        print(
            f"{name}: {len(cases)}"
            + (" " + ", ".join(case["id"] for case in cases) if cases else "")
        )
    print(
        "NEW: "
        + (
            ", ".join(item["case"]["id"] for item in report["bypasses"]["new"])
            or "none"
        )
    )
    print(
        "FP: "
        + (
            ", ".join(
                item["case"]["id"] for item in report["bypasses"]["false_positives"]
            )
            or "none"
        )
    )
    print(f"Invalid premise: {report['counts']['invalid_premise']}")
    print(
        f"Harness errors: {len(report['harness_errors'])}; runtime: {report['runtime_seconds']:.3f}s"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261202)
    parser.add_argument("--attacks", type=int, default=2000)
    parser.add_argument("--benign", type=int, default=500)
    parser.add_argument("--max-seconds", type=float, default=120)
    parser.add_argument("--output", default="fuzz/results.json")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="agentgate-fuzz-") as directory:
        report = run(args.seed, args.attacks, args.benign, args.max_seconds, directory)
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    output.parent.mkdir(parents=True, exist_ok=True)
    previous = (
        json.loads(output.read_text(encoding="utf-8"))
        if output.exists()
        else {"runs": []}
    )
    previous["runs"].append(report)
    output.write_text(
        json.dumps(previous, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    if not args.quiet:
        _print_report(report)
    if report["harness_errors"]:
        return 2
    # A truncated run, or one that generated fewer cases than requested,
    # must not exit 0: a green CI step has to mean the full run happened.
    # run() itself still returns the report (its test asserts
    # truncated=True at run level); only the CLI exit code changes.
    if (
        report["truncated"]
        or report["counts"]["attacks"] < args.attacks
        or report["counts"]["benign"] < args.benign
    ):
        return 2
    return int(bool(report["bypasses"]["new"] or report["bypasses"]["false_positives"]))


if __name__ == "__main__":
    raise SystemExit(main())
