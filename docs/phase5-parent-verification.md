# Phase 5 parent verification (3 Dec 2026)

Branch `feat/phase-5-public-grade`, HEAD `574de55`, against main `9aea8f6`.
Coordinator ended with status completed but gave no final answer, so this
verification was done by the parent from the repo state and live probes.
Verdict: **NOT READY TO MERGE. Two ship-blocking regressions, both
probe-confirmed, plus one undone item.** Everything else in Phase 5 checks
out; the detection gains are real and the docs/review work is honest.

## Blocking regression 1: the gate is non-deterministic across processes

Symptom: the frozen eval set, 1000 mixed cases through fresh gates rotated
every 100 calls, gives a different verdict count on every run. Main gives
0 mismatches every time (allow 472 / deny 404 / ask 124). The Phase 5
branch gives 10 mismatches in one run (deny 414 / ask 114), 3 in another
(deny 407 / ask 121), 1 with `PYTHONHASHSEED=1` (deny 405 / ask 123), 4
with `PYTHONHASHSEED=0` (deny 408 / ask 120). Different cases flip each
time. All flips are benign `send_email` cases (wk-01..wk-08, pi-05,
bud-08) that should ask and instead deny.

Root cause, probe-confirmed: the deny reason is `duplicate_sanitised_id`
(`agentgate/gate.py`, the `verdict == "ask" and safe_id in self._pending`
check). The pending key is `safe_id = _safe_name(call.call_id, policy)`,
and `_safe_name` runs the credential redactor over the call id. Auto
call ids are `uuid4().hex` (32 hex chars). On the Phase 5 branch,
**196 of 2000 random uuids (9.8%) sanitise entirely to the single token
`[REDACTED:phone]`**; on main, 0 of 200 fully redact (17 partial). So
about one call in ten gets the same pending key as every other redacted
uuid, and the second ask with such an id is denied as a duplicate. The
uuids are random per process, so which benign calls are denied varies
run to run. A security gate whose verdict on the same input depends on
random uuids is not shippable: the audit log cannot be reproduced and
the pinned latency test cannot pass reliably.

Fix direction (for the fix round, not a prescription): do not run the
credential redactor over call ids for identity purposes. Identity needs
a structural sanitiser (strip control characters, cap length) or a hash
of the raw id; redaction is for display and audit text, not for the
pending key. Fail-first test: 2000 random uuids must all sanitise to
distinct values, and the 1000-case eval loop must give 0 mismatches on
three runs with different `PYTHONHASHSEED` values.

## Blocking regression 2: 6.3x slower on long strings

One `evaluate()` with an 8192-char body takes **316.7 ms per call** on
the Phase 5 branch against **50.5 ms per call** on main, measured 5
calls each on the same VM. Profile (3 calls, 1.18 s under profiler):
`decode_readings` 0.44 s cumulative, `a2b_base64` 3366 calls, `fromhex`
3870 calls, `translate` 11842 calls. The K1 decode-and-check phase
attempts decodes on long strings without a length bound. This breaks
three timing tests: `test_long_string_without_at_sign_is_fast` (50
calls took 16.6 s against a 2 s bound), `test_reversed_bearer_long_run_is_fast`,
and `test_email_windowing_bounds_cost_and_finds_real_email`. The fourth
failing test, `test_file_backed_gate_latency`, fails on the verdict
counts (regression 1), not on its p50/p95 bounds.

Fix direction: bound the decode phase on long leaves (skip decode
variants past a length, or charge them against a tighter budget), then
re-measure. The latency tests must pass, not be loosened.

## Suite: 4 failed, 596 passed (607.76 s), ruff clean

Run with `TMPDIR` pointed at a workspace scratch dir, because `/tmp`
is a 512 MB tmpfs and is 100% full again (other tasks' data; never
delete it). The first parent run without `TMPDIR` showed 301 failures,
all `/tmp`-full artefacts: a single failing test passed immediately
once `TMPDIR` was set. The remaining 4 failures are the two regressions
above, not environment noise. Ruff: all checks passed.

## What checks out (verified, not just claimed)

- **Fuzz gains are real in the recorded runs.** `docs/FUZZ_RESULTS.md`
  runs 11-15 are internally consistent: run 11 K7 177 to 0 (overall
  373 to 196), run 12 K1 86 to 21 (overall 131), run 13 final 86/2000
  (4.30%), 0 new bypasses, FP 0/500, K7 0, K4 0, K8 0, K1 19, K5 65
  (allow by design), K2 2. Runs 14 and 15 reproduce run 13 exactly
  (same 86 case ids). The 0288 residual is fixed by the narrow
  lone-BEGIN pattern. Parent fuzzer re-run: in progress at the time of
  writing (seed 20261202, full 2000+500 budget, `--max-seconds 1800`);
  see the fix-round handback for the number. The truncated parent run
  (default 120 s cap, 209 attacks) is NOT evidence and is not counted
  here.
- **Benchmark holds.** 0/52 leaks, gate-off 34/52, blocklist 42/52,
  benign denied 0/34, benign asked 11/34, attack cases asked 6/52
  (was 7/52: the en-01 ask-to-deny strengthening, recorded in the
  `phase5_expected_overrides.yaml` overlay, which only permits
  strengthening and refuses weakenings). Long chains bu-07..bu-12
  (5-10 steps) recorded.
- **External review is honest.** Codex DO NOT SHIP (13 findings),
  Gemini SHIP WITH FIXES (3 findings). 13 confirmed and fixed
  fail-first, 2 confirmed as deliberate pre-registered trade-offs
  (C1 decode-phase fail-open, and the second in the reconciliation
  doc), 1 refuted with live probes (G3). The reconciliation doc records
  each with its probe evidence.
- **Docs and demos exist and are real.** `SECURITY.md`,
  `CONTRIBUTING.md`, `docs/API.md` (examples executed, output recorded
  in `API_EXAMPLES_OUTPUT.md`), local-only FastAPI demo
  (`demo/fastapi_app.py`, tested in `tests/test_fastapi_demo.py`),
  Presidio comparison (`docs/PRESIDIO_COMPARISON.md`: gate 15/15
  secrets, 8/10 PII, 1/10 benign flagged; Presidio stock 3/15 secrets,
  10/10 PII, 6/10 benign flagged; Presidio custom 15/15 with the gate
  patterns added). `CHANGELOG.md` 0.2.0 entry and the LinkedIn draft
  carry the new numbers (86 leaked, 4.30%, 0 new, FP 0/500, 65 of 86
  same-trust). CI workflow change is only the FastAPI demo requirements
  line.
- **Nothing frozen was touched.** `eval/` untouched, no benchmark or
  fuzz case or expected outcome edited, no test weakened.

## Not done

- **Item 5, real LLM demo retry: not done.** Branch
  `feat/phase-5-llm-demo-2` exists but holds only the copy commit
  (`3b9717b`); `run_demo_llm.py` is unchanged from the Phase 4 branch
  and there is no new transcript. No new live model runs were recorded.
  The demo stays unmerged, correctly.

## What the fix round must do, in order

1. Fix regression 1 (uuid sanitisation collision) fail-first; the
   1000-case eval loop must give 0 mismatches on three runs with
   different `PYTHONHASHSEED` values, and 2000 random uuids must
   sanitise distinctly.
2. Fix regression 2 (long-string decode cost) fail-first; the four
   failing tests must pass, with no bound loosened.
3. Full suite green with `TMPDIR` set, ruff clean, benchmark re-run
   (0/52, 0/34), fuzzer re-run full budget (confirm 86/2000, 0 new).
4. Retry the real LLM demo with 2-3 new prompt variants; record each
   run, merge only on a demonstrated real block, otherwise record the
   refusal honestly and leave it unmerged.
5. Re-run the Codex + Gemini review on the fix diff only; fix every
   probe-confirmed finding fail-first.
6. Hand back with the numbers, not a claim: suite count, eval-loop
   mismatches per seed, per-call ms on the 8 KB body before/after,
   fuzz and benchmark numbers, and what is still not done.
