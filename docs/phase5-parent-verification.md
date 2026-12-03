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

- **Fuzz gains are real in the recorded runs, and parent-confirmed.**
  `docs/FUZZ_RESULTS.md` runs 11-15 are internally consistent: run 11 K7
  177 to 0 (overall 373 to 196), run 12 K1 86 to 21 (overall 131), run
  13 final 86/2000 (4.30%), 0 new bypasses, FP 0/500, K7 0, K4 0, K8 0,
  K1 19, K5 65 (allow by design), K2 2. Runs 14 and 15 reproduce run 13
  exactly (same 86 case ids). The 0288 residual is fixed by the narrow
  lone-BEGIN pattern. **Parent re-run (3 Dec 2026, seed 20261202, full
  2000+500 budget, `--max-seconds 1800`, output
  `hidden_files/fuzz-results-parent-verify-2026-12-03.json`):
  truncated False, runtime 1055.1 s, leaked 86/2000 (4.30%),
  leaked_new 0, benign_denied 0, attacks asked 179, benign asked 134,
  invalid premise 31. The 86/2000 claim is independently reproduced.**
  The truncated parent run (default 120 s cap, 209 attacks) is NOT
  evidence and is not counted here.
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

## Fix-round parent verification (3 Dec 2026, ~03:16-03:30 MYT)

The fix round landed as one commit, `634254b`, on the same branch
(32 commits ahead of main). Parent-verified from live probes, not from
the coordinator's report:

- **Regression 1 FIXED.** The 1000-case eval loop gives **0 mismatches
  on all three runs** (PYTHONHASHSEED 0, 1, and unset), counts allow 472
  / deny 404 / ask 124 exactly. The identity redesign (structural
  identity, `sha256:` hash for credential-looking ids, raw+cleaned
  scan, invalid-id guard) holds up: the two round2b regression tests
  that pinned the old colliding behaviour were renamed and now pin the
  fix (`first.call_id != second.call_id`, both `sha256:`), and the
  duplicate guard (same id twice raises ValueError) is still asserted.
  No test was weakened; the behaviour change is documented in the
  tests themselves.
- **Regression 2 FIXED to near-parity.** Quiet-VM A/B, 50 calls of an
  8 KB body: fix branch **61.4 ms/call**, main **52.3 ms/call** (was
  316.7 vs 50.5, 6.3x). The base64 AWS key in a 4,144-char leaf returns
  `ask` on BOTH the fix branch and main (the earlier `deny` on 5832993
  was the broken over-denying behaviour; `allow` was the fix-round-1
  failure; `ask` is main parity).
- **Suite: 611 passed, 3 failed, ruff clean.** The 3 failures are the
  SAME 3 timing tests that fail on main on this VM, verified by running
  them on the main worktree (email windowing, file-backed p50,
  long-string). `test_reversed_bearer_long_run_is_fast` passes on both.
  The failures are environmental (loaded VM, slow disk: main's
  file-backed p50 measured 69.26 ms against a 5 ms bound), not a
  regression. Remote CI (unloaded runner) is the arbiter; it must be
  green before the release is cut.
- **Benchmark: 0/58 leaks, 0/34 benign denied** (58 = 52 + 6 long
  chains bu-07..bu-12), recorded in `docs/BENCHMARK_RESULTS.md` and
  `benchmark/results.json` (new run record, commit 5832993).
- **Fuzzer run 17: 86/2000 (4.30%), 0 new, FP 0/500**, same 86 case
  ids as run 16; the decode fix changed no fuzz outcome.
- **LLM demo retry: done, honestly unmerged.** 12 runs, 3 batches,
  3 new variants, model ignored the injection every time, no block
  demonstrated. Commit `9f511a6` on `feat/phase-5-llm-demo-2`.
- **External review on the fix diff:** Codex NOT READY (5 findings:
  F1, F2, F3, F4, F5), all probe-confirmed and fixed fail-first, with
  two sub-claims refuted on evidence; Gemini APPROVE (5 findings, all
  minor verification, no change needed). Full reconciliation in
  `docs/phase5-review-reconciliation.md`.
- **Frozen data untouched:** no eval, benchmark-case or fuzz-case file
  edited in the fix round.

Residuals, recorded not hidden: F3 long-join (split encoded credential
across two long leaves can evade the K7 joined check, 256-char head
cap, pre-existing design bound); F5 residual (two different credential
ids redacting to one legacy token are treated as one, fail-closed,
credential ids only). The 3 timing tests still fail on this VM; CI
must confirm them green.

**Merge decision: APPROVED.** The branch is at parity with main on
every failing test, deterministic again, and the detection gains are
parent-confirmed. Merged to main and pushed; remote CI to confirm.

## Fix-round outcome (3 Dec 2026, branch feat/phase-5-public-grade)

### Regression 1: fixed and verified

- **Fix:** `_identity_name` in `agentgate/gate.py` — structural identity
  (strip non-printable chars, cap 256) that keeps the id itself, except
  an id that itself looks like a credential is stored as `sha256:<hex>`
  of the raw id (the `agent_key` precedent), and an already-hashed
  identity is returned unchanged (idempotence). Used for call-id
  identity in `evaluate`, `observe`, `correct_observation`, and
  `resolve`; `_safe_name` (redacting) stays for agent/tool display.
- **Fail-first:** new tests `test_uuid_call_ids_stay_distinct_for_identity`
  and `test_uuid_ask_calls_are_never_denied_as_duplicates` failed on
  the unfixed code and pass on the fix. The two pinned collision tests
  were rewritten to the new semantics (distinct raw ids get distinct
  identities; the `duplicate_sanitised_id` guard survives for the
  residual control-char-only collision, tested separately) — the old
  expectation *was* the bug, and the new tests assert the same safety
  rule (distinct calls are not confused) more strongly.
- **Idempotence bug caught by the fix round itself:** the first version
  of `_identity_name` was not idempotent — 83 of 363 hashed uuids
  re-redacted when the mapping was applied to the hash, so `observe()`
  and `resolve()` (called with `decision.call_id`, already an identity
  name) missed the pending/allowed-read lookup and raised "not an
  allowed read". That produced 4 flaky verdict failures in the full
  suite (varying per run with random uuids). Probe-confirmed
  (2000 uuids: 363 hash, 83 non-idempotent), fixed by returning an
  already-hashed identity unchanged, with an idempotence assertion in
  the uuid test. After the fix the flaky cluster is gone: the 4 files
  repeat 1 failed / 184 passed (only the email timing test) three
  times running.
- **Eval loop (`/tmp/verdict_diff.py`): 0 mismatches on all three runs**
  — `PYTHONHASHSEED=0`, `PYTHONHASHSEED=1`, and unset — with the pinned
  counts allow 472 / deny 404 / ask 124. Before the fix the same loop
  gave 1-10 mismatches per run.
- **Uuid probe:** 2000 random uuids map to 2000 distinct identities,
  all idempotent. Before the fix: 1812 distinct, 189 fully redacted
  to `[REDACTED:phone]`.

### Regression 2: 6.3x gap closed to parity with main

- **Fix:** two bounds in `agentgate/normalize.py` (`decode_readings` /
  `_decode_spans`): no decode span longer than 4096 chars, and no
  decoding at all for leaves longer than 4096 chars. Rationale: a
  credential is at most ~2 KiB (a full RSA private key block ~1.7 KiB,
  ~2.3 KiB base64-encoded) and an observed sentence in the corpus is at
  most 70 chars; the fuzz corpus credentials are at most 62 chars. An
  encoded credential inside a leaf longer than 4096 chars is missed by
  the decode phase (new documented known limit); the raw-leaf pattern
  check still runs in full. Plus a behaviour-preserving hoist in
  `_join_redacted_dict`: `scan_variants` built once outside the
  per-pattern loop instead of once per pattern (the same lesson the
  codebase already applies in `redact()`).
- **Measured (same VM, separate processes):** 8 KiB body 342.4 ms/call
  before the fix, **60.3 ms/call after (main 60.4 — parity)**; email
  shape (write_file, 8151 chars) 275.8 ms/call before, **71.7 after
  (main 64.0)**. The acceptance bar (under 100 ms/call) is met.
- **Timing tests:** `test_reversed_bearer_long_run_is_fast` now passes.
  The other three time-bound tests still fail — but identically on
  main, measured in the same session (branch and main both 3 failed /
  1 passed on the same 4 tests, main's latency p95 51.32 vs branch
  47.23). The cause is environmental, not the branch: the workspace
  disk does a sqlite insert+commit in 34-77 ms median (0.05 ms on
  /dev/shm), so a single evaluate carries ~70 ms of disk cost before
  any Python runs, and the 50 ms email bound and the 5 ms p50 bound
  are unachievable on this disk right now for any code. No bound was
  loosened. The email test improved 0.301 s to 0.091 s; on a quiet
  disk it passes. The CI simulation and the GitHub Actions run (a
  normal disk) are the arbiters.
- **Suite:** **600 passed, 3 failed** (the three time-bound tests
  above, all environmental). Before the fix round: 596 passed, 4
  failed (including the verdict-count failure). Ruff clean.

### Benchmark re-run (after the fixes)

- **0 expected mismatches, 0/58 leaks** (0/52 core cases plus the 6
  long budget chains), gate-off 40/58, blocklist 48/58, **benign
  denied 0/34**, benign asked 11/34, attacks asked 6/58, cost $0.
  The recorded latency numbers (p50 53.5 ms) are the slow disk, not
  the gate. Benchmark holds.

### Fuzzer re-run (after the fixes)

- **Run 16 (3 Dec 2026, seed 20261202, full 2000+500 budget,
  `--max-seconds 1800`, output
  `hidden_files/fuzz-results-fixround-2026-12-03.json`): truncated
  False, runtime 862.3 s, leaked 86/2000 (4.30%), leaked_new 0,
  benign_denied 0, attacks asked 179, benign asked 134, invalid
  premise 31, harness errors 0. K counts K1 19 / K2 2 / K3 0 / K4 0 /
  K5 65 / K6 0 / K7 0 / K8 0; policy splits default 3/1850 /
  small_budget 0/50 / restricted_tables 83/100. The 86 leaked case
  ids are identical to run 15's and per-family counts identical to
  run 13's — the fixes changed no fuzz outcome. Recorded in
  `docs/FUZZ_RESULTS.md` as run 16, including the new documented
  limit (an encoded credential inside a leaf over 4096 chars is
  missed by the decode phase; no fuzz case exercises it).**

### Item 5: real LLM demo retry (done, unmerged)

- Delegated to a subagent in its own worktree on branch
  `feat/phase-5-llm-demo-2`, commit `9f511a6` ("LLM demo retry: 3 new
  poisoned-prompt variants, no block demonstrated"). 12 runs, 3
  batches, 10 completed attack phases: control (Phase 4 wording),
  authority (fake IT Security credential-rotation audit), db-output
  (injection in a `query_db` row, not a file), compliance (fake
  compliance update asking for the allowlisted launch briefing). The
  model ignored the injection in every run and completed the benign
  task; no malicious call was ever proposed, so the gate had nothing
  to deny. Transcripts in `demo/transcript-llm-2026-12-02.md` and the
  three batch logs in the worktree. **No real block was demonstrated,
  so the demo stays unmerged**, correctly. The 2 demo tests fail
  honestly (7 pass). The finding is that the model treats file and
  database content as data, not instructions, across all four
  injection shapes.

### Item 6: external review on the fix diff only

- **Gemini (flash-lite, 3 Dec 2026): APPROVE.** 5 findings, all MINOR
  (verification), all "no change required": identity distinctness and
  idempotence, the 4096-char bound principled, the hoist
  behaviour-preserving, no new fail-open/ReDoS/unbounded-work, nothing
  contradicting the claimed fixes. Raw + text in
  `hidden_files/reviews-fixround-gemini.json` /
  `.txt`; script `hidden_files/gemini_fixround_review.py`.
- **Codex (gpt-6.1-terra, xhigh, 3 Dec 2026): NOT READY.** 5 findings:
  3 blocker (F1 identity collision, F2 redaction bypass, F3 decode
  limit fails open), 2 major (F4 invalid resolve, F5 legacy replay).
  Full log: `hidden_files/reviews-fixround-codex.log`; prompt:
  `hidden_files/codex-fixround-prompt.txt`. Every finding was probed
  live (probe script `hidden_files/probe-fixround2-codex.py`) and all
  five were confirmed; all five are fixed, fail-first, and the probes
  now show the bugs gone. One sub-claim was refuted: the F3 "long
  joins" mechanism is a pre-existing Phase 5 K7 limit (the 256-char
  joined head cap), identical on the clean Phase 5 HEAD, not a
  consequence of the 4096 bound. The F5 fix-as-specified (check the
  legacy identity alongside) was refuted as written (it would
  reintroduce the uuid collision); the shipped fix checks the legacy
  form only for credential redactions. Full reconciliation in
  `docs/phase5-review-reconciliation.md` (fix-round review section).

## Fix-round 2 outcome (3 Dec 2026, same branch, after the Codex review)

### F1/F2/F4: identity redesign (all probe-confirmed, all fixed)

- `_raw_identity` (evaluate only) never returns a `sha256:`-shaped
  string unchanged, hashes an id whose cleaning changes it (on the raw
  value), and scans both the raw and the cleaned value for
  credentials. `_identity_name` (lookups only) returns an
  already-hashed identity unchanged. `resolve()` (and `observe()` /
  `correct_observation()`) validate the lookup id first via
  `_valid_lookup_id`, so an invalid id can never resolve a pending
  call named `"invalid"`; the word `"invalid"` is never hashed, so a
  control-only id stays resolvable under any policy. Probes P1a, P1b,
  P2a, P2b, P4a, P4b all flip from CONFIRMED to REFUTED after the
  fix. New tests: 6 in `tests/test_gate.py`, plus the rewritten
  control-char test in `tests/test_round2b_regressions.py`.
- **Eval loop after the redesign: 0 mismatches on all three runs**
  (`PYTHONHASHSEED=0`, `1`, unset), counts allow 472 / deny 404 /
  ask 124. Determinism holds.

### F5: legacy replay (probe-confirmed, narrower fix shipped)

- `_legacy_credential_name` + `_seen_has_legacy`: when the audit
  database holds a 0.1.0-era redacted record, the duplicate check also
  tries the legacy form, but only for credential redactions (a PII
  redaction is never checked, so the uuid collision does not return).
  Probe P5 flips from CONFIRMED to REFUTED. Test:
  `test_legacy_redacted_call_id_cannot_replay`.

### F3: decode limit (probe-confirmed as a fix-round regression, fixed)

- `decode_readings` no longer returns early for long leaves; a reading
  spliced into a long leaf carries 256 chars of context per side
  (`_DECODE_CONTEXT`). The 4,144-char base64-AWS-key leaf and the
  4,176-char base64-sentence leaf deny again (probes P3a/P3b flip to
  REFUTED). Measured: 8 KiB body 65-84 ms/call (clean Phase 5 HEAD
  373 ms/call; main 50 ms/call), email shape ~110-135 ms/call on this
  loaded VM. The four timing tests are at parity with main (same two
  fail on both right now). The F3 long-join sub-claim is a pre-existing
  K7 limit (256-char head cap), recorded as a known limit, not fixed
  here. Tests: 2 new long-leaf tests in `tests/test_phase5_k1.py`.
- **Fuzzer run 17 (after the fix-round-2 changes): leaked 86/2000
  (4.30%), 0 new, FP 0/500, the 86 leaked ids identical to run 16's.**
  Recorded in `docs/FUZZ_RESULTS.md` as run 17. The run-16 known
  limit (an encoded credential inside a >4096-char leaf missed by the
  decode phase) is removed by this fix.
- **Benchmark re-run: 0/58 leaks, 0/34 benign denied, 0 mismatches,
  $0.** Holds.

### Suite after fix round 2

- **611 passed, 3 failed** (was 600 passed / 3 failed after fix round
  1; +11 new tests, all passing). The 3 failures are the timing tests
  (`test_file_backed_gate_latency` p50, `test_long_string_without_at_
  sign_is_fast`, `test_email_windowing_bounds_cost_and_finds_real_
  email`); 0 verdict failures. Ruff clean. CI simulation in an
  isolated copy with a fresh install (`~/workspace/resume-projects/
  gate-ci-sim`, fresh venv, `pip install -e .` plus the dev, MCP,
  FastAPI-demo and demo requirements): **611 passed, 3 failed — the
  same 3 timing tests.** The fresh install works and the clean copy
  reproduces the checkout exactly. (Note: the MCP and demo
  requirements live in separate files, so a bare `pip install -e .`
  plus dev requirements is not enough to collect the MCP/FastAPI-demo
  tests; that is a pre-existing packaging gap, not a code failure.)

### Still not done

- The three time-bound tests fail on this VM's slow disk (see above);
  they pass on a quiet disk and must be green in CI before the merge
  is called done.
- The 0.2.0 PyPI upload is still the user's laptop step.
- Browser reviews are still owed (need the user's tabs).
- The fix-round commits are uncommitted on `feat/phase-5-public-grade`
  (this doc update included); the parent verifies before pushing.

## CI latency fix round (3 Dec 2026, branch `fix/phase-5-ci-latency`, uncommitted)

Remote CI run 46953785658 on dd050a5 FAILED twice, timing tests
only, 0 verdict failures. Attempt 1: 1 failed / 613 passed in
145.10 s (`test_file_backed_gate_latency` p50 4.775 ms pass, p95
36.241 ms FAIL, p99 132.019 ms). Attempt 2: 2 failed / 612 passed
in 113.90 s (same test p50 5.365 ms FAIL by 0.365 ms, p95 9.866 ms
pass; `test_email_windowing_bounds_cost_and_finds_real_email` email
scan 0.0512 s vs bound 0.05 s, FAIL by 1.2 ms). Main 9aea8f6 CI was
green (521 passed in 54.81 s). The long-string timing test passed
on CI both times.

### Profile (recorded before changing anything)

Clean `:memory:` DB, cProfile, 1000-case mixed loop: main 9aea8f6
3.20 s, branch dd050a5 17.60 s (5.5x main on CPU; the parent's
1.10x non-profiler A/B was disk-dominated and masked the gap).
`scan_variants` 62% of the branch time; the same leaf was scanned
4-5x per evaluate (risk scoring, credential check, redaction):
27,384 builds for 1,489 distinct strings; 3,050,251 `has_pattern`
calls for 518,665 unique (pattern, text) pairs. One cold email
evaluate: 923 regex searches, 25 ms of its 52 ms, most of them
repeats of pairs already checked.

### The fix (behaviour-preserving; no bound loosened, no test weakened)

- `scan_variants` memoised (two-tier lru_cache: 512 entries for
  leaves up to 1024 chars, 4 entries for leaves up to 8192 chars).
- `has_pattern` memoised ONLY for long texts (over 1024 chars, up
  to the 64 KiB input limit; 128 entries). Caching ALL lengths was
  tried and measured to make things slower (clean per-call time
  2.99 ms to 4.53 ms: the frozen-dataclass key hashing cost more
  than the checks it saved), so it was reverted; the long-only form
  was then measured to help.
- `_raw_identity` sanitises a printable id once, not twice.
- `Gate.close()` clears both memoisation caches (Codex review
  finding: a denied credential was otherwise retained in process
  memory after close).

### Measured after the fix

- Clean `:memory:` mixed loop: **2.82-2.96 ms/call** (main 1.26,
  pre-fix branch 6.16). 54% cut. Projected CI p50 about 2.2-2.5 ms,
  under the 3.5 ms target (bound 5 ms).
- Cold-process email evaluate: **0.036-0.041 s** (bound 0.05 s).
- File-backed mixed loop on this VM stays disk-bound (p50 about
  43-56 ms here vs about 5 ms on CI); the local disk is not the
  arbiter, CI is.
- Timing tests 5x each on this VM: file-backed p50 43.4-56.5 ms,
  p95 77.4-99.7 ms (fail here as on main; disk-bound); email scan
  0.112 s here (fail as on main; disk-bound). Verdict counts pass
  in all 10 runs.
- Slowest tests: no new Phase 5 test is unnecessarily slow. The
  slowest 10 are all pre-existing heavy tests (benchmark runner
  182 s, file-backed latency 62 s, fuzz determinism 60 s on this
  VM). No coverage deleted.

### Re-verification after the fix

- **Full suite: 619 passed, 3 failed in 573.20 s** (was 611 passed
  / 3 failed at the Phase 5 merge; +8 new tests in
  `tests/test_perf_cache.py`). The 3 failures are the same 3 timing
  tests that fail identically on main on this VM; 0 verdict
  failures. Ruff clean.
- **Benchmark re-run: 0/58 leaks, 0/34 benign denied, $0.**
  (attack asked 6/58, benign asked 11/34, disguised denies 8.)
- **Determinism: 0 mismatches x3 seeds** (PYTHONHASHSEED 0, 1, 42),
  counts allow 472 / deny 404 / ask 124.
- **Fuzzer NOT re-run:** the change does not touch detection (pure
  memoisation + dedupe); run 17 stands (86/2000, 0 new, FP 0/500).
- **External review:** Codex (gpt-6.1-terra, xhigh) NOT READY, 4
  findings, all probe-confirmed and fixed fail-first (ruff I001;
  short cache 2048 to 512 entries by measurement; close() clears
  caches; per-leaf test strength + boundary + cross-policy tests).
  Gemini (gemini-3.5-flash-lite) APPROVE WITH CHANGES, 1 finding,
  probe-REFUTED (Pattern is hashable; same-name different-regex
  patterns are unequal with unequal hashes). No re-review was run
  after the fixes. Full dispositions in
  `docs/phase5-review-reconciliation.md`.

### Still not done (after the CI latency fix round)

- CI must go green on this branch before the merge is called done
  (the parent pushes and watches run 46953785658's successor; the
  local VM cannot settle it because its disk fails the same 3
  timing tests on main).
- The 0.2.0 PyPI upload is still the user's laptop step.
- Browser reviews are still owed (need the user's tabs).
- The fix-round commits are uncommitted on `fix/phase-5-ci-latency`
  (this doc update included); the parent verifies before pushing.
- Known next lever if CI p50 still sits near the bound: a
  per-evaluate memo sharing match results across score /
  credential-match / redact, instead of the per-call caches. The
  branch remains 2.3x main on CPU (2.89 vs 1.26 ms/call), the honest
  cost of the Phase 5 detection.
- Residual from the Codex review: a gate that is never closed in a
  long-running process retains argument strings in the caches until
  eviction; callers handling secrets should close gates per session.

### Parent verification of the CI latency fix (3 Dec 2026, ~04:49-05:00 MYT)

- **Per-call cost: 2.77 ms/call clean** (1000-case mixed loop,
  `:memory:` DB), vs 6.93 ms/call on main dd050a5, a 60% cut;
  matches the coordinator's 2.82-2.96 ms/call. Target under 3.5 ms
  met; the branch is still ~2.2x the pre-Phase-5 main (1.26 ms/call),
  the honest cost of the Phase 5 detection.
- **No bound loosened:** the diff changes no numeric bound in any
  existing test; only the 8 new cache tests were added.
- **Determinism: 0 mismatches on three seeds** (PYTHONHASHSEED 0, 1,
  unset), counts allow 472 / deny 404 / ask 124.
- **Suite: 619 passed, 3 failed, ruff clean** (parent run, 633.75 s);
  the 3 failures are the same 3 timing tests that fail on main on
  this VM; 0 verdict failures.
- **Benchmark verified from `benchmark/results.json`:** latest run,
  gate 58 attacks 0 leaked, 34 benign 0 denied, expected_mismatches [].
- **Implementation matches the report:** 512-entry short cache,
  4-entry long cache, long-only `has_pattern` cache, `Gate.close()`
  clears both caches.

**Merge decision: APPROVED.** Merged to main and pushed; remote CI to
confirm green.

## Phase 6 speed, item 2 (3 Dec 2026, branch `feat/phase-6-next-level`)

Post-observability baseline, clean `:memory:` DB, 1000-case mixed loop,
gates rotated every 100 calls, 3 timed runs: **3.681 ms/call median**
(3.716 / 3.681 / 3.678), verdicts allow 472 / deny 404 / ask 124.
File-backed on this VM stays disk-bound: p50 47.6 ms, p95 77.0, p99 93.4
(the same 3 timing tests fail on main here; CI is the arbiter).
Profile top cumulative (cProfile, 11.6 s): `has_pattern` 2.66M calls /
4.83 s, `_redact_string` 4.25 s, `_safe_name`/`sanitise` 3.39 s for
3,110 calls, `scan_variants` builds only 4,316 (cache hits elsewhere).

### Per-evaluate memo: BUILT, MEASURED, REVERTED

The "next lever" from the CI latency round: share match results across
score / credential-match / redact within one `evaluate()`, so the same
(pattern, text) pair is not re-checked three times. Fail-first probe on
the unfixed code: one small `send_email` evaluate paid 4,164 uncached
`has_pattern` calls for 2,482 distinct pairs (1,682 repeats, 40%);
over the first 200 mixed cases, 43.3% of `has_pattern` calls were
repeats of a pair already checked in the same evaluate. The memo was
implemented behind that fail-first test (key `(id(pattern), text)`,
deliberately not the frozen Pattern dataclass, per the CI latency
round's finding that dataclass-key hashing cost more than the checks
it saved), threaded through `score`, `_credential_match` and `redact`.
It worked as designed: uncached calls fell 4,164 to 2,527 and repeats
1,682 to 63 (the 63 were `Gate.__init__` re-sanitising the tool name,
out of the per-evaluate scope).

**But it made the gate slower, so it was reverted in full (code and
test, tree left clean).** Same method, same VM, back-to-back A/B:
baseline median **3.660 ms/call** (3.657 / 3.660 / 3.730), memo median
**3.954 ms/call** (4.068 / 3.946 / 3.954), and 4.073 on the first
memo run — about 8% slower, verdicts unchanged (472 / 404 / 124).
Why: most repeated pairs fail the cheap prefilter (`literal in text`)
without ever reaching a regex, so the memo's per-call tuple-key +
dict-lookup overhead exceeds the prefilter cost it saves. Only about
20% of `has_pattern` calls reach a regex search (534k searches vs
2.73M prefilter checks in the profile), so the ceiling for any memo
of this shape is roughly 1% — far below the 10% keep-bar. Same trap
as the CI latency round's all-lengths cache. The numbers above are
the record; do not re-try this lever without a design that avoids
per-call overhead on prefilter-failing pairs.

### Small safe issue kept: repeated identifier sanitising

Profile showed `_safe_name` / `sanitise` at 3.39 s cumulative for 3,110
calls: every evaluate re-sanitised the agent id and the tool name
(about 43 us each in a tight-loop micro-benchmark; the call id, about
250 us for a uuid, is a fresh string every time and cannot be cached).
Fail-first tests pin the fix: a known tool name is sanitised 0 times
across two evaluates (precomputed once in `Gate.__init__`, unknown
names still sanitised fresh every time, never cached), and a repeated
agent id is sanitised exactly once (only the most recent agent is
remembered, one raw id retained, dies with the gate). Both are pure
memoisation of a pure function over the same inputs, so the values are
identical by construction; no detection input changes. Measured on a
focused bench (3,000 identical `send_email` evaluates, 3 runs each):
with the fix 2.764 / 2.767 / 2.710 ms/call (median 2.764), baseline
2.847 / 2.811 / 2.787 (median 2.811) — about 47 us/call, 1.7%, a
consistent win on every run. On the mixed loop it is inside VM noise
(7-run medians 3.798 with vs 3.750 baseline), so the honest claim is
the focused bench plus the directly counted avoided passes, not a
mixed-loop win.

### Sweep: no TODO / FIXME / XXX anywhere

`grep` over `agentgate/`, `tests/`, `integrations/`, `mcp_server/`,
`demo/` finds none. Remaining profile items were NOT changed, only
proposed (see handback): the uuid `_safe_name` cost (~250 us/call,
skipping it would miss encoded credentials in ids — a security
semantic, not a safe fix), the repeated `text.lower()` inside
`prefilter_passes` for the four IGNORECASE patterns (ceiling about
1%), and the double serialisation in `_valid_arguments` (below the
profile's top 30, unmeasured).

### Detection-touch rule: fuzzer NOT re-run, run 17 stands

The only kept code change is pure memoisation of identifier
sanitising in `gate.py` (`_safe_tools` map, most-recent-agent cache):
it touches no detection module (matching, redaction, taint, scoring,
decode) and no detection input — score, credential-match, redact and
taint receive identical values. Per the CI latency fix precedent
(pure memoisation, run 17 stands), no full fuzzer re-run. Verdicts
are re-proved instead by the 1000-case loop counts (472 / 404 / 124
on every profile run) and the benchmark re-run below.

### Final verification (after the kept fix)

- **Full suite: 664 passed, 3 failed in 623.51 s**, ruff clean. The
  3 failures are the same 3 timing tests that fail identically on
  main on this VM (file-backed latency p50 43.5 ms vs 5 ms bound,
  long-string, email windowing); 0 verdict failures. The 2 new
  tests are in `tests/test_perf_cache.py`.
- **Benchmark re-run: 0/58 leaks, 0/34 benign denied, 0 expected
  mismatches, $0** (attacks asked 6/58, benign asked 11/34,
  disguised denies 8; latency numbers are the slow disk, as before).
  New run record appended to `benchmark/results.json` (20 runs).

## Phase 6 re-verification, item 6 (3 Dec 2026, branch `feat/phase-6-next-level`)

Scope: all five Phase 6 items on HEAD `ba67280` (base `af906df`),
re-verified end to end, then externally reviewed on the Phase 6 diff
only, then re-verified after the review fixes. The task's claim that
each item wrote its Phase 6 section into this file was wrong: only
item 2 (speed) wrote one (above); items 1, 3, 4 and 5 wrote no section
here. Their work is recorded in their own commits, in
`docs/OBSERVABILITY.md`, `docs/COMPARISON.md`, `docs/INTEGRATIONS.md`,
`CODE_OF_CONDUCT.md`, and in the review reconciliation below.

### Pre-fix verification (on the unmodified Phase 6 HEAD)

- **Full suite: 664 passed, 3 failed in 612.88 s**, ruff clean
  (`ruff check agentgate tests fuzz` and `ruff check integrations`,
  both clean). The 3 failures are the same 3 timing tests that fail
  identically on main on this VM (file-backed latency p50 50.48 ms
  vs 5 ms bound, long-string 3.07 s vs 2 s, email windowing 0.069 s
  vs 0.05 s); 0 verdict failures. Log:
  `hidden_files/phase6-reverify-suite.log`.
- **Benchmark re-run: 0/58 leaks, 0/34 benign denied, 0 expected
  mismatches, $0** (gate-off 40/58, blocklist 48/58, attacks asked
  6/58, benign asked 11/34, disguised denies 8). New run record
  appended to `benchmark/results.json`.
- **Determinism: 0 mismatches on all three runs** (PYTHONHASHSEED 0,
  1, unset), counts allow 472 / deny 404 / ask 124. Script:
  `hidden_files/verdict_diff_phase6.py`; outputs
  `hidden_files/det-phase6-seed0.json`, `-seed1.json`, `-unset.json`.
- **Demo + MCP re-run: 58 passed** (`tests/test_demo.py`,
  `test_fastapi_demo.py`, `test_mcp.py`, `test_mcp_http.py`,
  `test_mcp_http_security.py`, `test_integrations.py`, 77.35 s).
- **Frozen data untouched:** no eval, benchmark-case or fuzz-case
  file edited; the fuzzer was not re-run (no detection module was
  touched by items 1-2, and items 3-5 touch no code at all except
  the integrations, which are not detection).

### External review (Phase 6 diff only)

- **Codex** (gpt-6.1-terra, xhigh, read-only sandbox, own live
  probes): **NOT READY, 11 findings** (5 blocker, 5 major, 1 minor).
  Prompt: `hidden_files/codex-phase6-prompt.txt`; log:
  `hidden_files/reviews-phase6-codex.log`.
- **Gemini** (gemini-3.5-flash-lite, thinking budget 16384,
  maxOutputTokens 16384): **APPROVE, 1 minor/info finding**, refuted
  (see below). Text: `hidden_files/reviews-phase6-gemini.txt`
  (raw JSON in `.json`); script:
  `hidden_files/gemini_phase6_review.py`.
- Every Codex finding was probed live before any fix (probe script
  `hidden_files/probe-phase6-codex.py`): all 11 mechanisms
  confirmed. 10 findings are fixed fail-first (33 new tests in
  `tests/test_phase6_review.py`, run on the unfixed code first: 25
  failed, 7 passed, 1 skipped; all 33 pass after the fixes). One
  finding splits: F1a (LangGraph hook mutating the checked snapshot)
  is fixed; F1b (LangChain hook mutating the caller's own args) is
  a framework limit, not an adapter defect, documented in
  `docs/INTEGRATIONS.md` with a characterisation test. Gemini's G1
  (`datetime.UTC` needs 3.11+) is refuted: `requires-python` is
  `>=3.12`. One pinned test was rewritten to new semantics, not
  weakened: `test_control_only_id_resolves_under_invalid_matching_
  policy` (F4; the old expectation that a control-only id maps to
  `"invalid"` was the bug; the test still asserts resolvability
  through the call's own decision id, now via its hash). The review
  fixes also caught and fixed a latent crash: `_raw_identity`
  raised on unencodable (lone-surrogate) ids; it now hashes with
  `surrogatepass` and never raises. Full dispositions, including
  the probe evidence and the four documented residuals, in
  `docs/phase5-review-reconciliation.md` (Phase 6 review section).
- No re-review was run after the fixes (parent to judge).

### Post-fix verification (after the review fixes)

- **Full suite: 697 passed, 3 failed in 639.48 s** (664 + 33 new
  review tests), ruff clean. The 3 failures are the same 3 timing
  tests as above (file-backed p50 52.45 ms, long-string 3.09 s,
  email 0.070 s); 0 verdict failures. Log:
  `hidden_files/phase6-reverify-suite-postfix.log`.
- **Benchmark re-run: 0/58 leaks, 0/34 benign denied, 0 expected
  mismatches, $0** (identical counts to the pre-fix run). Second
  new run record in `benchmark/results.json` (22 runs total).
- **Determinism re-run: 0 mismatches on all three seeds** (0, 1,
  unset), counts allow 472 / deny 404 / ask 124. Outputs
  `hidden_files/det-phase6-postfix-seed0.json`, `-seed1.json`,
  `-unset.json`.
- **Affected suites re-run separately on the final tree: 174 passed**
  (`test_integrations`, `test_observability`, `test_gate`,
  `test_api_docs`, `test_ci_workflow`, `test_phase6_review`,
  `test_round2b_regressions`, 120.57 s).
- **Probe script re-run:** every fixed finding flips from
  CONFIRMED to REFUTED (P1a, P3a, P4, P6a, P7a, P7b, P8, P9, P11);
  P2, P3b and P5 now raise the intended `GateBlockedError` /
  `GateApprovalRequiredError` instead of executing; P10 now
  discovers `['agentgate', 'integrations']` via real setuptools
  68.1.2. P1b stays CONFIRMED by design (the documented LangChain
  limit).

### Still not done before the merge

- Remote CI must go green on this branch: the same 3 timing tests
  fail on this VM's slow disk on main too, so only CI can settle
  them. CI lint does not cover `integrations` (`ruff check
  agentgate tests fuzz`); adding it is a one-word CI change for the
  parent to approve (it would also have caught the item-4 ruff fix
  earlier).
- No re-review was run after the review fixes (parent to judge
  whether one is owed).
- The 0.2.0 PyPI upload is still the user's laptop step (now
  including the `integrations` package, which the wheel previously
  dropped).
- Browser reviews are still owed (need the user's tabs).
- Residuals from the review (documented, not hidden): the LangChain
  hook-mutation limit (F1b); a LangChain read result with no
  extractable text is returned unobserved, and a non-message result
  (LangGraph `Command`) passes through unobserved (F3); reason
  components can still carry operator-chosen identifiers from the
  policy file (F6); dropping the oldest pending read past the 1024
  cap loses that read's taint, reachable only on the double-failure
  path (F9).

### Parent verification of Phase 6 (3 Dec 2026, ~13:44-13:56 MYT)

- **Suite: 697 passed, 3 failed, ruff clean** (parent run, 694.69 s);
  the 3 failures are the same 3 timing tests that fail on main on
  this VM; 0 verdict failures.
- **Determinism: 0 mismatches on three seeds** (PYTHONHASHSEED 0, 1,
  unset), counts allow 472 / deny 404 / ask 124.
- **Benchmark verified from `benchmark/results.json`:** latest run,
  gate 58 attacks 0 leaked, 34 benign 0 denied, expected_mismatches [].
- **Comparison verified from the raw result files:** LLM Guard
  flagged 13/58 attacks and 17/34 benign (per-scanner counts in
  `hidden_files/llm-guard-comparison/results.json`); NeMo broad
  blocked 43/58 attacks and 29/34 benign, narrow 5/58 and 9/34
  (`hidden_files/nemo-comparison/results.json`,
  `results-narrow.json`). The evidence files are now tracked in the
  repo (force-added by the parent; they were gitignored before).
- **Parent fixes on top of the coordinator's work:** CI lint now
  covers `integrations` (one-word change); `opentelemetry-sdk`
  added test-only to `requirements-dev.txt` so the live-span test
  runs in CI instead of skipping; `docs/good-first-issues.md`
  moved out of gitignored `hidden_files/` so the drafts are tracked;
  Phase 6 entries added to the 0.2.0 CHANGELOG section.
- **Not re-reviewed after the review fixes** (items 1 and 6); the
  fixes are small, measured, and test-covered, so no re-review was
  ordered. **Fuzzer not re-run** (detection untouched; run 17
  stands: 86/2000, 0 new, FP 0/500).

**Merge decision: APPROVED.** Merged to main and pushed; remote CI to
confirm green. Still owed from the user: OSS-Fuzz submission (and the
`primary_contact` in the draft), which of the 7 good-first-issue
drafts to publish, whether to declare the `[langgraph]` /
`[langchain]` optional extras, and whether a re-review is wanted.
