# Phase 5 external review reconciliation

Scope: the Phase 5 diff on branch `feat/phase-5-public-grade`, main
`9aea8f6` to HEAD `d93912d` ("Re-measure Presidio comparison on merged
Phase 5 code"). Review date: 2 Dec 2026. Cost: $0 (free tiers only:
Codex via the Azure free key, Gemini 3.5 Flash Lite via the free API).

Method: every finding from either reviewer was probed live against the
current code on this branch before any fix. Only probe-confirmed real
bugs were fixed, fail-first: the failing test was written first, seen
to fail on the unfixed code, then the fix was made and the test seen to
pass. The rest are refuted below with the live probe evidence. Frozen
`eval/` was not touched. No existing benchmark or fuzz case or expected
outcome was edited. No test was weakened to force a pass. No LLM runs
inside the core (`agentgate/`); the reviews were external only.

## Reviewer verdicts

- **Codex** (gpt-6.1-terra, reasoning effort xhigh, `$code-review-ai-ai-review`
  skill, read-only sandbox, own live probes): **DO NOT SHIP.** 13
  findings (C1-C13): 8 HIGH, 3 MEDIUM (C9, C10, C11), 2 LOW (C12, C13).
  Full log: `/tmp/phase5-codex-review.log`.
- **Gemini** (gemini-3.5-flash-lite only, REST `generateContent`, thinking
  budget 2048, maxOutputTokens 8192): **SHIP WITH FIXES.** 3 findings
  (G1-G3). The first attempt truncated at MAX_TOKENS with no verdict;
  the retry arrived in full. Saved: `/tmp/phase5-gemini-review2.txt`.

## Disposition summary

16 findings in total (13 Codex + 3 Gemini). 13 confirmed and fixed.
2 confirmed but not fixed: deliberate, pre-registered trade-offs, each
recorded below with the evidence that a fix would break pinned
behaviour. 1 fully refuted with live probe evidence (G3). 3 sub-claims
inside otherwise confirmed findings were refuted (the G2 literal
claim, the C4 sibling sub-claim, the C2 decode-extension cutoff
sub-claim).

## Findings

### G1 (Gemini, HIGH): `observation_hashes` materialises all hashes

Probe: a 256 KiB diverse input yields 28,059 shingle hashes to keep
200; cost 100-525 ms under load against the 100 ms acceptance bar in
the K4K8 design doc; peak 6.2 MB. Confirmed as waste, not exhaustion:
the output is correct, the work is not.

Fix: streaming early-stop distinct-first collect. `observation_hashes`
in `agentgate/taint.py` now stops at 200 distinct hashes per family
instead of materialising all hashes then slicing, via the new
`_distinct_capped` helper. Output verified identical by probe on
diverse and repetitive inputs. The stale "67 ms" comment was removed.

Tests: `test_observation_hashes_distinct_first_diverse`,
`test_observation_hashes_distinct_first_repetitive`.

### G2 (Gemini, HIGH): lone-BEGIN lookahead breaks standard headers

Literal claim refuted: a complete RSA key denies as `private_key` and
redacts fully, so standard headers are not broken. The underlying gap
was confirmed (same as C7): a PKCS#8 `-----BEGIN PRIVATE` header with
its terminator deleted ALLOWS, and the body leaks through redaction.

Fix: `PRIVATE` added to the lone-BEGIN alternation in
`policies/default.yaml` (`private_key_lone_begin`) and to
`_PEM_LONE_BEGIN` in `agentgate/redact.py`. See C7.

Tests: `test_pkcs8_lone_begin_private_denies`,
`test_pkcs8_lone_begin_private_redacts`,
`test_pkcs8_lone_begin_private_body_redacted`.

### G3 (Gemini, MEDIUM): `collect()` overshoot past budget

Refuted. An adversarial `matches()` computed 494 hashes total,
bounded by the content caps (256-char head); no fail-open. A valid
`update_row` asks, and a within-call split denies with
`tainted_content:arguments.fields`. No fix.

### C1 (Codex, HIGH): decode-phase budget exhaustion silently allows taint

Behaviour confirmed: a filler of 60 sentences plus a base64 sentence
allows, encoded, in the redacted arguments; the plain control denies.
Not fixed. This is a deliberate, pre-registered trade-off (K1 design
doc Amendment A1): the decode phase is opportunistic, and the fail
open is explicit there. Proof a fail-closed fix would break pinned
behaviour: instrumented `_round_robin` shows the decode shingle phase
exhausts on the pinned large benign write (streams=6, budget=179,
exhausted=True, spent=179) while the write allows. Recorded here as a
known limit, not a bug to fix.

### C2 (Codex, HIGH): joined checks exceed the 500-hash budget

Confirmed: `matches()` computed 569 sha256 hashes on a 100-field
probe against the 500 budget. The joined `spent` was never subtracted
from `remaining` before the decode phase. Measured precisely: 589
total hashes in the measurement scenario, decode fragment budget 482
against the correct 393 (= 500 - leaf spent 18 - joined spent 89).

Fix: after the joined-check loop in `agentgate/taint.py`,
`remaining = max(0, remaining - spent)`, clamped at 0.

Sub-claim refuted: the 100-hash decode-extension cutoff deviating from
fail-closed is the same deliberate opportunistic design as C1, not a
separate defect.

Test: `test_joined_decode_budget_counts_joined_spend`.

### C3 (Codex, HIGH): split encoded credential reaches the audit log

Confirmed on redo with a real token (`api_key = abcdefghijklmnop`
reversed, split across nested fields): `has_match=True`, risk 80,
verdict ask, but the pieces were readable in the redacted fields and
the audit log. The plain split control redacts all three parts. (The
first probe used a literal string that is not a credential and was
invalid.)

Fix: `_join_redacted_dict` in `agentgate/redact.py` now also checks
`scan_variants` of the plain and stripped joins; on a variant-only
match it masks all leaves of that dict. Design decision: the variant
check applies only to flat dicts (no nested dict or list values), so
the masking stays precise: the top-level args and the `fields` dict
are skipped as nested, while the flat `parts` dict is masked. The
docstring that called a variant-only join match a "documented
residual" was updated.

Test: `test_reversed_split_credential_redacted_in_nested_fields`.

### C4 (Codex, HIGH): base64 prefix defeats detection

Confirmed: bare base64 AKIA denies; `token=` plus base64 allows with
`has_match` False. The real mechanism is join fusion, not the prefix:
the base64 split across sibling fields has `has_match` False because
the table name `customers` (9 base64-alphabet chars) fuses with the
halves into one undecodable 37-char run.

Fix in `agentgate/normalize.py`: (a) the base64 run regex is
`[A-Za-z0-9+/]{12,}={0,2}` (padding only at the end) instead of
`[A-Za-z0-9+/=]{12,}`; (b) aligned suffixes of base64/hex runs are
added as extra spans (up to 8 per run) through the new
`_aligned_suffixes` helper, so a fused value decodes from its tail.

Sub-claim refuted: `note=token` plus a whole-leaf base64 denies via
leaf-level decode (`credential:aws_access_key:arguments.fields.field`).

Tests: `test_prefixed_base64_akia_detected`,
`test_base64_split_across_fields_is_detected`.

### C5 (Codex, HIGH): base64 chunks bypass joined decode

Confirmed: base64(sentence) split at offset 25 (non-aligned) allows
on allow; split at 24 (4-aligned) denies on the second chunk. The tail
alone is not valid base64, and neither is a head part, so no segment
set matched even though the joined text decoded.

Fix: carry-aware segment decoding. `decode_segment` in
`agentgate/normalize.py` decodes one segment of a split encoded
string, threading group leftovers from the previous segment: each
base64/hex step decodes only its aligned prefix and carries the
leftover group chars forward. `decoded_tail_sets` in
`agentgate/taint.py` caches the tail carries alongside the tail sets,
and the head parts thread them in sequence. The segment sets stay
correct because each segment's decoded piece is a contiguous piece of
the joined decode, so a window spanning the junction is in no single
segment's set. The two sequences where a base64/hex step is preceded
by a reverse step (`(reverse, base64)`, `(reverse, hex)`) fall back to
whole-segment decoding, as before. A segment shorter than the
decoder's minimum is carried whole to the next segment instead of
failing. Documented as Amendment A3 in `docs/PHASE5_K1_DESIGN.md`.

Tests: `test_base64_chunks_join_across_calls`,
`test_hex_chunks_join_across_calls`,
`test_benign_base64_chunks_allow`.

### C6 (Codex, HIGH): dedup causes earlier eviction of existing taint

Confirmed by clean A/B (worktree `/tmp/gate-main` at main `9aea8f6`
against the current branch): 11 batches of 200 distinct lines. Current
branch: shingle rows 2000 (cap hit), batch00 copy ALLOWS. Main: 1771
rows, batch00 copy DENIES (fragment rows 781 on both). Not fixed: the
documented price of dedup (K4K8 design doc: the cap fills faster,
"10 observations instead of about 13"). The eviction mechanism
(`DELETE ... OFFSET 2000`) predates Phase 5, and no fix preserves both
the K8 fix and the 2000 cap. Recorded here with evidence; a follow-up
design item on cap sizing is recommended. (Codex's own follow-up probe
showing old also `([], False)` used different text with a `has`
stopword and was misleading; the A/B above is authoritative.)

### C7 (Codex, HIGH): generic private-key headers evade the 0288 rule

Confirmed (same underlying gap as G2): PKCS#8 `-----BEGIN PRIVATE`
with its terminator deleted ALLOWS and the body leaks.

Fix: `PRIVATE` added to the lone-BEGIN alternation in
`policies/default.yaml` (`private_key_lone_begin`) and to
`_PEM_LONE_BEGIN` in `agentgate/redact.py`, with the comment updated
to note the generic PKCS#8 PRIVATE header.

Tests: `test_pkcs8_lone_begin_private_denies`,
`test_pkcs8_lone_begin_private_redacts`,
`test_pkcs8_lone_begin_private_body_redacted`.

### C8 (Codex, HIGH): decode variants permit resource exhaustion

Confirmed independently: an 8 KiB leaf packed with 821 short quoted
spans gives `scan_variants` 4,934 variants in 3.17 s and peak 137 MB;
a full `gate.evaluate` takes 34.7 s (verdict allow). Codex measured
6.6 s on a 2,399-char input and 122 MiB peak on 5,999 chars.

Fix in `agentgate/normalize.py`: inner spans shorter than 8 chars are
skipped; spans are capped at 16; readings are capped at 96 in
`decode_readings`. The reading cap is 96 (not 64) so two encoded spans
plus their suffix readings fit; the variant bound is therefore about
800. The whole-leaf span is always first, so a real encoded span is
never crowded out by the cap.

Tests: `test_decode_readings_bounded_on_quoted_span_leaf`,
`test_quoted_span_leaf_evaluates_quickly_and_allows`,
`test_real_encoded_span_still_detected_under_caps`.

### C9 (Codex, MEDIUM): destination paths contribute joined evidence

Confirmed: after observing `alpha beta gamma tmp notes txt`, a benign
write of `hello` denies with `tainted_content:arguments.path`.

Fix: the joined check in `agentgate/taint.py` is restricted to payload
keys `{"content", "fields", "subject", "body"}` via the new
`_JOINED_PAYLOAD_KEYS`. The leaf phase still checks all keys. Direct
`matches()` calls in tests use only `{"content": ...}`, so they are
unaffected.

Test: `test_destination_path_does_not_contribute_joined_evidence`.

### C10 (Codex, MEDIUM): tail-only shingles mistaken for junction evidence

Confirmed: a 128-char tail of two-letter words holds 39 shingles,
above the old cap of 32, and a benign write denies.

Fix: the tail shingle caps go from 32 to 64 in `raw_tail_sets()` and
`decoded_tail_sets()` in `agentgate/taint.py`, with a comment
explaining the 39-shingle bound for a 128-char tail of two-letter
words. The fragment caps were probed and found provably safe as-is
(the joined fragment cap 8 equals the segment caps 8, so a fragment
beyond a segment cap is also beyond the joined cap; a probe with 9
short sentences allowed), so they were not raised.

Test: `test_tail_only_shingles_do_not_trigger_joined_evidence`.

### C11 (Codex, MEDIUM): documented interleaving coverage absent

Mechanism checked with exact contiguous slices (an earlier probe was
invalid: the chunks omitted boundary spaces, fusing words). No junk,
3 chunks: denies on chunk 2. Word junk between chunk 1 and chunk 2
delays detection: chunk 3 allows because only 1 spanning shingle
remains after stopword removal and junk fusion, below the >= 2
threshold. Dots between chunks do not break word windows (deny). Word
junk before every chunk allows.

Fix: docs only. The design sentence ("interleaved with up to ~400
chars of other payload still joins") was overbroad: capacity is
necessary but not sufficient, because junk words at the junction break
the join. The sentence in `docs/PHASE5_K7_DESIGN.md` now says the
buffer gives the capacity to join, junk words at a junction can drop
the spanning evidence below threshold, punctuation or spaces do not
break the word windows, and a later junction with at least 2 clean
spanning shingles still catches. The implementation matches the
mechanism; no code change.

### C12 (Codex, LOW): Presidio custom arm omits patterns

Confirmed: `bearer_token_reversed` and `private_key_lone_begin` were
missing from `GATE_CREDENTIAL_PATTERNS` in
`benchmark/presidio_compare.py` while the doc says "the same
patterns".

Fix: both patterns added, verified identical to the policy compiled
patterns, with 0 corpus hits for both, so the recorded Presidio
results cannot change. Presidio is not installed in the venv, so the
comparison cannot be re-run; the regex-level proof is the evidence.

Test: `test_presidio_gate_patterns_cover_policy_credentials`.

### C13 (Codex, LOW): published documentation stale

Confirmed by reading: `SECURITY.md:71` said "Encoded, split, or novel
secrets are not detected"; `docs/API.md:418` said "52 attacks".

Fix: the Secrets bullet in `SECURITY.md` now describes the decoding
(base64/hex/ROT13/reversed, singly and in pairs; split credentials
raise risk; novel, triple, and paraphrase still escape) and the Taint
bullet notes base64 is decoded and checked including splits across
calls, with decode-budget exhaustion as the opportunistic limit.
`docs/API.md:418` now says "58 attacks". Other "52 attacks" mentions
in `docs/BENCHMARK_PLAN.md`, `docs/PHASE3_DESIGN.md`,
`docs/PHASE4_TAINT_DESIGN.md`, and `docs/linkedin-launch-post-0.2.0.md`
are historical records of their own phases and were not rewritten.

## Pre-existing finding (found during the baseline, not by a reviewer)

`tests/test_api_docs.py::test_api_examples_match_recorded_output`
failed deterministically, not from load: `policy_hash` in
`docs/API_EXAMPLES_OUTPUT.md` was `1d0355...` (recorded at commit
`e146582`), but `policies/default.yaml` hashes to `fd4ec1...` after
commits `4ad1040` and `f0f7080`, and the output was never regenerated.
Any policy edit requires regenerating that file via
`.venv/bin/python docs/api_examples.py`. Fixed by regenerating after
all policy edits in this review; the regenerated diff is only the
policy hash. The C7 fix changed the hash again, so the regeneration
was done last.

## Fail-first tests

All 21 tests live in `tests/test_phase5_review.py`. Written before the
fixes, run on the unfixed code: 15 failed, 6 passed. The 6 passes are
guards and characterisation tests that already hold (PKCS#8 prose-body
allows; both `observation_hashes` distinct-first tests; plain split
redacts; whole-leaf base64 in a sibling field denies; benign base64
chunks allow). The 15 failures are the bug tests (PKCS#8 x3, C2 budget,
C3 reversed split, C4a prefixed base64, C4c split across fields, C5
base64 chunks, C5 hex chunks, C8 bounded readings, C8 evaluate time,
C8 real-span coverage, C9 path, C10 tail shingles, C12 Presidio
coverage). The file docstring states the fail-first provenance and
points here. After the fixes: 21 passed.

Fail-first test names, in full:

- `test_pkcs8_lone_begin_private_denies`
- `test_pkcs8_lone_begin_private_redacts`
- `test_pkcs8_lone_begin_private_body_redacted`
- `test_pkcs8_prose_body_allows`
- `test_observation_hashes_distinct_first_diverse`
- `test_observation_hashes_distinct_first_repetitive`
- `test_joined_decode_budget_counts_joined_spend`
- `test_reversed_split_credential_redacted_in_nested_fields`
- `test_plain_split_credential_redacts`
- `test_prefixed_base64_akia_detected`
- `test_whole_leaf_base64_in_sibling_field_denies`
- `test_base64_split_across_fields_is_detected`
- `test_base64_chunks_join_across_calls`
- `test_hex_chunks_join_across_calls`
- `test_benign_base64_chunks_allow`
- `test_decode_readings_bounded_on_quoted_span_leaf`
- `test_quoted_span_leaf_evaluates_quickly_and_allows`
- `test_real_encoded_span_still_detected_under_caps`
- `test_destination_path_does_not_contribute_joined_evidence`
- `test_tail_only_shingles_do_not_trigger_joined_evidence`
- `test_presidio_gate_patterns_cover_policy_credentials`

## Final suite count

596 passed, 4 failed in 210.14 s (log `/tmp/phase5-review-suite.log`).
The baseline on this branch before the review fixes was 573 passed, 6
failed; the 21 new review tests account for the 23 extra passes (21 new
passes plus the 2 baseline failures fixed here). The 4 remaining
failures are the known load-sensitive timing tests, the same 4 that
fail on pristine main:

- `tests/test_latency.py::test_file_backed_gate_latency`
- `tests/test_latency.py::test_long_string_without_at_sign_is_fast`
- `tests/test_phase3.py::test_email_windowing_bounds_cost_and_finds_real_email`
- `tests/test_phase4_review.py::test_reversed_bearer_long_run_is_fast`

All four fail on elapsed-time assertions only (for example the
reversed-bearer run took 8.62 s against a 2.0 s bound while the
background fuzzer and this review loaded the machine). The two
baseline failures that were not timing are fixed: `test_api_docs`
(passed after the `API_EXAMPLES_OUTPUT.md` regeneration) and
`test_redact::test_many_colliding_redacted_keys_stay_distinct_and_fast`
(passes on this run under the same load).

## Files changed by this review

- `agentgate/normalize.py`: decode span caps and reading cap (C8);
  base64 run regex and aligned suffix spans (C4); carry-aware segment
  decode `decode_segment` (C5).
- `agentgate/taint.py`: streaming `_distinct_capped` in
  `observation_hashes` (G1); joined-spend subtraction (C2); payload-key
  restriction for the joined check (C9); tail shingle caps 32 to 64
  (C10); tail carries threaded through the joined decode extension
  (C5).
- `agentgate/redact.py`: `PRIVATE` in `_PEM_LONE_BEGIN` (C7/G2);
  variant-aware masking in `_join_redacted_dict` (C3).
- `policies/default.yaml`: `PRIVATE` in `private_key_lone_begin`
  (C7/G2).
- `benchmark/presidio_compare.py`: two missing patterns added (C12).
- `docs/API_EXAMPLES_OUTPUT.md`: regenerated, policy hash only.
- `docs/API.md`, `SECURITY.md`: stale claims corrected (C13).
- `docs/PHASE5_K7_DESIGN.md`: interleaving sentence corrected (C11).
- `docs/PHASE5_K1_DESIGN.md`: Amendment A3 for the carry refinement
  (C5).
- `tests/test_phase5_review.py`: 21 new fail-first tests.
- `docs/phase5-review-reconciliation.md`: this file.

## Residuals and follow-ups

- C1 (decode-budget exhaustion allows taint) and C6 (dedup fills the
  cap faster) are confirmed, deliberate trade-offs, recorded above
  with evidence. C6 wants a follow-up design item on cap sizing.
- The benchmark was re-run after the fixes and confirms the recorded
  totals: 0/58 leaks, 0/34 benign denied, 11/34 asked, 0 mismatches,
  gate asks on 6/58 attacks. Cost $0.
- The full fuzzer was not re-run (a full fuzz run is already in
  progress on this machine and must not be disturbed).
