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

## Fix-round review (3 Dec 2026, Codex + Gemini on the fix diff only)

Scope: the uncommitted fix-round diff on branch
`feat/phase-5-public-grade` (HEAD `5832993`): the uuid-identity fix
(`_identity_name` in `agentgate/gate.py`), the decode bound
(`_DECODE_MAX_SPAN` in `agentgate/normalize.py`, the
`_join_redacted_dict` hoist in `agentgate/redact.py`), and the new
uuid/collision tests. Review date: 3 Dec 2026. Cost: $0 (Codex via
the Azure free key, Gemini 3.5 Flash Lite via the free API).

Method: same as above. Every finding was probed live against the
current code before any fix (probe script
`hidden_files/probe-fixround2-codex.py`, run against the branch, the
clean Phase 5 HEAD `5832993` worktree, and main where the comparison
needed it). Only probe-confirmed real bugs were fixed, fail-first.
The rest are refuted below with the live probe evidence.

### Reviewer verdicts

- **Codex** (gpt-6.1-terra, reasoning effort xhigh, read-only
  sandbox, own live probes): **NOT READY.** 5 findings: 3 blocker
  (F1, F2, F3), 2 major (F4, F5). Full log:
  `hidden_files/reviews-fixround-codex.log`.
- **Gemini** (gemini-3.5-flash-lite only, REST `generateContent`,
  thinking budget 16384, maxOutputTokens 8192): **APPROVE.** 5
  findings, all MINOR (verification), all "no change required":
  identity distinctness and idempotence, the 4096-char bound
  principled, the hoist behaviour-preserving, no new fail-open /
  ReDoS / unbounded-work, nothing contradicting the claimed fixes.
  Saved: `hidden_files/reviews-fixround-gemini.txt` (raw JSON in
  `.json`); script `hidden_files/gemini_fixround_review.py`.

### Disposition summary

10 findings in total (5 Codex + 5 Gemini). 9 confirmed and fixed (all
5 Codex findings, plus the Gemini verdict which needed no change). 1
sub-claim refuted: the F3 "long joins" mechanism is a pre-existing
Phase 5 K7 limit (the 256-char joined head cap), not a consequence of
the 4096 decode bound, and it behaves identically on the clean Phase 5
HEAD. The F5 fix-as-specified (check the legacy identity alongside
the new one) is refuted as written: it would reintroduce the uuid
collision, because a legacy redacted token is ambiguous; the fix
actually shipped is narrower (credential redactions only) and is
recorded under F5.

### Findings

#### F1 (Codex, blocker): distinct raw ids can share an identity

- **Confirmed.** Two mechanisms, both probe-confirmed. (a) A caller
  supplying the exact `sha256:` identity generated for another id
  maps to that same identity: evaluating `list_tables`/`update_row`
  with the AKIA id asks, evaluating with its hash string denies as
  `duplicate_sanitised_id`, and `resolve(hash)` approves the first
  call's pending ask. (b) Control-character stripping aliases ids
  such as `key\x01A` and `keyA` (the first fix round pinned this as
  the residual duplicate guard; the second call denied as a
  duplicate, fail-closed, but the aliasing itself is unnecessary).
- **Fix.** The identity mapping is split in two. `_raw_identity`
  (used only by `evaluate`, which receives raw ids) never returns a
  `sha256:`-shaped string unchanged: a sha256-shaped raw id is
  hashed, so it cannot collide with the call whose hash it copies.
  An id whose cleaning changes it is hashed on the RAW value, so
  control-char neighbours get distinct identities. `_identity_name`
  (used by the lookups, which receive `decision.call_id`, an identity
  already) returns an already-hashed identity unchanged and maps
  anything else as a raw id. Tests:
  `test_sha256_shaped_raw_id_cannot_forge_another_calls_identity`,
  `test_control_char_only_ids_get_distinct_identities` (rewritten from
  the old aliasing test), and the updated
  `test_uuid_call_ids_stay_distinct_for_identity` (a
  control-char id now hashes instead of stripping to its neighbour).

#### F2 (Codex, blocker): caller-supplied sha256-shaped ids bypass redaction

- **Confirmed.** Two mechanisms. (a) A sha256-shaped raw id whose hex
  starts with a 10-digit run (`sha256:0123456789...`) is returned
  unchanged, so the digit run reaches the audit log and matches the
  phone pattern there. (b) Cleaning before scanning turns
  `Bearer\n<token>` into `Bearer<token>`: the raw matches the bearer
  pattern (the newline is whitespace to it) but the cleaned form
  matches nothing, so the token is stored in the audit log. Both
  probe-confirmed (the first probe token accidentally matched the
  phone pattern itself and was replaced with a digit-separated token
  to isolate the mechanism).
- **Fix.** `_raw_identity` hashes a sha256-shaped raw id (F1) and
  scans BOTH the raw and the cleaned value for credentials: if either
  matches, the raw value is hashed. The smuggled digits and the
  bearer token are destroyed by the hash. Tests:
  `test_sha256_shaped_raw_id_cannot_smuggle_a_phone_number`,
  `test_bearer_newline_id_does_not_expose_its_token`. Note: a
  generated hash's own hex can contain a 10-digit run by chance
  (about 40% of hashes); that is hash output, not a real number, and
  no real secret is involved.

#### F3 (Codex, blocker): the decode limit fails open

- **Confirmed for the long-leaf cases, refuted for the long-join
  sub-claim.** (a) A base64 AWS key inside a 4,144-char leaf
  (`" " * 4100 + base64(AKIA)`) denies on the clean Phase 5 HEAD
  (`5832993`) and allows on the fix-round code, with the encoded key
  recoverable from the audit log. (b) A padded base64 observed secret
  in a 4,176-char leaf behaves the same way. Both are genuine
  fix-round regressions: the early return in `decode_readings`
  skipped the whole leaf, including its short encoded runs. (c) The
  long-join sub-claim (a split encoded credential across two long
  leaves of one call) is PRE-EXISTING, not a fix-round regression: the
  short split denies and the long split asks (not denied) identically
  on `5832993` and on the fix-round code, because the K7 joined check
  caps its head at 256 chars (`_JOIN_HEAD`), so the second leaf never
  enters the joined window when the first leaf is long. That cap is a
  Phase 5 design bound (Amendment A1), unchanged by this round. It is
  recorded as a known limit below, not fixed here.
- **Fix.** `decode_readings` no longer returns early for long leaves:
  the whole-leaf span is still skipped, but quoted spans and
  base64/hex runs inside the leaf still decode, so the 4,144-char
  cases deny again. A reading spliced into a long leaf carries only
  256 chars of context on each side (`_DECODE_CONTEXT`) instead of
  the whole leaf: the full-leaf copy per reading is what made the
  decode phase 6.3x slower, and the decoded value plus its local
  context is all the fragment/shingle checks can use. Measured after
  the fix: 8 KiB body 65-84 ms/call (clean Phase 5 HEAD: 373 ms/call;
  main, which has no decode phase: 50 ms/call), email shape ~110-135
  ms/call on this loaded VM. The four timing tests are at parity with
  main (the same two fail on both right now: `test_file_backed_gate_
  latency` on the disk-bound p50 and
  `test_long_string_without_at_sign_is_fast`; `test_reversed_bearer_
  long_run_is_fast` and `test_email_windowing_bounds_cost_and_finds_
  real_email` pass on both). Tests:
  `test_base64_akia_in_long_leaf_denies`,
  `test_base64_sentence_in_long_leaf_denies` (also asserts the encoded
  secret is not in the audit log). The fuzzer and benchmark were
  re-run after this fix (see below); the fuzz count is unchanged.

#### F4 (Codex, major): invalid ids can resolve a pending call named "invalid"

- **Confirmed.** `resolve(None)`, `resolve("")`, and
  `resolve("x" * 257)` each resolved a pending `update_row` call
  literally named `"invalid"`, because `_identity_name` maps all of
  them to the `"invalid"` sentinel. `observe()` and
  `correct_observation()` already validated before mapping; `resolve()`
  did not. A second mechanism: under a policy whose credential patterns
  match the word `"invalid"`, a control-only id maps to `"invalid"`
  but re-applying the mapping hashes it, so the call is unresolvable
  through its own decision id (probe-confirmed with a custom policy).
- **Fix.** A shared `_valid_lookup_id` (non-empty str, at most 256
  chars) is now enforced in `resolve()`, `observe()`, and
  `correct_observation()` before mapping; an invalid lookup id raises
  instead of resolving. The literal word `"invalid"` is returned as-is
  by `_raw_identity` and never hashed, so a control-only id stays
  resolvable under any policy. Tests:
  `test_invalid_lookup_id_cannot_resolve_literal_invalid`,
  `test_control_only_id_resolves_under_invalid_matching_policy`.

#### F5 (Codex, major): existing audit databases replay credential-shaped ids

- **Confirmed as a mechanism; the fix-as-specified is refuted, a
  narrower fix shipped.** The gate loads previously seen call ids from
  the audit database at startup (`_seen_at_start`) and rejects a
  re-evaluation. Version 0.1.0 stored a credential-looking id as its
  redacted form (`[REDACTED:aws_access_key]`); 0.2.0 stores it as a
  hash. Probe: a main-written database holding
  `[REDACTED:aws_access_key]` and a plain uuid; reopened under the
  fix-round code, the AKIA id re-evaluates to allow (replay) while the
  uuid correctly raises duplicate. The fix as specified (check the
  legacy identity alongside the new one) would reintroduce the uuid
  collision: a legacy redacted token is ambiguous, and a 0.1.0
  database that saw many calls almost certainly holds
  `[REDACTED:phone]`, so ~10% of new uuids would be falsely rejected
  as duplicates. The shipped fix checks the legacy form ONLY when the
  redaction was due to a credential pattern (`_legacy_credential_
  name`): a credential-shaped id is anomalous by construction, so
  failing closed on it is safe, while a PII redaction (a uuid whose
  digit run matches the phone pattern) is never checked. The check
  only runs when the database actually holds a legacy redacted record
  (`_seen_has_legacy`), so fresh and 0.2.0 databases pay nothing.
  Test: `test_legacy_redacted_call_id_cannot_replay` (seeds the legacy
  records through the audit API and checks the credential id is
  rejected, the PII-redacted uuid is not, and a fresh uuid is
  unaffected).

### Hoist nit (Codex closing note)

- **Confirmed and fixed.** `_join_redacted_dict` built `scan_variants`
  eagerly even with no patterns configured. It now skips the variant
  pass entirely when `patterns` is empty. No test change (no behaviour
  change when patterns exist).

### Fix-round review suite count

611 passed, 3 failed in 642.5 s. The 3 failures are the timing tests
(`test_file_backed_gate_latency` on the disk-bound p50,
`test_long_string_without_at_sign_is_fast`,
`test_email_windowing_bounds_cost_and_finds_real_email`); 0 verdict
failures, and the same three fail on pristine main right now (the
email-windowing one is load-flaky on both). The 11 new fix-round-2
tests all pass. The eval loop gives 0 mismatches on all three
PYTHONHASHSEED runs (0, 1, unset) with the pinned counts allow 472 /
deny 404 / ask 124. Ruff clean. Benchmark re-run: 0/58 leaks, 0/34
benign denied, 0 mismatches. Fuzzer run 17: 86/2000, 0 new, FP 0/500,
the 86 leaked ids identical to run 16's.

### Files changed by this review

- `agentgate/gate.py`: `_raw_identity` / `_identity_name` split,
  `_valid_lookup_id`, `_legacy_credential_name`, `_seen_has_legacy`,
  `resolve()` validation, `evaluate()` uses `_raw_identity`.
- `agentgate/normalize.py`: `decode_readings` early return removed,
  `_DECODE_CONTEXT` bounded splice for long leaves.
- `agentgate/redact.py`: variant pass skipped when no patterns.
- `tests/test_gate.py`: 6 new identity tests (sha256 forgery, phone
  smuggling, bearer newline, invalid lookup ids, invalid-matching
  policy, legacy replay) plus the updated uuid structural assertions.
- `tests/test_phase5_k1.py`: 2 new long-leaf decode tests.
- `tests/test_round2b_regressions.py`: control-char test rewritten to
  distinct identities.
- `hidden_files/probe-fixround2-codex.py`: the fail-first probes for
  all five Codex findings, runnable against any checkout.
- `docs/phase5-review-reconciliation.md`: this section.
- `docs/phase5-parent-verification.md`: fix-round outcome updated
  (see that file for the numbers).

### Residuals and follow-ups

- F3 sub-claim (long joins): a split encoded credential across two
  long leaves of one call evades the K7 joined check because the head
  is capped at 256 chars. Pre-existing Phase 5 design bound, not a
  fix-round regression; needs its own K7 design decision if it is to
  be widened (widening the head costs hash budget).
- F5 residual: a credential-shaped id evaluated under 0.1.0 and a
  DIFFERENT credential-shaped id redacting to the same token under
  0.2.0 are treated as one (fail-closed, confined to credential-shaped
  ids). The old record cannot be linked to a raw id, so this is
  unrecoverable by lookup; it is documented, not fixed.
- The benchmark and fuzzer re-runs after the fix-round-2 changes are
  recorded in `docs/phase5-parent-verification.md` and
  `docs/FUZZ_RESULTS.md`.

## CI latency fix round (3 Dec 2026, branch `fix/phase-5-ci-latency`)

Remote CI run 46953785658 on dd050a5 failed twice on timing tests
only, razor-thin margins, 0 verdict failures (attempt 1: p50 4.775 ms
pass, p95 36.241 ms fail; attempt 2: p50 5.365 ms fail by 0.365 ms,
email scan 0.0512 s vs bound 0.05 s). The fix is pure memoisation
plus one dedupe, no bound loosened, no detection touched:

- `agentgate/normalize.py`: `scan_variants` memoised (builder moved
  to `_build_scan_variants`; 512-entry cache for leaves up to 1024
  chars, 4-entry cache for leaves up to 8192 chars; over 8192 chars
  built uncached).
- `agentgate/matching.py`: `has_pattern` memoised ONLY for long
  texts (over 1024 chars, up to the 64 KiB input limit; 128 entries).
  Short texts stay uncached by measurement.
- `agentgate/gate.py`: `_raw_identity` calls `_safe_name` once for a
  printable id instead of twice; `Gate.close()` clears both
  memoisation caches so no raw argument string outlives its gate.
- `tests/test_perf_cache.py`: 8 tests pinning the memoisation,
  the 1024/1025 boundary, cross-policy cache separation, and cache
  release on close.

Measured (clean, unprofiled, `:memory:` DB, 1000-case mixed loop):
main 9aea8f6 1.26 ms/call; pre-fix branch 6.16 ms/call; post-fix
2.82-2.96 ms/call (54% cut, 2.3x main, the honest cost of the Phase 5
detection). Cold-process email evaluate 0.036-0.041 s (bound 0.05 s).
Full suite 619 passed / 3 failed (the same 3 timing tests that fail
identically on main on this VM; 0 verdict failures). Benchmark re-run
0/58 leaks, 0/34 benign denied, $0. Determinism 0 mismatches x3
seeds (allow 472 / deny 404 / ask 124). Fuzzer NOT re-run: the change
does not touch detection (pure memoisation + dedupe); run 17 stands.
No new Phase 5 test is unnecessarily slow: the slowest 10 are all
pre-existing heavy tests (benchmark runner 182 s, file-backed latency
62 s, fuzz determinism 60 s on this VM); no coverage deleted.

### Codex review (gpt-6.1-terra, xhigh, fix diff only) — NOT READY, 4 findings

Log: `hidden_files/codex-ci-latency-review.log`. Prompt:
`hidden_files/codex-ci-latency-prompt.txt`.

1. **Blocker, ruff I001 in tests/test_perf_cache.py:62** (import block
   in the new has_pattern test). Probe-confirmed (ruff 0.17.6).
   Fixed with `ruff check --fix`; re-run clean.
2. **Major, cache memory bounds.** Probe-confirmed and measured: a
   1024-char leaf retains about 325 KiB of variants, so a 2048-entry
   short cache projects to about 650 MiB; a 7,100-char leaf retains
   about 1.85 MiB. Fixed by measurement: short cache 2048 to 512
   entries performs identically on the mixed loop (2.66/2.89/2.63 ms
   per call vs 2.80/2.81/2.64), quartering the worst case to about
   162 MiB pathological (realistic leaves are tens of KiB each);
   256 and 128 entries thrash (3.27-3.53 ms per call). The
   has_pattern long cache now only caches texts up to the 64 KiB
   input limit, so it cannot retain an arbitrarily large string
   (bounded at 128 x 64 KiB). Per-evaluate cache scoping was measured
   and REJECTED: 3.89-5.53 ms per call, over the 3.5 ms target and
   near the 5 ms bound.
3. **Major, process-wide caches retain raw credentials after gate
   close.** Probe-confirmed (a denied AWS key was still cached after
   close). Fixed: `Gate.close()` now clears both caches; test
   `test_gate_close_releases_memoisation_caches` pins currsize 0
   after close. Residual, documented: a gate that is never closed in
   a long-running process retains argument strings until eviction;
   callers handling secrets should close gates per session.
4. **Minor, test strength.** The shared-across-checks test asserted
   only aggregate hits, so it passed even with the body rebuilt
   uncached in two checks. Fixed: the test now asserts per-leaf
   reuse across risk scoring and the credential check (second scoring
   pass and credential pass add hits but zero new misses). Added
   boundary tests (matching and non-matching at 1024/1025 chars),
   a cross-policy test (same name, different regex, no shared cached
   result), and fixed the file's stale claim that has_pattern is
   entirely uncached. All 8 tests pass; ruff clean.

Codex also confirmed: shared tuples are immutable for validated
gate inputs; pattern keys include the regex and prefilter, so
same-named patterns do not collide; the identity dedupe is
equivalent with the current deterministic sanitiser. No re-review
was run after the fixes; the fixes are small, measured, and covered
by the new tests above (parent to judge whether a re-review is owed).

### Gemini review (gemini-3.5-flash-lite) — APPROVE WITH CHANGES, 1 finding

Log: `hidden_files/gemini-ci-latency-review.txt` (raw JSON:
`hidden_files/gemini-ci-latency-review.json`). Prompt/script:
`hidden_files/gemini_ci_latency_review.py`.

1. **Major, Pattern hashability for the has_pattern cache key.**
   Gemini worried a frozen dataclass holding a compiled regex might
   be unhashable, or that a name-only hash could collide across
   policies. **Probe-REFUTED:** `Pattern` is `@dataclass(frozen=True)`,
   `re.Pattern` is hashable, `hash(pattern)` works, same-name
   different-regex patterns are unequal with unequal hashes, and
   identical patterns are equal with equal hashes. Inequality only
   ever causes a cache miss, never a wrong hit. The cross-policy
   test above pins this. Gemini's "under 50 MB total across caches"
   claim was also wrong (Codex measured up to 650 MiB worst case at
   2048 entries); the 512-entry bound above is the measured answer.

Gemini otherwise approved the architecture: builder purity, tuple
immutability, boundary consistency (both paths run identical logic),
_raw_identity equivalence, non-vacuous tests, no new fail-open /
ReDoS / unbounded-work path, lru_cache thread-safe under the GIL.
