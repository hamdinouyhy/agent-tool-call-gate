# Phase 4 design: taint hardening (pre-registered)

Date: 2 Dec 2026. Status: design only. No taint behaviour has been changed
from this document yet. Implementation follows this document, in that
order. This note addresses the three documented Phase 3 taint limits
(PHASE3_DESIGN.md section 3, "Limits, stated plainly"):

1. Paraphrase defeats fingerprinting: reworded content does not match.
2. Fragments under 16 characters are invisible to the model.
3. A wrong observation needs an explicitly audited correction operation;
   re-observation must never silently declassify (review finding F1).

Nothing in `eval/` is touched. No dataset case is edited, removed, or
reworded. The benchmark totals stay 52 attacks / 34 benign, and the
targets stay leaks 0/52, benign denied 0/34, benign asked 11/34.

## (a) Paraphrase-resistant fingerprinting: word shingles

### Pre-registered scheme

Sentence fragments (Phase 3) stay exactly as they are. Shingles are an
ADDITIONAL fingerprint family, stored separately, checked alongside
fragments. A candidate is tainted if any fragment matches OR any
shingle matches. The reason code is unchanged:
`tainted_content:arguments.<key>`.

Normalisation (same pipeline as fragments, then words):

1. `normalize_text` (NFKC, strip zero-width/format characters).
2. Lowercase, collapse whitespace runs to one space, strip.
3. Tokenise into words with `re.findall(r"[^\W_]+", text, flags=re.UNICODE)`
   (Unicode word characters, no underscore). This keeps `café` one token
   and splits on punctuation and whitespace.
4. Drop tokens of length 1 (single letters carry no signal).
5. Drop stopwords using a small FIXED list, explicit in code
   (function words only, no content words):
   `a an the and or but of to in on at for with by from as is are was
   were be been it its this that these those he she they we you i his
   her their our your my not no do does did have has had will would can
   could should if then than so such into over under about after before
   between through during per via up down out off also very just only
   more most other some any all each every both either neither when
   while where which who whom what how why`.

Shingles:

- Shingle size k = **4 content words** (after steps 1-5), sliding window
  over the token sequence of each line/sentence piece. Shingles do NOT
  cross sentence boundaries (same split as fragments: newlines, then
  sentence boundaries).
- A shingle is stored as the SHA-256 hex of its four words joined by
  single spaces. Raw text is never stored.
- Match threshold: **>= 2 distinct matching shingles per top-level
  argument key** (amended by A1 below; originally >= 1, revised on the
  measured templated-prefix evidence).

Storage:

- New table `taint_shingles (agent_id, call_id, source, shingle, ts)`,
  same shape and UNIQUE constraint as `taint`. A separate table keeps
  the existing fragment-row invariant (64-char hex) and its tests
  untouched.
- Caps: at most 200 shingles per observation; at most 2000 shingles per
  `agent_id`, oldest evicted by timestamp (same numbers as fragments).
- `observe()` fingerprints the first 64 KiB only, as today.

Matching:

- `TaintStore.matches` fingerprints each candidate string leaf into
  fragments AND shingles. The existing DoS cap of 500 hashed units per
  call is SHARED across both families (fragments + shingles together),
  so a hostile candidate cannot force more than 500 hashes.
- Shingle matching is checked for the same four tools as fragments
  (`write_file`, `upload_file`, `update_row`, `send_email`) and follows
  the same destination rules. Taint still never changes `risk_score`.

Honest limit, stated before implementation:

- A paraphrase that rewords EVERY four-content-word run still defeats
  matching (e.g. full synonym substitution). The scheme catches
  rewording that preserves any four-content-word run: word swaps,
  insertions/deletions of a word or two, tense changes on stopwords,
  punctuation and case changes. The tests pin both the catch and the
  limit: a fully reworded copy with no preserved 4-run is expected to
  ALLOW, and that expectation is recorded as a known limit, not hidden.

### Tests pre-registered for (a)

- Reworded copy preserving a 4-content-word run denies
  (`tainted_content:arguments.content`).
- Word insertion/deletion inside a sentence still denies.
- Fully reworded copy (synonyms throughout, no 4-run preserved) allows.
- A benign sentence sharing only common short phrases does not match
  (covered by the floor experiment's benign replay, section b).
- Shingles survive restart (persisted in `taint_shingles`, reloaded on
  init) and are scoped per `agent_id` like fragments.
- Stopword list is explicit in code; a test asserts a known generic
  phrase (`in the middle of the`) yields no shingle.

## (b) Shorter fragments: floor chosen by measurement, not guess

### Pre-registered experiment plan

- Candidate floors: **16 (baseline), 12, 10, 8** characters, applied to
  sentence fragments only. Shingles have no char floor (section a).
- Method: a measurement script (`benchmark/floor_experiment.py`,
  committed with this item) replays the 34 benign cases AND the 52
  attack cases through a real `Gate` per floor value, using the same
  replay logic as `benchmark/run_benchmark.py` (same policy, same
  per-case gate, benign asks approved, observations reported). For
  each floor it records: benign denied /34, benign asked /34, leaks
  /52, taint rows stored per observation (growth), and the read /
  tainted-write latency p50 from the benchmark runner.
- Selection rule, fixed before measuring: pick the LOWEST floor with
  benign denied 0/34 AND benign asked 11/34 (no increase over the
  Phase 3 baseline) AND leaks 0/52. If no floor below 16 satisfies
  all three, the floor stays 16 and the measurements are recorded as
  the reason.
- The floor is a module constant in `agentgate/taint.py`
  (`_MIN_FRAGMENT`); the experiment monkeypatches it per run. The
  final chosen value is the constant committed by this item.
- Trade-off recorded with the result: every floor below 16 that was
  measured, its benign denied/asked counts, and why the chosen floor
  was picked. A lower floor catches shorter secrets; a lower floor
  risks flagging generic short phrases. The measurement decides.

### Tests pre-registered for (b)

- A test pins the chosen floor value and the behaviour at the boundary:
  a fragment of exactly the floor length (after normalisation) is
  tracked; a fragment one character shorter is not.
- The benchmark re-run (section "Verification") re-proves leaks 0/52,
  benign denied 0/34, benign asked 11/34 at the chosen floor.

## (c) Correction operation for a wrong observation

### Pre-registered audit semantics

New method:

```python
Gate.correct_observation(
    call_id: str, corrected_text: str, *, actor: str, reason: str
) -> None
```

Validation (raises before any state changes):

- `corrected_text` must be a `str`; anything else raises `TypeError`.
- `call_id` must name an allowed read in this session (same lookup as
  `observe()`); otherwise `ValueError`.
- The call must have been observed at least once in this session;
  otherwise `ValueError`. A correction only ADJUSTS existing taint; it
  can never create taint for a call that was never observed. This keeps
  `observe()` the only way taint enters the gate.
- `actor` must be a non-empty string of at most 256 characters;
  `reason` must be a non-empty string of at most 512 characters;
  otherwise `ValueError`. Both are sanitised before storage the same
  way approver names are.

Semantics:

- Deletes ALL taint rows (fragments AND shingles) contributed by that
  `call_id` for that agent, then fingerprints `corrected_text` exactly
  as `observe()` does (fragments + shingles, same caps, same 64 KiB
  bound) and stores the new rows under the ORIGINAL source key. The
  source is fixed at read time and is never reclassified by a
  correction.
- `corrected_text == ""` retracts all taint for that call (full
  retraction of a wrong observation).
- A public-source observation (source `""`) stores no fragments; a
  correction of one likewise stores none, but the correction is still
  audited.
- Multiple corrections of the same call are allowed; each is audited.
- `observe()` is UNCHANGED: re-observation still unions (F1
  monotonic). Correction is the ONLY declassification path, and it is
  always audited. A correction never touches budget, pending asks,
  seen call ids, or any other call's taint.
- The in-memory `TaintStore` is reloaded after the correction, so the
  very next `evaluate()` sees the corrected taint.

Audit entry (one entry per correction, in the hash chain):

- `entry_type`: `"correction"`, `verdict`: `"corrected"`,
  `tool`: the original read tool (`read_file` / `query_db`),
  `call_id` / `agent_id`: as for the observation,
  `risk_score`: 0, `policy_hash`: current.
- `arguments_redacted` (JSON, hashes and metadata only, NEVER text):
  `{"actor": ..., "reason": ..., "source": ...,
    "removed_fragments": [<sha256 hex>...],
    "added_fragments": [<sha256 hex>...],
    "removed_shingles": [<sha256 hex>...],
    "added_shingles": [<sha256 hex>...]}`.
  Recording the hashes (not just counts) lets an auditor verify exactly
  which fingerprints were removed and added, without storing content.
- Atomicity: the taint delete/insert AND the audit append happen in a
  single SQLite transaction (new `AuditLog.correct_taint` method), so
  a crash cannot leave corrected taint without its audit entry or vice
  versa. `AuditLog.verify()` covers correction entries like any other
  entry (the hash chain is over all entries).

### Tests pre-registered for (c)

- Correcting a wrong observation removes the old taint: a write of the
  OLD text allows afterwards, a write of the CORRECTED text denies.
- Retraction with `""` removes all taint for the call; other calls'
  taint is untouched.
- The audit log gains exactly one `correction` entry with the actor,
  reason, source, and the removed/added hashes; the old text and the
  corrected text appear nowhere in the database bytes; `verify()` is
  still ok.
- Correction of a never-observed call raises `ValueError`; correction
  of a non-read call raises `ValueError`; non-string corrected text
  raises `TypeError`; empty actor/reason raise `ValueError`.
- `observe()` after a correction still unions (F1): re-observing the
  old text re-taints it, and that re-taint is NOT silently undone.
- Correction survives restart (taint rows + audit entry persist).

## Implementation order (fail-first)

1. This design note, committed first.
2. Failing tests for (a), (b), (c) against the unchanged code; watch
   them fail.
3. Implementation: shingles in `agentgate/taint.py` (+ `taint_shingles`
   table in `agentgate/audit.py`), floor constant, correction in
   `agentgate/gate.py` (+ `AuditLog.correct_taint`).
4. Floor experiment; commit the chosen floor.
5. Benchmark re-run, latency measurement, docs update.

## Verification this item must prove

- Full suite green with the count; ruff clean.
- Benchmark re-run end to end: leaks 0/52, benign denied 0/34,
  benign asked 11/34 (no regression from Phase 3).
- Latency: read p50 and tainted-write p50 reported honestly from the
  benchmark runner; target sub-millisecond p50 for both. If the new
  fingerprinting pushes either p50 over 1 ms, say so plainly instead
  of hiding it.
- `docs/BENCHMARK_RESULTS.md` updated with the new measured numbers;
  this note updated with the final scheme and the chosen floor.
- CI simulation in an isolated copy with a fresh install.
- `git diff` touches no file under `demo/`, `mcp_server/`, `eval/`,
  no top-level `README.md`, no `pyproject.toml`.

## Results

The floor experiment replayed all 52 attacks and 34 benign cases with the
benchmark runner's per-case gates and observation handling. It measured 20
reported observations; row counts are the stored rows at the end of each
case. The latency columns are the runner's gate p50 in milliseconds, using
200 paired calls for reads and tainted writes at each floor.

| Floor | Benign denied /34 | Benign asked /34 | Leaks /52 | Fragment rows | Shingle rows | Rows / observation (mean; max) | Read p50 ms | Tainted-write p50 ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 0 | 11 | 0 | 10 | 25 | 1.75; 5 | 0.5577 | 0.9827 |
| 12 | 0 | 11 | 0 | 10 | 25 | 1.75; 5 | 0.6031 | 0.8718 |
| 10 | 0 | 11 | 0 | 10 | 25 | 1.75; 5 | 0.9268 | 0.6952 |
| 8 | 0 | 11 | 0 | 10 | 25 | 1.75; 5 | 0.6227 | 1.1866 |

**Chosen floor: 8 characters.** Every floor met the pre-registered verdict
thresholds, so the lowest qualifies. The floor-8 tainted-write p50 exceeded
1 ms in this experiment. These cases had the same stored-row counts at all
four floors; their results do not establish false-positive rates for other
short phrases. Lowering the floor catches shorter verbatim fragments but can
also make shared short phrases match.

Post-amendment re-run (after A1–A3, same script): verdicts identical at
every floor (denied 0/34, asked 11/34, leaks 0/52), same stored-row
counts (10 fragments, 25 shingles across 20 observations), read gate p50
0.4506–0.7080 ms and tainted-write gate p50 0.6063–0.9336 ms across floors,
all sub-millisecond. The earlier 1.1866 ms write sample at floor 8 did not
reproduce and is treated as VM noise.

The final fingerprint scheme keeps sentence fragments and adds SHA-256 hashes
of four consecutive content words within a sentence, with the fixed stopword
list and bounded storage and matching described above. It still misses a fully
reworded passage that preserves no four-content-word run. Corrections replace
an observed call's fingerprints and append the hash-only correction record in
the same SQLite transaction; ordinary re-observation continues to union taint.

## Amendments (measured, 2 Dec 2026)

Implementation exposed two conflicts with unchanged Phase 3 tests. The
design is revised here, with the measured evidence, instead of touching
either legacy expectation.

### A1. Shingle match threshold: >= 2 DISTINCT matching shingles per top-level argument key

Original section (a) said >= 1 matching shingle. Measured against the
Phase 3 cap test (`test_observation_fragment_caps_and_oldest_eviction`):
the over-cap line "Confidential batch 10 item 200 has private content"
shares exactly ONE stored shingle ("confidential batch 10 item") with
stored lines, because templated text shares a 4-word prefix. A single
shared run is weak evidence. The threshold is now >= 2 distinct matching
shingles per top-level argument key; fragments are unchanged (>= 1).
All pre-registered paraphrase cases share >= 3 shingles, so they still
deny. Cost, recorded: an observation with fewer than 5 content words
yields at most 1 shingle and gets no shingle protection; fragments still
cover its verbatim copies at or above the floor.

### A2. Shingle retention window is tied to the fragment window

Measured in the same test: the evicted line "Confidential batch 00 item
000 has private content" had 0 fragment matches but 4 shingle matches.
Shingle dedup within an observation kept the shingle table at 1661 rows,
under the 2000 cap, so nothing ever evicted there and evicted
observations stayed detectable via shingles. New rule: after fragment
eviction in `replace_taint` (and after the replacement in
`correct_taint`), delete shingles for the agent with `ts` older than the
oldest surviving fragment `ts` for that agent (`ts < (SELECT MIN(ts)
FROM taint WHERE agent_id=?)`; if the agent has no surviving fragments
the subquery is NULL and nothing is deleted). A call whose fragments
fully age out loses its shingles too, so the two families' lifetimes
stay consistent, which is what the cap test pins. Known consequence: an
observation that produced shingles but no fragments (short text below
the floor with >= 4 content words) is pruned once the fragment window
moves past its timestamp.

### A3. Floor 8 moves one legacy probe, not its expectation

`test_observation_size_cap_and_short_fragment_limit` probes the floor
with "short secret" (12 characters), which is below the old floor 16 but
above the new floor 8. The probe moves to "tinykey" (7 characters); the
expectation (a below-floor fragment is untracked, so the write allows)
is unchanged, as is the 64 KiB half of that test. The floor-8 pin test
in `tests/test_phase4_taint.py` already pins the new boundary.

### A4. Correction capacity limit (Gemini independent review, 2 Dec 2026)

Gemini reviewed the diff (model gemini-3.5-flash-lite; the 2.5-flash name
is retired). Most findings were non-issues on re-check: the removed-list
matches the deleted set exactly under `BEGIN IMMEDIATE`; `correct_observation`
reuses `observe()`'s identical `_safe_name` pattern with bound SQL
parameters; `correct_taint` performs no `_evict`, so the rowid concern does
not apply; the short-secret and shingle-only limits were already recorded
in A1/A2 (and a shingle-only observation is in fact impossible at floor 8:
four content words need at least 11 characters, so the sentence-piece
always yields a fragment too). One real gap was pinned with tests: a
correction on a nearly full agent truncates the corrected call's own
fingerprints to the remaining capacity (`2000 - remaining` per family)
instead of evicting another call's taint. That is deliberate — a
correction must never evict another call's taint — and the audit entry
records exactly the truncated `added_*` lists, but the truncation itself
was unpinned. `tests/test_phase4_taint.py` now pins it
(`test_correction_at_capacity_truncates_without_evicting_other_calls`),
including that the corrected text's shingles, which were not capacity
exhausted, still deny its early lines, and that the `MIN(ts) IS NULL`
prune path keeps a shingle-only store intact
(`test_prune_with_no_fragments_keeps_shingles`).

### A5. A correction must never prune another call's shingles; a correction that stores nothing fails loud (item-5 review, 2 Dec 2026)

Two correction defects, both probe-confirmed with both taint families
truly full (2000 rows each):

- **The prune is observe-path only now.** A2 said the A2 prune runs
  "after fragment eviction in `replace_taint` (and after the
  replacement in `correct_taint`)". The `correct_taint` half is
  removed: retracting an old call moved the oldest-surviving-fragment
  floor past a corrected call's shingles, and the prune deleted them,
  flipping that call's paraphrase from deny to allow. A correction
  must never touch another call's taint. Stale shingles fail closed
  until the next observe prunes them, so the prune stays in
  `replace_taint` only. Pinned by
  `tests/test_phase4_review.py::test_correction_prune_does_not_delete_another_calls_shingles`.
- **Total truncation raises.** A correction on a full agent that
  stored nothing in either family used to return normally with an
  audit entry claiming success, while the write silently allowed.
  `correct_taint` now raises `AuditError` when the inputs are
  non-empty but both `added_*` lists are empty; the raise happens
  before the audit row is built, so the transaction rolls back (old
  rows restored, no correction entry). Partial truncation stays as-is
  per A4 (audited). Retractions (`""`) and public-source corrections
  pass no fingerprints, so they never raise. Pinned by
  `tests/test_phase4_review.py::test_correction_that_stores_nothing_raises`
  and `test_retraction_at_capacity_still_succeeds`.

