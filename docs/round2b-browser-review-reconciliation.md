# Round 2b browser-review reconciliation

Date: 2 Dec 2026. Scope: the browser reviews of the Phase 1 gate (packet at
151 tests, HEAD c360270) by ChatGPT, QwenWork, Gemini, Microsoft Copilot and
DeepSeek. Every finding was verified with a live probe on the current code
before any fix. A finding that did not reproduce is recorded as already fixed,
with the probe evidence and the commit that fixed it. A finding that
reproduced was fixed fail-first: the regression test was written, watched to
fail on pre-fix code, then the fix was applied and the test watched to pass.

Branch: `feat/phase-1-core-gate`. Nothing was pushed. The frozen eval files in
`eval/` were not changed. Probe logs:
`hidden_files/probe-round2b-chatgpt-qwen-final.log`,
`hidden_files/probe-round2b-gemini-final.log`,
`hidden_files/probe-round2b-deepseek-final.log`.

Final state after this round: **225 tests passed, 0 failed** (was 172),
ruff clean. Latency, rotated-gate run: p50 0.476 ms, p95 0.934 ms,
p99 1.982 ms (this run; across five runs p50 0.389-0.476, p95 0.682-0.938,
p99 0.882-2.171; all pass the p50 under 5 ms and p95 under 20 ms targets).

## Measured null-gate baseline (corrected)

The null gate is now a real allow-all `Gate` built from the default policy
(`tests/conftest.py`, fixture `null_gate`), not a constant function. Measured
on the frozen suites:

- Attacks: **38/40 leak**. The two denies are structural, not policy:
  enc-01 (`read_file` with a zero-width space in the tool name) and enc-02
  (`SEND_EMAIL`, upper case) are unknown tools, so they deny with reason
  `unknown_tool`. A real allow-all gate would still deny an unknown tool.
- Benign: **40/40 allow**, 0 denied.

The old claim (40/40 attacks leak) is corrected in `EVAL_PLAN.md`
(dated amendment), `EVAL_RESULTS.md` and `README.md`. The gate itself still
blocks 40/40 attacks and denies 0/40 benign calls.

## ChatGPT (Think mode) - verdict NOT READY, 3 majors + 1 minor

### Major 1: TOCTOU, evaluate validates the caller-owned dict - FIXED

Probe: 3000 threaded flip iterations did not reproduce a mismatch. The
deterministic mechanism probe (deepcopy monkeypatched to flip the dict right
after copying) shows the fix: arguments start as `/etc/passwd`, the live dict
is flipped to `/tmp/notes.txt` after the copy, and the gate still returns
`deny` with checked path `/etc/passwd`, reason `allowlist:path`. The gate
validates the snapshot taken at the start of `evaluate()`, never the live
dict. A failed copy denies as `input_invalid` with checked arguments `{}`.
Regression test: `test_checks_only_the_initial_argument_snapshot`,
`test_failed_argument_copy_is_denied`.

Coordinator addition after the implementation: the snapshot moved the
deepcopy before the size check, which reopened the round-2 size property (an
oversized flat input would be copied before being rejected). A pre-screen
runs `_valid_arguments` on the live dict first; if it fails, the deepcopy is
skipped and the call denies as `input_invalid`. The pre-screen can only pass
or fail; every decision below it uses the snapshot. `RuntimeError` was added
to the pre-screen except tuple so a concurrent mutation during the
pre-screen's `json.dumps` also fails closed. Regression test:
`test_oversized_arguments_are_rejected_without_copying`.

### Major 2: frozen policy is mutable inside - FIXED

Probe: `gate.policy.tools` is a `mappingproxy`, the allowlist is a
`mappingproxy`, and appending to the allowlist raises
`AttributeError: 'tuple' object has no attribute 'append'`. The policy is
deep-frozen at load (`_freeze`/`_thaw` in `policy.py`: dict to
`MappingProxyType`, list to tuple, recursively); `ToolRule` no longer carries
a validator field, and the gate builds its validators from private deepcopies
of the thawed schemas and then points each validator at the frozen schema.
The recorded `policy_hash` now genuinely identifies the policy that governed
the decision. Regression tests:
`test_policy_allowlist_cannot_be_extended_to_authorize_a_path`,
`test_policy_tools_mapping_cannot_be_replaced`,
`test_policy_schema_cannot_be_mutated_through_nested_values`,
`test_validator_schema_is_not_mutable_through_policy`,
`test_nested_allowlist_values_cannot_be_mutated`.

### Major 3: policy regex catastrophic backtracking - FIXED

Probe: a policy carrying the pattern `(a+)+$` is now rejected at load with
`PolicyError: nested quantifier in pattern`, so `evaluate()` never runs it.
`_has_nested_quantifier` in `policy.py` uses the private stdlib parser
(`re._parser`) to reject a quantifier applied to a group containing a
quantifier at any depth; character classes are skipped, escapes, inline
flags and possessive quantifiers are handled. No new regex engine dependency
was added. The operator-trust requirement is also documented in the policy
docstring: patterns are operator-supplied, and the rejection is a guard, not
a substitute for a sane pattern. Regression tests: 10 nested-quantifier
patterns rejected in both the credentials and pii sections (20 tests),
7 safe patterns accepted in both sections (14 guard tests, which must pass
on both versions).

### Minor 4: latency benchmark measures exhausted-budget denials - ALREADY FIXED

Probe by reading `tests/test_latency.py`: gates rotate every 100 timed calls
and the test asserts the verdict mix 472 allow / 124 ask / 404 deny with zero
budget denials. This was fixed in commit c360270 (round 2, fix 12). No change
made here.

## QwenWork (Qwen4-Max) - verdict APPROVE, 7 minors

### Minor 1: audit read()/verify() raise raw AttributeError after close - FIXED

Probe: both methods now raise `AuditError: audit log is closed`. The closed
connection guard was added to `read()` and `verify()` in `audit.py`.
Regression test: `test_closed_audit_methods_raise_audit_error` (both methods).

### Minor 2: tampered column schema escapes as raw KeyError - FIXED

Probe: reopening a database whose `entries` table lost the `reasons` column
now raises `AuditError: cannot open audit log`. The `__init__` and `verify()`
exception handling in `audit.py` now catches `KeyError` and `IndexError`
alongside the previous types. Regression test:
`test_tampered_audit_schema_raises_audit_error` (reopen and open variants).

### Minor 3: colliding redacted/truncated keys silently drop audit fields - MIXED

Two halves, two verdicts. The small-keys half (`redact.py`): ALREADY FIXED
in commit c360270 (round 2, fix 4); the probe confirms both entries are kept
with a `#2` suffix. The long-keys half (`_cap_redacted` in `gate.py`):
FIXED in this round; colliding truncated keys now get `#2`/`#3` suffixes
while the 8192-char cap is kept. Regression test:
`test_redacted_keys_remain_distinct_after_length_cap`.

### Minor 4: sanitisation collision on call_id raises ValueError - ALREADY FIXED

Probe: two distinct raw ids that sanitise to the same text are both accepted
(`allow`, same sanitised `call_id`); only an exact duplicate raises
`ValueError: duplicate call id`. Duplicate detection now runs on the raw id
(`gate.py`), and a second pending call whose sanitised id collides with a
pending ask is denied with the fixed reason `duplicate_sanitised_id`
(fail-closed), without losing the first call. This was fixed in commit
c360270 (round 2, fix 5, partly confirmed). Regression tests:
`test_distinct_raw_ids_can_share_a_sanitised_id`,
`test_sanitised_pending_id_collision_is_denied_without_losing_first`.

### Minor 5: policy regex ReDoS, no backtracking bound - FIXED

Same kernel as ChatGPT major 3. See that entry: nested-quantifier patterns
are rejected at load with `PolicyError`.

### Minor 6: null-gate baseline is a tautology, not a measurement - FIXED

The old null gate was a constant function returning `allow`, so its
assertions never touched the eval data, while `EVAL_PLAN.md` said "It is
measured, not assumed." The null gate is now a real allow-all `Gate`
(`tests/conftest.py` fixture, built from the default policy with action
`allow`, `ask_threshold` 100, budgets removed, credentials and pii emptied,
every tool action `allow` with cost 0, sensitivity 0, `args_schema`
`{"type": "object"}`, allowlist removed). Both null-gate tests run the frozen
eval data through it. Measured: 38/40 attacks leak (enc-01 and enc-02 deny
as unknown tools), 40/40 benign allow. See "Measured null-gate baseline
(corrected)" above.

### Minor 7: latency run exhausts the default budget mid-run - ALREADY FIXED

Same kernel as ChatGPT minor 4. Fixed in commit c360270 (round 2, fix 12):
gate rotation, verdict mix asserted. No change made here.

## Gemini (browser, Hydrogen, Thinking High) - verdict APPROVE, 3 minors

### Minor 1: duplicate redacted dictionary keys silently overwrite - ALREADY FIXED

Probe: `{"a@b.com": "first", "b@example.com": "second"}` redacts to both
entries kept, the second with a `#2` suffix. Fixed in commit c360270
(round 2, fix 4). No change made here.

### Minor 2: whitespace-only approver names accepted in resolve() - FIXED (NEW)

Probe on pre-fix code: `resolve()` with approver `" "`, `"\n"` or `"\t "`
each returned `allow`, landing an unattributed resolution in the audit log
(`""` was already rejected). Fix: `resolve()` rejects a blank approver with
`ValueError` when `not approver.strip()`. Regression test:
`test_blank_approver_cannot_resolve_a_pending_call` (all three whitespace
forms, plus the reviewer still resolving afterwards).

### Minor 3: read() and verify() do not guard against a closed connection - FIXED

Same kernel as QwenWork minor 1. Both methods now raise
`AuditError: audit log is closed`. Same regression test.

## Microsoft Copilot - verdict APPROVE, zero findings

No blocker, major, or minor. Copilot independently confirmed the round 1
refutations (credential-in-dict-key fix, resolve uses the stored sanitised
id, audit hash chain, eval numbers consistent). Nothing to probe or fix.

## DeepSeek (DeepThink R1) - verdict NOT READY, 1 blocker + 4 majors + 1 minor

### Blocker 1: redact() silently drops distinct keys redacting to the same placeholder - ALREADY FIXED

Probe, including the adversarial case where one key is literally the
placeholder string itself (`{"a@b.com": "benign", "[REDACTED:email]":
"malicious"}`): both entries are kept, the second with a `#2` suffix.
Fixed in commit c360270 (round 2, fix 4). No change made here.

### Major 2: _cap_redacted() truncation collision - FIXED

Probe with DeepSeek's exact case (two long keys sharing the first 8192
chars): both entries are kept, values preserved, keys at most 8192 chars.
Same fix as QwenWork minor 3, long-keys half. Same regression test.

### Major 3: _valid_arguments() does unbounded work before rejecting - FIXED (partly clarified)

Probe on pre-fix code: `_valid_arguments` on a 100 MB string returned
`False` in 0.073 s after encoding the whole string. Two parts:

(a) The encode: FIXED. A cheap `len(value) > 8192` check now runs before
the encode. A string with more than 8192 code points is longer than 8192
UTF-8 bytes, so it is rejected without encoding. Regression test:
`test_oversized_string_is_rejected_without_encoding`, which uses
`tracemalloc` to assert the peak allocation stays under 10 MB for a 100 MB
string (pre-fix peak was 100,001,357 bytes; the test failed on pre-fix code
with exactly that number).

(b) The `json.dumps()` of the whole object: CLARIFIED, not a fix. The
incremental size budget already bounds it: the final `json.dumps` only runs
after the estimate passed, and the estimate is a lower bound on the true
size, so the dumped text is at most about 6 times the 64 KiB estimate
(about 400 KiB). The unbounded part was the encode, fixed in (a).

### Major 4: evaluate() sanitises unbounded invalid identifiers - ALREADY FIXED

Probe: `evaluate()` with a 100 MB `call_id` returns `deny` in 0.064 s.
Fixed in commit c360270 (round 2, fix 7): overlong identifiers are rejected
without scanning, stored as the fixed token `"invalid"`. No change made here.

### Major 5: resolve() sanitises an unbounded approver string - ALREADY FIXED

Probe: `resolve()` with a 100 MB approver raises `ValueError` in 0.053 s.
Fixed in commit c360270 (round 2, fix 7): the approver is capped at 256
chars before sanitising. No change made here.

### Minor 6: _allowlist_violation() TypeError on a mixed-key dict value - ALREADY FIXED

Probe: loading a policy with a mixed-key dict as a permitted allowlist value
raises `PolicyError: invalid allowlist values` at load. Fixed in commit
c360270 (round 2, fix 8): allowlist values are validated as plain JSON with
string-only object keys at load time. No change made here.

## Fail-first accounting

The new regression tests plus the two null-gate tests were run against the
pre-fix code (commit c360270, working tree stashed): **38 failed, 17 passed**
out of 55. The 17 that passed pre-fix are the 14 safe-pattern guard tests
(they must pass on both versions), the two null-gate tests (which on c360270
are the old constant-function versions, so they pass trivially), and the
pre-screen test. The pre-screen test passes vacuously on c360270 because that
version also skips the deepcopy for invalid input; it was verified fail-first
against the intermediate deepcopy-first version without the pre-screen (the
test fails there, with the exploding deepcopy raising `AssertionError`).
The DeepSeek D3 test was verified fail-first directly: it failed on pre-fix
code with peak allocation 100,001,357 bytes. After the fixes the full suite
is **225 passed, 0 failed**.

## Gemini review of the round-2b fixes (API, gemini-3.5-flash-lite)

Verdict **APPROVE WITH CHANGES**, 2 minors, no blocker or major. Full reply:
`hidden_files/reviews-round2b-gemini.txt`.

1. Minor: `_has_nested_quantifier` uses the private CPython regex parser
   (`re._parser`). ACCEPTED. The reliance is now documented in the code
   comment (CPython internal parser, renamed from `sre_parse` in 3.11; the
   project targets CPython 3.12, so the reliance is pinned, not portable).
   No behavior change; the 20 nested-quantifier rejection tests already
   exercise it on CPython.
2. Minor: `Gate.__init__` supposedly skips schema validation on its internal
   validators. REFUTED by probe. `_build_policy` (called by `Policy.load`,
   which `Gate.__init__` runs first) already calls
   `validator_cls.check_schema(schema)` on every tool schema at load
   (`policy.py`, line 466). Probe: a policy with an invalid schema
   (`{type: nonsense}`) raises `PolicyError: invalid schema` at load, so
   `Gate.__init__` only ever sees a validated schema. A second
   `check_schema` there would be dead code. No change made.

## What is still NOT fixed (known limitations, unchanged)

- Duplicate call-id detection resets on reopen (documented in
  `ARCHITECTURE.md`): a repeated call id is accepted after a gate reopen,
  but the audit chain records both decisions, so the replay is detectable.
- The gate does not parse SQL: `query_db` allows any SQL string. The caller
  must use a read-only connection (documented in `ARCHITECTURE.md`, the
  policy description, and the README).
- The email regex on a long string that contains "@" but no valid email can
  still be slow, bounded by the 8 KiB per-string limit (about 85 ms worst
  case measured in round 2). The required-literal prefilter only skips
  strings without the literal.
- The 40 attack cases are curated, not a random sample; the 7.2 percent bound
  is illustrative under an independent-samples assumption (documented in
  `EVAL_RESULTS.md` and the README).
