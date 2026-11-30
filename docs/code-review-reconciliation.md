# Code review reconciliation (Phase 1 implementation)

Date: 30 Nov 2026. The implementation (agentgate package, tests, README,
EVAL_RESULTS) was reviewed after the Codex implementation round and before
commit. Raw reviews: `hidden_files/reviews-gemini-code.txt`,
`hidden_files/reviews-gemma-code.txt` (429, no review),
`hidden_files/reviews-gemma31-code.txt` (429, no review),
`hidden_files/reviews-nemotron-code.txt` (reasoning trace, no verdict).

## Reviewers

- Gemini gemini-3.5-flash-lite (independent): verdict APPROVE WITH CHANGES,
  2 majors, 2 minors. Reviewed the full agentgate package, the attack, benign
  and latency tests, ARCHITECTURE.md and EVAL_PLAN.md.
- Gemma-4 google/gemma-4-26b-a4b-it:free: UNREACHABLE for this round. The
  OpenRouter endpoint answered, but the upstream provider (Google AI Studio
  shared pool) returned 429 on three attempts. The 31b variant
  google/gemma-4-31b-it:free returned 429 as well. No review was produced.
- Nemotron nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free (substitute,
  different provider, cost $0): the call succeeded, but the model spent its
  whole token budget on a reasoning trace that loops over the same two
  observations and never produced a final verdict or numbered findings. The
  trace contains no surviving finding: every issue it raises it immediately
  dismisses as correct, and one confused note about audit verify() misreads
  the comparison (the test proves tamper detection works). Recorded as no
  usable review, not as an approval.

## Gemini findings

1. MAJOR, resolve() does not validate the caller-supplied call_id and writes
   it to the audit log unsanitised. REFUTED by a live probe. resolve() looks
   the call_id up in the pending map only; the resolution audit entry uses
   the stored sanitised call_id from the pending record, never the
   caller-supplied value. A non-pending malicious call_id raises ValueError
   and no audit write happens; the audit bytes contain no secret afterwards.
   No change.
2. MAJOR, concurrent pending asks can over-allocate budget because approval
   does not reserve budget at ask time. NO CODE CHANGE. The design states
   single-writer, not thread safe, and the README repeats it; sequential
   resolves recheck the budget and the test
   test_ask_rechecks_budget_after_other_calls_and_records_refusal proves an
   approval is refused once the budget is spent. Concurrent use is out of
   scope for Phase 1 by design.
3. MINOR, _UniqueLoader may miss duplicate keys in deeply nested mappings.
   REFUTED by a live probe. A duplicate key inside args_schema properties
   and a duplicate key inside an allowlist both raise PolicyError. No change.
4. MINOR, _allowlist_violation splits dotted paths, so a literal key
   containing a dot is treated as a nested path. ACCEPTED as a documentation
   clarification only. A dotted path addresses nested dictionaries; a literal
   dotted key is a different field and is not constrained by that allowlist
   entry. The behaviour is fail-closed: when the nested path is absent the
   call is denied. One sentence added to ARCHITECTURE.md. No code change.

## Coordinator finding (fixed)

A credential pattern in a dictionary KEY was not denied. The redaction
already covered keys, but _credential_match in gate.py and the risk scorer
in risk.py scanned values only. Live probe before the fix: update_row with
fields {"AKIAIOSFODNN7EXAMPLE": "x"} returned ask with risk 30, so the
secret would have reached the tool on approval (and straight through on an
allow-rule tool). Neither independent reviewer caught this.

Fix: _credential_match checks each dictionary key against the credential
patterns and returns the parent path (never the key text, so no secret can
reach a reason string or the audit log); risk._strings yields dictionary
keys too. After the fix the same call returns deny with reason
credential:aws_access_key:arguments.fields and risk 80, and the secret
appears in neither the reason nor the audit bytes. Regression tests were
added to test_gate.py and test_risk.py, verified to fail on the pre-fix code
and pass after the fix. ARCHITECTURE.md was amended (credential check covers
values and keys; reason names the parent path). The frozen eval suites in
eval/ were not changed: no frozen case puts a secret in a key, so the
40/40 and 0/40 results are unchanged.

## Verification after the fix

Full suite 151 passed, ruff clean. Latency re-measured in the verification
run: p50 0.310 ms, p95 0.590 ms, p99 5.147 ms (targets p50 under 5, p95
under 20). EVAL_RESULTS.md records the verification run and the
implementation run (p50 0.273, p95 0.372, p99 6.135). CI workflow
.github/workflows/ci.yml (pytest plus ruff) was created and its steps were
simulated in an isolated copy with a fresh install: install exit 0, pytest
151 passed, ruff clean.
