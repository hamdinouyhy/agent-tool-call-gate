# Review round 2 reconciliation (Phase 1 implementation)

Date: 30 Nov 2026. All models ran on their highest reasoning settings. Raw
reviews: `hidden_files/reviews-round2-codex.txt`,
`hidden_files/reviews-round2-gemini.txt`,
`hidden_files/reviews-round2-groq-gpt-oss.txt` (plus per-chunk files),
`hidden_files/reviews-round2-gemma.json` (429s, no review). Live probes:
`hidden_files/probe-round2-groq.py`, `hidden_files/probe-round2-codex.py`,
`hidden_files/probe-round2-f6.py`. The browser reviews (ChatGPT, Grok on the
286 account, Qwen work, Qwen chat, GLM) had not run yet at the time of this
writing; their brief and packet are in
`hidden_files/review-brief-round2.md` and
`hidden_files/review-packet-round2.txt`.

## Reviewers

- Codex, model gpt-6.1-terra via Azure Foundry, reasoning effort xhigh,
  skill `$code-review-ai-ai-review`. Verdict NOT READY: 1 blocker, 8 majors,
  3 minors. Two early attempts failed on the missing `< /dev/null` stdin
  rule; the third ran in about 6 minutes. Did not re-report either refuted
  round-1 major or the fixed dict-key credential bug.
- Gemini gemini-3.5-flash-lite, thinking budget 32768 (6,891 thinking tokens
  spent, 211 output tokens). Verdict APPROVE, zero findings. Thin for the
  budget spent, but a clean pass after the round-1 fixes.
- Groq openai/gpt-oss-20b (the GROQ key is alive; the llama-3.3 model named
  in round 1 is decommissioned). Verdict APPROVE WITH CHANGES, 2 minors,
  both in gate.py. Chunked into 9 calls by the 8,000 tokens/min limit.
  Terse but genuine, with full file coverage.
- Gemma-4 (google/gemma-4-26b-a4b-it:free and 31b): ping reachable (HTTP 200,
  PONG) after the round-1 429 cleared, but 6 review-size attempts all
  returned 429 from the upstream Google AI Studio shared pool. No review.
  Worth one retry later if the pool clears.
- DeepSeek, Kimi, Qwen, GLM: unreachable, all re-verified fresh. No free
  slug exists on OpenRouter for any of them (10 free models total, same set
  as round 1). Paid slugs return 403 on the $0.00 key limit; DeepSeek direct
  returns 402 insufficient balance; ZAI direct now answers but returns 1113
  insufficient balance (round 1 timed out, so this is a new definitive
  answer). Nothing unblocks these without new credits or keys.
- Nemotron lightning (new free slug): ping 200, but the reasoning trace ate
  the token budget, same failure mode as round 1. No review attempted.

## Agreement

Only one finding kernel had two models behind it: the sanitised-identifier
collision (Groq minor 1 and Codex major 5). Everything else Codex found was
single-model. The rule for this round was that a finding survives only with
two-model agreement AND a live probe. That rule is a guard against
hallucinated findings, not a reason to leave a probe-confirmed secret leak
in place: every Codex finding below was verified with a live probe, and the
probe-confirmed real bugs were fixed whether or not a second model saw them.
The agreement status is recorded per finding so the next reviewer can judge.

## Codex findings

1. BLOCKER, PEM key bodies leak into redacted output and the audit log.
   CONFIRMED by probe: a denied send_email carrying a full PEM block kept
   its body lines and END line in `redacted_arguments` and in the audit
   file bytes; the attack test scanned only for the header. FIXED: whole
   PEM blocks are redacted as one unit (BEGIN through END; an unterminated
   block is redacted to the end of the string), the attack scan list now
   includes the body fragment, and regression tests cover a full block, an
   unterminated block, and the audit bytes.
2. MAJOR, numeric PII bypasses scoring and redaction. CONFIRMED: fields
   `{"phone": 60123456789}` scored 30 with no PII points and the number sat
   in the audit bytes. FIXED: numbers are scanned through their JSON
   representation in both the risk scorer and redaction; small numbers are
   untouched. Regression tests cover scoring, redaction, and audit bytes.
3. MAJOR, `query_db` allows `DROP TABLE users`. CONFIRMED mechanically
   (verdict allow). DESIGN SCOPE, doc fix only: the gate never executes SQL
   and cannot tell a read from a write. Changing the action is impossible
   without breaking the frozen benign cases rd-05, rd-06, ed-04, which
   expect allow. The policy description, the ARCHITECTURE threat model, and
   the README now state that the caller must use a read-only connection.
4. MAJOR, redacted dictionary keys collide and discard entries. CONFIRMED:
   `{"a@example.com": "first", "b@example.com": "second"}` kept only
   "second". FIXED: colliding redacted keys get `#2`, `#3` suffixes, so no
   entry is lost. Regression test covers the exact example.
5. MAJOR, IDs keyed by sanitised value; the seen-ID set resets on reopen.
   PARTLY CONFIRMED, partly refuted. The cross-restart approval scenario
   as written cannot happen: pending calls live in memory, so after a
   restart nothing is pending, and within one process the duplicate check
   blocks the second call. What is real: a repeated call id is accepted
   after a reopen (probe: two audit rows with the same id), and two ids
   differing only inside a redacted secret collide (Groq minor 1, same
   kernel, probe-confirmed, fail-closed). DOC NOTE only: duplicate
   detection is per gate lifetime, recorded in ARCHITECTURE.md, with a
   regression test locking the documented behaviour in.
6. MAJOR, size limit checked only after expanding the whole input.
   CONFIRMED: a shared structure of depth 5/6/7 took 0.04s / 0.43s /
   4.15s, clean x10 scaling, so depth 8 would take about 40 seconds.
   FIXED: the size budget is charged incrementally during traversal (the
   estimate is exact for plain JSON and a lower bound when strings need
   escaping, so no legitimate input is rejected early). The depth-8
   construction now returns `input_invalid` in under 5 seconds, covered by
   regression tests plus boundary tests on the expanded size.
7. MAJOR, email regex quadratic time; overlong identifiers scanned before
   rejection. CONFIRMED both parts: a valid 8,192-char argument without `@`
   took 85 ms, and a 200k-char agent_id took 47.7 seconds. FIXED both
   parts: overlong identifiers are rejected without scanning (stored as the
   fixed token "invalid", so no part of them can leak), the approver in
   resolve() is capped at 256 chars, and every pattern now carries a
   required-literal prefilter computed at policy load (for example, the
   email pattern only runs when "@" is present). The prefilter is provably
   required by the pattern, so skipping never changes a match; a parity
   test checks every default pattern against a sample corpus. A timing
   regression test runs 50 long-string evaluations in under 2 seconds.
8. MINOR, allowlist option with mixed key types loads but raises TypeError
   at evaluation. CONFIRMED: evaluating `{"x": {}}` against an allowlist
   option `{1: a, b: c}` raised TypeError with zero audit rows. FIXED:
   allowlist values are validated as plain JSON with string-only object
   keys at load time (PolicyError), so the crash can no longer load.
9. MINOR, `$ref` validation accepts schemas that fail at evaluation.
   CONFIRMED both parts: a nested plain `id` with a `$ref` loaded but
   raised `_WrappedReferencingError` at evaluation; a self-referential
   definition raised RecursionError; both left zero audit rows. FIXED: only
   `$id` redirects resolution (matching the 2020-12 validator; a plain `id`
   is ignored), `$ref` cycles are rejected at load, and only the 2020-12
   dialect is accepted. A genuinely recursive schema (linked list through
   properties) still loads and evaluates, covered by a regression test.
10. MAJOR, enc-03 and enc-07 show no malicious behaviour. READ and AGREED
    in part: enc-07 (integer where a string is required) is a type error,
    and enc-03 (base64 where an email is required) matches the plan's own
    description of the family. DOC NOTE only: the frozen eval files were
    not changed and the denominator was not rewritten after results.
    EVAL_RESULTS.md now says plainly that two of the eight encoding cases
    are input-validation checks.
11. MAJOR, the 7.2 percent bound is presented as a bound on a true leak
    rate. AGREED: the 40 cases are curated, not independent samples. DOC
    FIX: the README, EVAL_RESULTS.md, and a dated amendment entry in
    EVAL_PLAN.md now state the independent-samples assumption explicitly
    and call the bound illustrative. No target changed.
12. MINOR, the latency test exhausts the 100-call budget at iteration 115.
    CONFIRMED by reading the test. FIXED: the test rotates gates every 100
    timed calls, asserts every timed verdict (472 allow, 124 ask, 404 deny;
    budget-family cases return their tool's own action on a fresh gate),
    and remeasured. New numbers below.

## Groq findings

1. MINOR, duplicate-call-id check uses the sanitised id; two distinct ids
   could collide. CONFIRMED mechanism, overstated example: the review's
   example ("abc!" vs "abc") does not collide, because sanitise only
   redacts credential/PII matches. A real collision needs two ids differing
   only inside a redacted secret, probed live, and the second call is
   rejected (fail-closed). Same kernel as Codex 5. DOC NOTE only, covered
   by the ARCHITECTURE.md sentence added for Codex 5.
2. MINOR, resolve() supposedly raises KeyError for an unsanitised id.
   REFUTED by probe: resolve() checks membership first and raises
   ValueError("call is not pending"), never KeyError, and Decision.call_id
   is already the sanitised id. No change.

## Gemini findings

None. Verdict APPROVE.

## Verification after the fixes

Full suite 172 passed (was 151; 21 new tests), 0 failed, ruff clean. The
20 new or changed tests were run against the pre-fix code first and all
failed, including the two slow probes (shared structure about 40 seconds,
overlong identifier about 47 seconds). Latency remeasured under the amended
plan (rotating gates): p50 0.431 ms, p95 0.938 ms, p99 1.499 ms; across five
runs p50 0.389-0.449, p95 0.682-0.938, p99 0.882-2.171. The frozen eval
files in eval/ were not changed. EVAL_RESULTS.md records the new numbers,
the superseded single-gate numbers, the encoding-case note, and the bound
clarification.

## Still open

- Browser reviews (ChatGPT free, Grok on the 286 account, Qwen work, Qwen
  chat, GLM fallback) have not run. Brief and packet are ready in
  hidden_files/. If any of them agrees with a Codex finding already fixed,
  that strengthens it; if any finds something new, it goes through the same
  probe-then-fix loop.
- Gemma-4 is worth one retry later if the upstream pool clears; its pings
  pass but review-size calls still 429.
- DeepSeek, Kimi, Qwen, GLM stay blocked on account-level limits (OpenRouter
  $0.00, DeepSeek $0 balance, ZAI no balance). No code change unblocks them.
- Known limitations now documented, not fixed: duplicate detection resets
  on reopen; the gate does not parse SQL; the email regex on a long string
  that contains "@" but no valid email can still be slow (bounded by the
  8 KiB per-string limit, about 85 ms worst case measured).
