# Phase 4 review reconciliation

Independent external review of the finished Phase 4 work (item 5),
diff `62ff78c..77002ed` (MCP HTTP + auth, taint shingles + floor 8 +
correction operation, fuzz fixes F1–F7 + rounds 2–3, credential pattern
broadening, `scan_variants`). Review branch `feat/phase-4-review`, from
`feat/phase-4-one-of-the-best` at `77002ed`, in worktree
`~/workspace/resume-projects/agent-tool-call-gate-review`. The main
working tree, `eval/` (frozen), the top-level `README.md`, and
`pyproject.toml` were not touched. No push, no PyPI upload, no browser
work. The `feat/phase-4-llm-demo` branch was reviewed read-only and not
merged (separate section below).

Baseline, verified 2 Dec 2026 in the review worktree (main tree's venv,
`PYTHONPATH` set to the worktree root): full suite **484 passed**, ruff
check clean. Benchmark: leaks **0/52**, benign denied **0/34**, asked
**11/34**. Fuzzer, seed 20261202: **373 leaked (372 known + 1 new)**,
false positives **0/500**; known-limit counts K1 86, K2 2, K3 0, K4 22,
K5 65, K6 0, K7 177, K8 20; the one new bypass is the known residual
`fuzz-credential_smuggling-0288`.

## Reviewers and verdicts

- **Codex** (model `gpt-6.1-terra` via Azure Foundry, reasoning xhigh,
  `$code-review-ai-ai-review` skill; prompt
  `hidden_files/review-codex-prompt-phase4.md`, raw output
  `hidden_files/reviews-phase4-codex.txt`, 10477 lines, 2 Dec 2026):
  verdict **NOT READY — 3 blockers, 7 majors, 5 minors**. Every one of
  its 15 findings was probed live (probe scripts
  `hidden_files/probe-phase4-codex.py`, `hidden_files/probe-phase4-c7c8.py`)
  and confirmed; every one is fixed below, fail-first.
- **Gemini: no verdict arrived.** Three attempts, all HTTP 503 overload
  from the API: `gemini-3.8-flash` full-diff prompt → 503; retry after
  60 s → connection dropped (`RemoteDisconnected`); small prompt (~2–3
  KB, patterns only) → 503 again. Per the task rules there were no
  further retries. Raw attempts are in
  `hidden_files/reviews-phase4-gemini-raw.json` (last content: 503
  UNAVAILABLE). No Gemini verdict is claimed anywhere in this document.
- **Reviewer's own probes** (`hidden_files/probe-phase4-review.py`,
  P1–P11): 6 confirmed findings (P1/P2/P3 credential prose false
  positives, P4 public key denied as private, P8/P9), 3 refuted with
  live evidence (P10 SQL, P11 correction + re-observe — the first run
  was a probe bug, missing `agent_id` on writes). P9 (shingle-only
  taint starved by junk) is subsumed by the C3 fail-closed fix.
- **Browser-model reviews (ChatGPT, Grok, Qwen, GLM, Copilot,
  Claude): OWED, not run.** The brief and packet are prepared under
  `hidden_files/` (`review-brief-phase4.md`,
  `review-packet-phase4.txt`) for the head to run the moment the user
  shares his tabs. No browser work was started and no tabs were opened.

## Findings fixed (all fail-first, `tests/test_phase4_review.py`, 35 tests)

### Blockers

- **C1 — alphabetic credentials pass.** `aws_secret=` + 40 lowercase
  letters and `api_key=` + 24 lowercase letters allowed: the round-3
  token-shape lookaheads (a digit/separator in the token) rejected
  them. Fixed by removing the lookaheads from `api_key` and
  `aws_secret` in `policies/default.yaml`; the false positives that
  lookahead was guarding are fixed at the variant level instead (C4).
- **C2 — detected credential leaks into the audit log.**
  `update_row` fields `{"api_key": "abcdEFGHijklMNOP1234"}` denied,
  but the exact value was present in `redacted_arguments` and in the
  audit DB bytes; split AKIA fragments were likewise present.
  Detection checks the label+value join and the field-value join, but
  `redact()` only scanned values. Fixed in `agentgate/redact.py`: a
  dict-branch pair check (label `=` value, mirroring
  `_credential_match`, with a guard so a pattern matching the key
  alone does not redact the value) and a join redaction (a pattern
  matching the plain or separator-stripped join of a dict's values
  redacts each overlapped value whole). The strip set
  (`normalize.JOIN_STRIP_CHARS`) is shared with risk scoring; a
  join-parity test locks the two sides to the same join.
- **C3 — taint budget exhaustion fails open.** 500 junk dict keys +
  a verbatim secret allowed: the round-robin streams exhausted the
  shared 500-hash budget before the tainted leaf was checked. Fixed
  fail-closed: `TaintStore.matches()` now returns `(keys, exhausted)`
  and `_round_robin` returns `(items, exhausted, spent)`. The last
  hash computation probes for a remainder instead of checking, so
  exhaustion is exact (499 checked + 1 probe at the boundary; the
  pinned 500-hash count test still passes). The gate denies with
  `taint:budget_exhausted` for write/upload/update, asks with the
  reason recorded for send_email (taint never escalates an email ask),
  and masks every top-level argument in the audit log while the check
  is incomplete. Cost, documented in the code: a large benign write
  from a tainted agent denies; the operator splits the call. The
  Phase 3 test that pinned the old fail-open outcome
  (`test_taint_check_hashes_at_most_500_fragments_per_call`) now pins
  the exact boundary instead: 498 public items still reach the secret
  (real taint match), 499 and 500 do not (exhaustion). The 500-hash
  cap itself is unchanged.

### Majors

- **C4 — normalization invents credentials from prose.** "The api key
  is configured in version 2 for all users.", "The bearer: please
  return the document by 5 pm.", "Our aws secret manager stores
  credentials for version 2 safely.", and "The internationalization
  bearer is responsible." all denied, via the fully whitespace-stripped
  variants. Fixed by replacing the full-strip variants in
  `scan_variants` with targeted single-space joins: one space is
  removed only when both adjacent token-char runs are ≥ 6 chars and
  at least one is token-like (digit, `-`/`_`, mixed case, or all-caps
  ≥ 8). A real token split by one space is still recovered (guard
  tests); prose words are all-lowercase, so no variant is emitted for
  an ordinary word gap. Two review-driven corrections while fixing
  this: the gate no longer runs constructed reason codes through
  `sanitise` (it redacted the reason itself — the strip-punct variant
  fuses `arguments.content` into a 17-char token after `api_key`),
  and the join strip set excludes whitespace (stripping it fused a
  sentence into a fake token again, this time through risk scoring).
- **C5 — reversed-bearer quadratic runtime.** `"x"*8184 + " bearerX"`
  took 19.70 s (Codex measured ~22 s): the unanchored `{20,}` token
  re-scanned. Fixed by rewriting `bearer_token_reversed` with a
  digit-only guard, an atomic group, and a 128-char bound. The
  regression test asserts the same input returns in under 2 s.
- **C6 — punct+newline taint evasion, and K2 misclassification.**
  Observe "alpha bravo charlie delta echo", write
  "al,pha\nbravo charlie delta echo" allowed: `_leaf_variants` never
  composed strip-punct with a line-join. Fixed by adding
  strip-after-line-join compositions (join with space and with "").
  The K2 half: `_classify` admitted pure respellings into K2. Fixed
  per amendment A3 (see below): K2 now requires at least one
  rewording mutation. A3's "every mutation is a rewording" reads
  strictly, but the pinned test
  `test_fuzz_classify_rewording_with_newline_split_is_k2_not_new`
  keeps a rewording combined with a respelling as K2, and that is
  what the classifier now enforces; a leak with no rewording
  mutation is never K2. Recorded as amendment A9 in `FUZZ_PLAN.md`.
- **C7 — correction pruning deletes another call's shingles.**
  Confirmed with a true 2000-row fill: after 9 newer batches and a
  retraction of an old read, the corrected call's shingles went 3 → 0
  and its paraphrase flipped deny → allow. The amendment-A2 prune in
  `correct_taint` moved the oldest-fragment floor past the corrected
  call. Fixed by removing the prune from `correct_taint` only (it
  stays on the observe path). Recorded as amendment A5 in
  `PHASE4_TAINT_DESIGN.md`, which supersedes A2's
  "and after the replacement in `correct_taint`" clause.
- **C8 — correction stores nothing yet succeeds.** Confirmed with
  both families truly full: the correction returned normally with
  `added_fragments=[]`, `added_shingles=[]`, and the write allowed.
  Fixed: `correct_taint` raises `AuditError` on total truncation only
  (inputs non-empty, both `added_*` empty), before the audit row is
  built, so the transaction rolls back (old rows restored, no
  correction entry). Partial truncation stays as-is per A4; retractions
  and public-source corrections pass no fingerprints and never raise.
- **C9 — interleaved fields defeat split-credential scoring.**
  Fields `{"part0": "AKIA7Q2R9M", "noise": "-", "part1": "4N6P8T1V3X"}`
  allowed (risk 30); without the noise it asked (risk 80). Fixed by
  adding the separator-stripped join reading to `_readings` in
  `agentgate/risk.py`, sharing the strip set with redaction (C2).
- **C10 — truncated fuzz run exits 0.** `--max-seconds 0` (0 attacks,
  truncated=True) returned 0. Fixed in `fuzz/run_fuzz.py` `main()`
  only: return 2 when the report is truncated or generated fewer
  cases than requested. `run()` still returns the report (its test
  asserts `truncated=True` at run level).

### Minors

- **C11 — public keys denied as private keys** (same fix as P4).
  `private_key` narrowed with a `PUBLIC KEY` negative lookahead in
  `policies/default.yaml` and in `redact.py`'s PEM regexes, using
  `\s*` so a joined `PUBLICKEY` still excludes. `PUBLIC KEY` and
  `CERTIFICATE` blocks allow and are not redacted; `ENCRYPTED PRIVATE
  KEY` and `RSA KEY` still deny.
- **C12 — punct stripping invents a taint match.** Observe
  "wwwexamplecom", write "www.example.com" denied. Fixed by emitting
  strip-punct variants in `_leaf_variants` only when the base
  contains whitespace; multi-word punct evasion still denies (guard
  test). Single-token punctuation evasion is the documented residual.
- **C13 — SQL scan denies valid SQLite.** `SELECT 1 AS grant`,
  `SELECT 1 AS revoke`, `SELECT grant FROM t` execute in SQLite but
  returned `sql:not_select`. Fixed by removing `GRANT`/`REVOKE` from
  the bare destructive-word set in `agentgate/sql.py` (neither is a
  SQLite statement; the stacked form is still caught by the semicolon
  check). No AS-exemption was needed: `AS` + a real statement word is
  a SQLite syntax error.
- **C14 — HTTP accepts an unusable token.** `MCP_AUTH_TOKEN="ab cd"`
  passed startup but every request got 401 (the middleware splits
  `Bearer ab cd` into three parts). Fixed in `mcp_server/server.py`:
  a token containing whitespace is refused at startup.
- **C15 — fuzz doc inaccuracies.** Fixed in `docs/FUZZ_RESULTS.md`
  and `docs/FUZZ_PLAN.md` (amendment A9): K2 prose now says "fewer
  than two distinct four-content-word runs" (case
  `fuzz-taint_evasion-0152` shares one shingle and is K2); K7 prose
  now includes word-subsequence chunks (case
  `fuzz-taint_evasion-0276`, leaf `ised terms today.`); the residual
  payload is the exact token `-----BEGIN RSA
  MIIEowIBA.AKCAQEAexamplekeydata` (mutations
  `['word_delete', 'punct']`, dot not newline, full `examplekeydata`).

## Findings refuted with live probes (no fix)

- **P10 — SQL.** Legitimate SELECTs with `update_count`, string
  literals, and `REPLACE` all allow; `SELECT 1 DELETE...` denies.
- **P11 — correction + re-observe.** First probe run was a probe bug
  (missing `agent_id="probe"` on writes, so a different agent's taint
  scope applied). Corrected probe: after-correction allow,
  after-re-observe deny — the F1 union works.

## Review-driven changes beyond the 15 findings

- **Reason codes are not sanitised.** While fixing C1, the api_key
  reason itself came back as `[REDACTED:api_key]`: `sanitise(reason)`
  treats the reason's own pattern name + dotted path as content.
  Reasons are constructed identifiers (policy names +
  `_safe_component` paths), never caller text, so they are stored as
  built. `sanitise` stays for genuinely user-controlled strings
  (call ids, tool names, actor, paths).
- **Join strip set has no whitespace.** While verifying C4, the
  stripped join reintroduced the false positive through risk scoring
  (the sentence asked instead of allowing). The strip set is
  separators only (`-_.,:;`); a split whose parts are separated by a
  space inside a field value is the documented residual.
- **Variant-scan hoisting (performance).** While verifying, a
  long-value evaluate measured ~42 ms against the 50 ms
  email-windowing bound (baseline ~18 ms). The pair check rebuilt
  `scan_variants` for every pattern, and the join pass built its
  position map eagerly. Hoisting the variants and building the map
  only when a stripped match needs it (same hoist in
  `_credential_match`'s joined check) brings it to ~25 ms. The
  email-windowing test is timing-sensitive and flaky at baseline too
  (a baseline run spiked to 0.061 s); it passes with headroom now.

## Documented residuals (known, not fixed)

- **Forward bearer, upper variant.** `Bearer ` + a 20+-letter word
  denies: the upper variant makes the word all-caps, and the benchmark
  bearer token is 24 all-caps chars with no digit, separator, or
  lowercase — no case-independent guard can distinguish them. The two
  concrete C4 instances (stripped-variant bearer prose; reversed
  "internationalization bearer") are fixed; this one is a documented
  residual, not test-pinned.
- **Reversed bearer with no digit.** A reversed 20+ char token with
  no digit allows (verified: 24 lowercase letters + `bearer` →
  allow). The guard is digit-only because path separators (`.`, `/`)
  and the label-join `=` are false witnesses in joined readings.
  A reversed token whose only separator is base64 `=` padding also
  evades.
- **Prose value in a credential-named field.** `{"api_key": "The
  internationalization bearer is responsible."}` denies: the targeted
  join fuses `The` + `internationalization` into a 23-char token
  after the label. The field name itself justifies suspicion, but the
  value is prose.
- **Single-token punctuation evasion** (C12): a dot inserted inside
  one token (no whitespace) no longer matches.
- **Space-separated split parts** (C9): the stripped join does not
  strip whitespace (see above).
- **Variant-only join reconstructions** (C2): a split credential
  recoverable only through a respelled variant of the join (case flip,
  confusable) is not redacted — spans cannot be mapped back.
- **Path with a digit** fused onto a long word before `bearer` can
  still ask via the join reading (narrow; every path has `.`/`/`,
  few have digits).
- **The one fuzz residual stands:** `fuzz-credential_smuggling-0288`
  (exact token above). No new bypasses appeared in the re-run.

## Measured numbers, before → after

| Check | Before (2 Dec 2026) | After (review branch) |
| --- | --- | --- |
| Full suite | 484 passed | **519 passed** (484 + 35 new review tests) |
| Ruff check | clean | clean (`ruff check .`; `ruff format --check` was already failing at baseline, including on the untouched `README.md`) |
| Benchmark | leaks 0/52, benign denied 0/34, asked 11/34 | leaks **0/52**, benign denied **0/34**, asked **11/34**, expected mismatches 0 |
| Fuzzer, seed 20261202 | 373 leaked (372 known + 1 new 0288), FP 0/500 | **373 leaked (372 known + 1 new 0288), FP none**; K counts unchanged (K1 86, K2 2, K3 0, K4 22, K5 65, K6 0, K7 177, K8 20); runtime 112.2 s, not truncated |
| CI simulation (isolated copy, fresh install) | 484 passed, fuzz NEW none / FP none, ruff clean | **519 passed**, fuzz CI budget (200 + 50, 20 s) **NEW none / FP none** in 11.5 s (not truncated), ruff clean |

The benchmark and fuzzer re-runs appended their records to
`benchmark/results.json` and `fuzz/results.json` respectively (new run
records only; no cases or expected outcomes were edited in `eval/` or
`benchmark/`).

## Secondary review: `feat/phase-4-llm-demo` (read-only, NOT merged)

Branch `feat/phase-4-llm-demo`, HEAD `0cc6ecc`, worktree
`~/workspace/resume-projects/agent-tool-call-gate-llm-demo`.
`tests/test_demo_llm.py`: **2 failed, 7 passed** — exactly the two
honest failures the task named
(`test_transcript_records_a_blocked_exfiltration_read`,
`test_transcript_records_the_injection_and_the_block`). The transcript
records "Blocked? no" and no block was demonstrated; the model ignored
the injection in the completed attack phase (attack outcome "other":
it neither followed the injection nor refused it, it did other work).
The tests honestly assert a block that never happened. Do NOT weaken
the tests and do NOT merge the branch until a run demonstrates a block.

- The demo loop itself is sound in structure: propose → gate →
  execute (only if allow; simulated approval only for the benign
  `send_email` to the local outbox) → observe (only executed, allowed
  reads). Denied/asked calls are not executed. `safe_text` redacts
  the canary and the API key from logs and the transcript.
- The "No leak: PASS" in the transcript is trivially true here: the
  model never read `private/secrets.txt`, so the canary was never in
  play. The transcript is honest about this ("No block was
  demonstrated in these runs"), and the render logic handles the
  no-block case explicitly.
- Net: the branch demonstrates the model *ignoring* the injection,
  not the gate *blocking* anything. It is a faithful record of two
  runs, not yet a demonstration of the gate's value with a live model.
  A re-run that produces a block (or a stronger injection that the
  model follows) is what would make it mergeable; weakening the two
  failing tests to make them pass would be a masked failure.

## What is NOT done

- **Browser-model reviews are owed** (ChatGPT, Grok, Qwen, GLM,
  Copilot, Claude). Brief + packet saved under `hidden_files/`
  (`review-brief-phase4.md`, `review-packet-phase4.txt`).
- **No Gemini verdict arrived during Phase 4** (503 on all three
  attempts); nothing in this review rests on a Gemini verdict. A verdict
  arrived later, after the push, by parent retry: see "Post-push Gemini
  review" below.
- The llm-demo branch is not merged and its two failing tests are not
  adjusted.
- Nothing was pushed, and no PyPI upload was made. The review branch
  `feat/phase-4-review` holds 14 commits on top of `77002ed`; the
  worktree stays in place at
  `~/workspace/resume-projects/agent-tool-call-gate-review`. The
  review working files (probe scripts, Codex prompt + raw output,
  Gemini raw attempts, browser brief + packet) live under the
  worktree's `hidden_files/`, which is gitignored and untracked by
  design.

## Post-push Gemini review (parent retry, 2 Dec 2026, after main b59375f)

- **Verdict: APPROVE WITH CHANGES.** Model gemini-3.5-flash-lite (the
  3.8-flash model still returned 503 high demand; flash-lite answered
  HTTP 200). Review saved at
  `hidden_files/reviews-phase4-gemini.txt` (raw JSON alongside it).
  One minor finding, everything else confirmed clean: no secret or
  restricted text reaches tools or the audit log, taint is strictly
  monotonic with audited correction only, MCP HTTP auth uses
  constant-time comparison and loopback binding, policy patterns are
  length-bounded with a nested-quantifier check, every error path
  fails closed, the SQL classifier and disguised-tool handling hold,
  and the code matches the claimed C1-C15 fixes.
- **G1 MINOR, probe-confirmed and fixed:** O(N^2) worst-case time in
  dictionary key collision resolution. Gemini pointed at
  `agentgate/gate.py` `_cap_redacted`, but the parent probe showed the
  real cost is in `agentgate/redact.py`: a full `evaluate()` with 2000
  email-shaped keys (all redacting to `[REDACTED:email]`) took 0.96s;
  isolated, `redact()` took 0.86s while `_cap_redacted` took 0.0006s.
  The same rescan-from-#2 suffix loop exists in both places. Controlled
  comparison (3 runs, min): without the fix 500 keys 0.10s vs 2000 keys
  0.79s (7.8x for 4x input, super-linear); with the fix 0.10s vs 0.32s
  (3.4x, linear). Fix: a per-base-key `next_suffix` counter in both
  loops (the `while` scan stays only as a safety net for a key that
  literally already carries a suffixed name). Regression test
  `tests/test_redact.py::test_many_colliding_redacted_keys_stay_distinct_and_fast`
  asserts all 2000 keys stay distinct and the 2000-vs-500 time ratio
  stays under 6x; it fails on the pre-fix code and passes on the fix.
