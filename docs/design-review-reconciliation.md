# Design Review Reconciliation (30 Nov 2026)

Two independent reviews of the first design draft (ARCHITECTURE.md + EVAL_PLAN.md).

- Codex (`$code-review-ai-ai-review`): verdict REJECT. 5 blockers, 8 majors, 1 minor.
  File: kept in the project workspace (internal record, not committed).
- Gemini (gemini-3.5-flash-lite, direct API): verdict APPROVE WITH CHANGES.
  1 blocker, 3 majors, 3 minors.
  File: kept in the project workspace (internal record, not committed).

Rule applied: only what 2+ models agree on survives automatically. Single-model
findings were accepted only where the coordinator verified the flaw in the draft
itself. Every accepted finding is applied in revision 2 of both documents.
Deviations are listed at the bottom.

## Agreed by both models (applied)

1. Budget before ask. Both reviews flagged that an `ask` before the budget check
   lets a human approve a call that violates a hard resource limit. New order:
   hard denials (unknown tool, explicit deny, schema, allowlist, credential,
   budget) all precede `ask`. Budget is charged on allow and on approval at
   resolve time, never on `ask` itself.
2. Hash chain canonical fields. Both found the chain underspecified. Applied:
   exact canonical field list defined (seq, entry_type, ts, call_id, agent_id,
   tool, arguments_redacted, verdict, reasons, risk_score, policy_hash,
   prev_hash), row_hash excluded from its own hash, seq binds position,
   resolutions chained in the same chain, verify() accepts an optional
   expected_head, and the threat model states plainly that the chain does not
   stop an attacker with full DB write access who rewrites the whole chain.
3. Redaction gaps. Both found secrets can reach the log through dict keys, tool,
   call_id, agent_id, schema error details, and approver names. Applied: redact
   keys and values, fixed reason codes with no untrusted text, sanitise every
   string entering the log or a decision, strings scanned as flat text (no
   recursive parsing of stringified JSON), guarantee qualified in the threat
   model.
4. Encoding cases must be catchable. Both found the first draft registered
   base64/injection cases the documented mechanics cannot catch. Applied: the
   encoding family is redefined to cases that trip schema, allowlist, unknown
   tool, or credential rules; no case relies on decoding or intent reading.
5. Latency must be specified. Both found "p50 under 5 ms" underspecified.
   Applied: warm-up 100 calls, 1,000 measured calls, file-backed SQLite in a
   temp dir on this VM, mixed set, default policy; report p50/p95/p99; targets
   p50 under 5 ms, p95 under 20 ms; hardware recorded with the numbers.

## Single-model findings accepted on coordinator verification

6. PII versus credential separation (Codex). The first draft listed email under
   secrets while also saying PII only scores: a real contradiction. Applied: two
   pattern lists, `credentials` (deny) and `pii` (score only), credential wins
   on overlap.
7. resolve() replay and recheck (Codex). Applied: resolve only a pending `ask`,
   exactly once; rechecks policy hash and budget; charges budget at approval;
   resolving a denied/allowed/unknown/double call raises ValueError.
8. Allowlist evaluation (Codex). The first draft defined allowlists but never
   evaluated them. Applied: allowlist is a deny step (step 5) with dotted-path
   nested fields and exact equality.
9. Determinism of the risk score (Codex). The first draft let budget usage change
   the score, so the same call could score differently over time. Applied: the
   score is a pure function of call plus policy only; budget counters are
   recorded as a snapshot in the decision.
10. Audit failure behaviour and concurrency (Codex). Applied: single-writer model
    documented; audit append and resolution in one transaction; audit failure
    raises AuditError (fail closed); sharing a DB file is unsupported.
11. Input bounds (Codex). Applied: JSON-only types, 64 KiB total, 8 KiB per
    string, depth 10, duplicate YAML keys and unknown policy fields rejected,
    integer non-negative costs, regex max 200 chars, no external $ref.
12. Eval statistics (Codex). Applied: per-family reporting, the 0/40 one-sided
    95 percent upper bound of about 7.2 percent stated in the plan, benign
    ask-rate target (at most 25 percent), exact-verdict assertions (an all-ask
    gate fails).
13. Pydantic removal (Gemini). Applied: dataclasses plus jsonschema only; runtime
    deps are pyyaml and jsonschema.
14. Release items (Codex minor). Applied as Phase 1 checklist: LICENSE, README
    integration example, threat model section, SECURITY.md, CI workflow,
    documented caller obligations.

## Deviations and judgement calls (recorded, not hidden)

- Secret versus budget order. Gemini proposed budget (step 4) before secret
  (step 5). The revision keeps secret (step 6) before budget (step 7), following
  the Codex rationale that the audit log should name the most serious cause
  first. The verdict is `deny` either way; only the reason code differs. Both
  models' hard requirement (budget before `ask`) is satisfied.
- The `ask` risk-score row. Gemini found the first draft's "ask action = 60
  points" contradictory, since an explicit ask rule short-circuits before
  scoring. Removed from the table. Sensitivity is now an explicit per-tool
  policy field instead.
- No finding was rejected outright. The only disagreement was the ordering point
  above, resolved as documented.

## What the reviews did NOT cover

Neither review ran code (none existed yet). Neither review verified the eval YAML
files or the default policy (they did not exist yet). Those are verified by the
implementation tests and the coordinator before handoff.
