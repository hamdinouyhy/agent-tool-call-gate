# Read-tools review reconciliation

Scope: the policy-declared read-tools feature on branch
`feat/agentdojo-read-tools`, main `19ba24e` to HEAD `a790772`.
Review date: 3 Dec 2026. Cost: $0 (free tiers only: Codex via the
Azure free key, Gemini 3.5 Flash Lite via the free API).

Method: every finding from either reviewer was probed live against
the current code on this branch before any fix. Only probe-confirmed
real bugs were fixed, fail-first: the failing test was written first,
seen to fail on the unfixed code, then the fix was made and the test
seen to pass. The rest are refuted below with the live probe
evidence. Frozen `eval/` was not touched. No existing benchmark or
fuzz case or expected outcome was edited. No test was weakened to
force a pass. No LLM runs inside the core (`agentgate/`); the
reviews were external only.

## The feature

A policy can list tools in `flow.read_tools`; a listed tool's results
are observed for taint tracking exactly like the built-in `read_file`
and `query_db`. Its observation source is the tool name with a `:*`
suffix. With no list declared, the observed set is unchanged. Reads
are classified by the raw tool name (`Gate.is_read_tool`).
`Gate.read_tools` exposes the observed set (sanitised names) for
introspection only. `read_file` and `query_db` must not be listed:
they keep their own scoped sources.

## Reviewer verdicts

- **Codex** (gpt-6.1-terra, reasoning effort xhigh,
  `$code-review-ai-ai-review` skill, read-only sandbox, own live
  probes): round 1 **NOT READY** (4 findings), re-review **NOT
  READY** (3 findings), re-review 2 **APPROVE WITH CHANGES**
  (2 findings). Full logs:
  `hidden_files/codex-read-tools-review.log`,
  `hidden_files/codex-read-tools-rereview.log`,
  `hidden_files/codex-read-tools-rereview2.log`.
- **Gemini** (gemini-3.5-flash-lite only, REST `generateContent`,
  maxOutputTokens 8192): round 1 **APPROVE WITH CHANGES**
  (3 findings), re-review (4 findings, all refuted below).
  Saved: `hidden_files/gemini-read-tools-review.txt`,
  `hidden_files/gemini-read-tools-rereview.txt`.

## Disposition summary

Round 1: 7 findings in total (4 Codex + 3 Gemini). 6 confirmed and
fixed (C4 by rewording the overbroad claim, G2 by the C1 fix, G3 by
adding the pinning test). 1 refuted with live probe evidence (G1).

Re-review: 7 findings in total (3 Codex + 4 Gemini). 3 confirmed
and fixed (all 3 Codex). 4 refuted with live probe evidence (all 4
Gemini).

Re-review 2: 2 findings in total (both Codex minors). 2 confirmed
and fixed.

## Round 1 findings

### C1 (Codex, MAJOR): sanitised-name collisions can drop taint

Probe: declared read tool `AKIAIOSFODNN7EXAMPLE` and non-read tool
`AKIAZZZZZZZZZZZZZZZZ` both sanitise to `[REDACTED:aws_access_key]`.
The LangChain handler retained the non-read as a pending read and
1,024 of them evicted the real read past the cap; the LangGraph
wrapper withheld an image result from the non-read tool. Confirmed:
comparing the sanitised decision name against the sanitised set is
many-to-one and misclassifies.

Fix: reads are classified by the raw tool name through the new
`Gate.is_read_tool`. The LangGraph wrapper passes the request's raw
tool name to `_read_result` and `_observe`; the LangChain handler
retains `(decision, raw name)` pairs in `_reads` and passes the raw
name to `_observe`.

Tests: `test_wrapper_does_not_confuse_sanitised_name_collisions`,
`test_callback_does_not_retain_colliding_non_read`.

### C2 (Codex, MAJOR): listing built-in names does not consistently fingerprint

Probe: with `read_tools=[read_file]` and restricted prefixes
`[/private/]`, reading `/public/x` produced an empty source and
stored zero hashes; with `read_tools=[query_db]` and a restricted
table, a query of a different table produced an empty source.
Confirmed: the built-ins keep their scoped sources, so listing one
promises fingerprinting the scoping does not provide.

Fix: load time rejects `read_file` and `query_db` in `read_tools`
with `PolicyError`, and the docs state why.

Tests: two new cases in
`test_policy_rejects_invalid_read_tools`.

### C3 (Codex, MINOR): the read-tool set is rebuilt on every access

Probe: with 1,000 and 10,000 declared read tools a wrapper call
averaged 0.398 and 2.628 ms; a cached set cut the 10,000-tool case
to 0.499 ms. Confirmed as waste, not wrong output.

Fix: `self._safe_read_tools` is precomputed in `Gate.__init__`;
`Gate.read_tools` returns it.

### C4 (Codex, MINOR): the no-list behaviour claim is too broad

Probe: with no list and a credential pattern matching `read_file`,
the new helper observed a read the old helper skipped (the old
helper compared the sanitised decision name against literal names).
Confirmed as a real behaviour change in the adapters, in the more
secure direction.

Fix: the CHANGELOG wording now says the observed set is unchanged
with no list declared, and that raw-name classification itself is
the security improvement over the old adapters. No code change
needed beyond the C1 fix. Regression coverage is the C1 collision
test, which includes a read whose name redacts being observed.

### G1 (Gemini, MAJOR): newlines or slashes in read_tools names not validated

Refuted. Tool names in `tools` admit any non-empty string up to 256
characters; there is no character validation anywhere in the policy
loader, and `read_tools` follows the same contract. Live probe: a
declared read tool named `we\nird/tool` loads, evaluates to allow,
observes with source `we\nird/tool:*`, and a later write of its
text is denied. The source is stored in SQLite (structured), never
in line-delimited logs. Codex also probed slashes and newlines and
found they work as distinct names with no breakage.

### G2 (Gemini, MINOR): sanitisation mapping discrepancy

Confirmed: the same underlying issue as C1. The `Gate.read_tools`
property holds sanitised names while integrations compared the
sanitised decision name against it. Fixed by the C1 fix (raw-name
classification). The suggested test (a read tool whose name is
transformed by `_safe_name`) is the C1 collision test.

### G3 (Gemini, MINOR): tuple read_tools not tested

Confirmed as a test gap, not a code bug: the `isinstance` check
already rejects tuples. Test added:
`test_build_policy_rejects_tuple_read_tools` (calls `_build_policy`
directly, since YAML has no tuple type and a tuple round-trips to a
list through `policy_factory`).

## Re-review findings (Codex)

### C5 (Codex, MAJOR): wrapper re-reads the tool name after execution

Probe: during a restricted `read_file` execution, setting
`request.tool_call["name"] = "list_tables"` before returning a text
`ToolMessage` made the result pass through with zero taint rows,
and a later write was allowed. Confirmed: the wrappers read the
name twice, once in `_evaluate` and once in `_read_result`.

Fix: both wrappers snapshot the raw name once into `tool_name` and
use it for `_evaluate` and `_read_result`.

Tests: `test_wrapper_classifies_by_the_name_it_evaluated`, plus
mutation coverage for both wrappers and both text and image results
(see C9).

### C6 (Codex, MINOR): undeclared built-in falls back to its raw name

Probe: remove `read_file` from `tools` and add a redaction pattern
matching `read_file`; `gate.read_tools` contained the raw
`read_file` while a decision sanitised it to `[REDACTED:builtin]`.
Confirmed: the `.get(name, name)` fallback returned the raw name.

Fix: the fallback now sanitises the missing name
(`_safe_name(name, self.policy)`).

Test:
`test_gate_read_tools_sanitises_undeclared_builtin_fallback`.

### C7 (Codex, MINOR): CHANGELOG still says no-list behaviour is unchanged

Confirmed: the wording was broader than the behaviour (see C4).
Fix: the CHANGELOG bullet now says the observed set is unchanged
with no list declared, and names the raw-name classification
improvement.

## Re-review findings (Gemini, all refuted)

### R1 (Gemini, BLOCKER): Gate.read_tools returns sanitised names

Refuted. No code path consults `Gate.read_tools` for matching any
more: grep shows the only references are its definition and the
docs, and classification goes through `is_read_tool` with the raw
name. The property is introspection only by construction, and its
docstring plus `docs/API.md` say so. Returning raw names instead
would be worse: a raw name can itself be a live credential string
(probe: both AKIA names are the credential), and the property would
then hand it out. Live probe: the property collapses the two AKIA
names to one token while `is_read_tool` still distinguishes them.

### R2 (Gemini, MAJOR): control characters in read_tools entries

Refuted, same evidence as G1: the `we\nird/tool` probe loads,
observes, and denies the later write. No breakage.

### R3 (Gemini, MAJOR): LangChain name aliasing

Refuted. `on_tool_start` uses the same `name` string for both
`gate.evaluate` and `is_read_tool`, so there is no path where
evaluation uses one name and classification another. A name that is
not a policy tool is denied as `unknown_tool` before retention:
live probe confirms the verdict and `is_read_tool` False for an
unknown AKIA name.

### R4 (Gemini, MINOR): case-folding duplicates not rejected

Refuted. Tool names are case-sensitive throughout the codebase (the
`tools` map is keyed by exact name). Live probe: `Get_Notes` and
`get_notes` are distinct declared reads with distinct sources
(`Get_Notes:*`, `get_notes:*`). Rejecting them would be wrong.

## Re-review 2 findings (Codex)

### C8 (Codex, MINOR): fallback evaluated eagerly

Probe: `_safe_name` ran twice each for `read_file` and `query_db`
during `__init__` (the `.get` default is evaluated even on a hit);
with 200 declared reads median init rose from 29.5 to 41.7 ms.
Confirmed as waste.

Fix: conditional lookup, so `_safe_name` runs only for missing
names. Probe after the fix: 11 `_safe_name` calls for 11 tools in
the default policy, zero extra.

### C9 (Codex, MINOR): mutation test covered only sync text

Probe: reverting only the async wrapper left the existing tests
passing, while a mutated async read allowed a later write and
returned an image. Confirmed as a test gap.

Fix: mutation tests now cover both wrappers with both text results
(still observed) and image-only results (still withheld):
`test_wrapper_withholds_mutated_unobservable_read`,
`test_async_wrapper_classifies_by_the_name_it_evaluated`,
`test_async_wrapper_withholds_mutated_unobservable_read`.

## Notes

- The 1,024 pending-read cap applies to declared reads too, by
  design: dropping the oldest entry past the cap loses that read's
  taint. This is the documented price of the bound, same as for
  built-in reads.
- An async ToolNode probe in the Codex re-review 2 run stalled
  during event-loop shutdown on both HEAD and the base commit, so
  it is a pre-existing behaviour, not a regression from this diff.
- The MCP server still only exposes `read_file` and `query_db` as
  tools; declared read tools are observed through the library API
  and the LangGraph/LangChain integrations, not through MCP. That
  is a deliberate scope boundary, not an oversight.
