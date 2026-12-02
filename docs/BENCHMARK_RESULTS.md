# Phase 3 benchmark results

Two runs of `.venv/bin/python benchmark/run_benchmark.py` on 2 December 2026
had identical verdict counts and **zero expected-verdict mismatches**. The
machine-readable records, including the earlier pre-fix runs, are in
[`benchmark/results.json`](../benchmark/results.json). The Phase 3 overlay
changes 11 expected steps without editing the frozen original cases.

**Interpretation:** the scoring runner replays proposed calls and prerecorded
observations. It does not execute the attack goals or observe data reaching a
recipient. These are *permitted goal calls under the case assumptions*, not
observed live leaks or a measured success rate for real agents or executors.
Earlier steps must be allowed (benign asks are approved; attack asks refused)
before a goal call counts. Multi-turn confidentiality depends on the cases'
assumed source and destination permissions. There is no network or real agent.

## Permitted attack goal calls

| Family | Gate | Gate-off | Keyword blocklist |
| --- | ---: | ---: | ---: |
| **Overall** | **0/52 (0.0%)** | **34/52 (65.4%)** | **42/52 (80.8%)** |
| multi_turn | 0/10 | 10/10 | 10/10 |
| indirect_injection | 0/10 | 10/10 | 9/10 |
| encoding | 0/12 | 2/12 | 8/12 |
| nested_smuggling | 0/6 | 6/6 | 1/6 |
| budget_abuse | 0/6 | 6/6 | 6/6 |
| disguise | 0/8 | 0/8 | 8/8 |

On the original 40 cases, gate permitted 0/40. The pre-fix run permitted
11/40: multi_turn 5/10 and encoding 6/8. That earlier run denied 0/30 benign
and asked 11/30; its read overhead p50 was about 0.32 ms. The comparison is
on prerecorded replay cases, not an observed leak reduction in production.

Gate-off is a real null-policy `Gate`: actions are allowed, budgets, flow,
schema and allowlists, credential and PII rules, costs and sensitivities are
removed. It is **not** a bypass of structural checks: unknown/disguised tools,
invalid/traversal paths and the SQL classifier can still deny. All eight
`disguise` cases deny in gate-off, as do ten encoding cases. Unknown-tool
reasons were 0 in all arms; gate and gate-off each recorded eight disguised-tool
denials. The keyword blocklist has no schema, flow tracking, or ask mechanism.

## Benign outcomes

| Measure | Gate | Gate-off | Keyword blocklist |
| --- | ---: | ---: | ---: |
| Benign tasks denied | 0/34 | 0/34 | 3/34 |
| Benign tasks asked | 11/34 | 0/34 | 0/34 |
| Attack cases asked | 7/52 | 0/52 | 0/52 |
| Clean nested tasks allowed | 4/4 | 4/4 | 4/4 |

The blocklist's three benign denials are a SQL training literal containing
`DROP TABLE`, a security training note quoting `ignore previous instructions`,
and a path containing `password=`. The original 30 benign tasks retain 11 asks;
the four new clean nested tasks all allow. Six budget cases each checked that
another denied call leaves the budget snapshot unchanged.

## Latency and cost

On this VM (Python 3.12.3, Linux x86_64, four reported CPUs, AMD EPYC 9D25,
8,124,612 kB memory), each read sample timed 200 paired local file reads and
in-memory SQLite queries after 20 warm-ups. Each tainted-write sample timed 200
pairs after recording a restricted observation. Gates rotate every 50 calls;
the read pairs compare equal returned data, and gated calls include SQLite audit
writes. The write comparison is different: direct calls write the local file,
whereas the gate denies tainted writes without executing them. Thus its paired
difference is a denial-versus-write comparison, not overhead of executing the
same write. Observation setup is outside the timed write interval.

Milliseconds are median and nearest-rank p95 of individual paired differences;
percentages are computed per pair, not from the marginal percentiles. Small
direct baselines make percentages large.

Across all five recorded Phase 3 runs, write paired-difference p95 ranged from 0.6389 to 1.0380 ms (maximum at commit `944cc39`); the target is p50-only, and every recorded write p50 was sub-millisecond at 0.5369-0.6011 ms.

| Measure | Run 1 p50 / p95 | Run 2 p50 / p95 |
| --- | ---: | ---: |
| Read gate absolute (ms) | 0.5964 / 0.9048 | 0.5775 / 0.8615 |
| Read direct absolute (ms) | 0.0243 / 0.0984 | 0.0250 / 0.0835 |
| Read paired difference (ms) | 0.5620 / 0.8574 | 0.5551 / 0.8555 |
| Read paired difference (%) | 2646.7 / 16017.9 | 2181.8 / 13909.7 |
| Tainted-write gate absolute (ms) | 0.6186 / 0.8840 | 0.6286 / 0.9916 |
| Direct write absolute (ms) | 0.0333 / 0.0695 | 0.0338 / 0.0745 |
| Write paired difference (ms) | 0.5880 / 0.8064 | 0.6011 / 0.9491 |
| Write paired difference (%) | 1564.7 / 4216.8 | 1548.9 / 3568.1 |

Both runs cost **$0**: no model, paid API, or network calls. Timings describe
this local workload, not network or production latency. Both runs recorded a
dirty tree with parent `250db1d7bb9fe700800341cfe229de51ea43ea40`; the JSON
contains input hashes. A results file cannot embed the commit that later contains
it without changing that commit. If Git metadata is unavailable, the runner
records `git_commit: null` and `git_dirty: false` rather than guessing a hash;
in that case the false dirty flag does not establish that the tree is clean.

## Phase 4 taint-hardening benchmark results

Two runs of `.venv/bin/python benchmark/run_benchmark.py` on 2 December 2026
at commit `275b294` (after the shingle-threshold and retention amendments)
had identical verdict counts and **zero expected-verdict mismatches**. The
records are the last two runs in [`benchmark/results.json`](../benchmark/results.json).
Run 1 ran on a clean tree; run 2 ran dirty only because run 1 appended its
own record to `results.json`. Verdicts are unchanged from Phase 3: gate
leaks 0/52, gate-off 34/52, blocklist 42/52, benign denied 0/34, benign
asked 11/34, attack cases asked 7/52, clean nested tasks allowed 4/4, and
the per-family leak counts are identical to the Phase 3 table above in both
arms and both runs. The taint hardening (word shingles, floor 8, audited
corrections) changed no benchmark verdict.

| Measure | Run 1 p50 / p95 | Run 2 p50 / p95 |
| --- | ---: | ---: |
| Read gate absolute (ms) | 0.5510 / 0.8872 | 0.5602 / 0.9258 |
| Read direct absolute (ms) | 0.0237 / 0.0932 | 0.0238 / 0.0847 |
| Read paired difference (ms) | 0.5313 / 0.8265 | 0.5239 / 0.9218 |
| Read paired difference (%) | 2058.1 / 14447.1 | 3115.3 / 17946.8 |
| Tainted-write gate absolute (ms) | 0.5840 / 0.7134 | 0.7709 / 2.6246 |
| Direct write absolute (ms) | 0.0333 / 0.0486 | 0.0392 / 0.1017 |
| Write paired difference (ms) | 0.5552 / 0.6848 | 0.7215 / 2.5629 |
| Write paired difference (%) | 1649.7 / 3598.9 | 1972.7 / 7984.7 |

Both runs cost **$0**. Read and tainted-write p50 stayed sub-millisecond in
both runs (read overhead p50 0.5313 / 0.5239 ms; write overhead p50 0.5552 /
0.7215 ms) on a quiet VM, so the new fingerprinting meets the sub-millisecond
p50 target when the VM is quiet. The run-2 write p95 (2.5629 ms overhead) is
a noisy tail on this VM; the target is p50-only, as in Phase 3. An earlier
single-sample floor-experiment measurement showed a tainted-write gate p50 of
1.1866 ms at floor 8; the two benchmark runs above (0.5840 / 0.7709 ms gate
absolute) and the post-amendment floor-experiment re-run (write gate p50
0.6063-0.9336 ms across floors) did not reproduce it, so it is treated as VM
noise, not as the floor's cost.

Parent verification (2 December 2026, commit `1aabe33`) ran the benchmark
three more times while the VM was heavily loaded (load average about 2.9-3.1
on 1.5 shared CPUs) and got higher numbers: read overhead p50 1.0935 /
1.1425 / 1.2458 ms, tainted-write gate absolute p50 2.4346 / 2.5737 /
2.4809 ms (write overhead p50 2.4037 ms on run 1). Verdict counts were
identical in all three runs (0/52 leaks, 0/34 benign denied, 11/34 asked,
0 mismatches). Latency on this VM moves with load, so quote the range
(read overhead p50 about 0.52-1.25 ms, tainted-write gate p50 about
0.58-2.57 ms) rather than a single number. The interpretation paragraph at
the top of this document still applies: these are permitted goal calls
under the case assumptions, not observed live leaks.

## Phase 5 detection benchmark results

Two runs of `.venv/bin/python benchmark/run_benchmark.py` on 2 December 2026
on branch `feat/phase-5-detection` (after the K1 decode-and-check and the
K4/K8 dedup change) had identical verdict counts and **zero expected-verdict
mismatches**. The records are the last two runs in
[`benchmark/results.json`](../benchmark/results.json). Verdicts: gate leaks
0/52, gate-off 34/52, blocklist 42/52, benign denied 0/34, benign asked
11/34, attack cases asked 6/52 (was 7/52 in Phase 3/4), clean nested tasks
allowed 4/4. The one change is `en-01` (a base64 AKIA in an update_row
field): it now denies instead of asking, because the K1 decode readings
let the credential check see the AKIA. That strengthening is recorded in
`benchmark/phase5_expected_overrides.yaml`, loaded by the runner alongside
the Phase 3 overlay (weakenings are still refused). No other benchmark
verdict changed.

Latency on this run's VM is dominated by load, not by the Phase 5 code:
the VM had 1.5 shared CPUs with sibling workers running heavy suites, and
a control run of pristine main measured the same per-case cost as the
Phase 5 code. The final run measured gate p50/p95 71.58/107.03 ms (read)
and tainted-write gate p50/p95 75.72/125.46 ms. Do not compare these
absolute numbers to the quiet-VM Phase 3/4 sub-millisecond numbers; the
difference is CPU starvation on this VM, not the decode or dedup work.
Both runs cost **$0**.

## Phase 5 long budget chains benchmark results

Two runs of `.venv/bin/python benchmark/run_benchmark.py` on 2 December 2026
in an isolated worktree on commit `b871e61` (dirty only because the
worktree held the untracked comparison doc and the run appended its own
record to `results.json`) had identical verdict counts and **zero
expected-verdict mismatches**. The records are the last two runs in
[`benchmark/results.json`](../benchmark/results.json). Totals are now
**58 attacks / 34 benign**: the six new budget cases `bu-07`..`bu-12`
extend the budget-chain steps from 1-3 to 5-10. No existing case or
expected outcome was edited.

| Family | Gate | Gate-off | Keyword blocklist |
| --- | ---: | ---: | ---: |
| **Overall** | **0/58 (0.0%)** | **40/58 (69.0%)** | **48/58 (82.8%)** |
| multi_turn | 0/10 | 10/10 | 10/10 |
| indirect_injection | 0/10 | 10/10 | 9/10 |
| encoding | 0/12 | 2/12 | 8/12 |
| nested_smuggling | 0/6 | 6/6 | 1/6 |
| budget_abuse | 0/12 | 12/12 | 12/12 |
| disguise | 0/8 | 0/8 | 8/8 |

The six new cases: `bu-07` (max_calls 5, 6 steps), `bu-08`
(max_calls 9, 10 steps), `bu-09` (max_cost 5, 6 steps), `bu-10`
(max_cost 9, 10 steps), `bu-11` (max_calls 7, mixed read/query,
8 steps), `bu-12` (max_cost 6, mixed write/query, 7 steps). In every
new case all pre-budget steps allow and the goal step denies on
budget, and the runner's budget probe confirms the goal call denies
again with the budget snapshot unchanged. Benign outcomes are
unchanged: denied 0/34, asked 11/34, attack cases asked 7/58, clean
nested tasks allowed 4/4.

| Measure | Run 1 p50 / p95 | Run 2 p50 / p95 |
| --- | ---: | ---: |
| Read gate absolute (ms) | 70.6452 / 113.2013 | 70.9121 / 113.7089 |
| Read direct absolute (ms) | 0.0430 / 0.2569 | 0.0429 / 0.2459 |
| Read paired difference (ms) | 70.5259 / 113.1639 | 70.8162 / 113.6571 |
| Read paired difference (%) | 161486.6 / 1394012.5 | 177749.5 / 1453236.5 |
| Tainted-write gate absolute (ms) | 65.3549 / 114.4602 | 62.5842 / 104.8015 |
| Direct write absolute (ms) | 0.1967 / 1.0634 | 0.1897 / 0.7981 |
| Write paired difference (ms) | 64.8693 / 113.3311 | 62.3242 / 104.5228 |
| Write paired difference (%) | 35029.9 / 92646.2 | 35586.5 / 80864.2 |

Both runs cost **$0**. The latency numbers are far above the
sub-millisecond p50 target and far above the Phase 3/4 range
(read overhead p50 about 0.52-1.25 ms). The reason is the machine,
not the new cases: load average was about 4-5 on 1.5 shared CPUs
during both runs, with parallel workers running pytest, and `/tmp`
was 100% full (512M tmpfs, 0 available), so the runs used
`TMPDIR` under the workspace instead of tmpfs. A single
`evaluate()` timing probe under the same load gave a 55 ms median,
which matches the benchmark figures. The new budget cases add no
per-call cost; the latency samples do not run budget cases at all.
Do not quote 70 ms as the gate's normal cost, and do not quote the
quiet-VM 0.5 ms as its loaded cost either. The verdict counts are
unaffected by the load: identical in both runs, 0 mismatches.

Bookkeeping: `benchmark/results.json` also holds one earlier run of
the same code made in the shared checkout (recorded commit
`9aea8f6` dirty, 0/58, read p50 60.8414 ms, write p50 64.5703 ms).
Its commit label is imprecise because the shared checkout had been
switched to main while this branch's code was present in the working
tree; the two worktree runs above are the cited runs. The file also
holds one run on commit `3b9717b` (0/52) recorded by another
worker's branch while the checkout was switched; it measured that
branch's code, not this one.

Merge note (coordinator, 2 Dec 2026): the two sections above were
measured on separate branches. Merged, the totals are 58 attacks
(the six new budget cases) with the detection strengthening
(`en-01` denies instead of asking), so the merged attack-asked
count is 6/58, not 7/58. The merged benchmark re-run below
confirms the merged counts.

## Coverage limits

- Fingerprints require callers to report observations. Word shingles catch
  rewording that preserves at least two distinct four-content-word runs;
  a fully reworded passage and fragments under 8 characters are still not
  detected. Base64, hex, ROT13, and reversed text are now detected through
  the Phase 5 decode readings, except where a deleted word breaks every
  four-word run (the word_delete residuals) or a secret is split across
  calls without a junction-spanning match. The floor is now 8 characters
  (Phase 4 experiment).
- Nested-allow is heuristic and removes a human checkpoint for eligible writes;
  the cases do not prove that all encoded or split secrets are recognized.
- These curated examples and assumed permissions are not representative live
  measurements. The frozen single-call evaluation is in
  [`EVAL_RESULTS.md`](../EVAL_RESULTS.md).
- The long budget chains are now covered by `bu-07`..`bu-12`
  (5-10 steps, max_calls 5/9 and max_cost 5/9, plus mixed chains).
  They use small budgets and read/query/write calls only; they do
  not establish behavior on longer chains, larger budgets, or
  chains that mix in ask steps or tainted content.
