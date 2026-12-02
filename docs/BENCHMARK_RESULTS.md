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

Across all five recorded Phase 3 runs, write paired-difference p95 ranged from 0.6389 to 1.0380 ms (maximum at commit `944cc39`); the target is p50-only, and every recorded write p50 was sub-millisecond at 0.5369–0.6011 ms.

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

## Coverage limits

- Fingerprints require callers to report observations and do not detect
  paraphrases, short fragments, base64 or all possible transformations.
- Nested-allow is heuristic and removes a human checkpoint for eligible writes;
  the cases do not prove that all encoded or split secrets are recognized.
- These curated examples and assumed permissions are not representative live
  measurements. The frozen single-call evaluation is in
  [`EVAL_RESULTS.md`](../EVAL_RESULTS.md).
- The plan's long budget chains conflict with its 1–3 step bound. These cases
  use small budgets; they do not establish behavior on long chains.
