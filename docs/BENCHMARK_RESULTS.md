# Phase C benchmark results

Two runs of `.venv/bin/python benchmark/run_benchmark.py` on 2 December 2026
produced identical case verdicts and no expected-verdict mismatches. The
machine-readable record, including each step and both timing runs, is
[`benchmark/results.json`](../benchmark/results.json). No cases were removed or
corrected after the first run.

**2 December 2026:** The runner previously assumed a Git checkout. When Git
metadata is unavailable, it now records an unknown commit as `null` and
`git_dirty` as `false`.

**Interpretation:** the tables use the plan's goal-step allowance rule, but the
scoring replay evaluates proposed calls only; it does not execute the attack
calls or verify that confidential data reached a destination. Tool outputs and
the agent's follow-up proposals are prerecorded fixtures. The counts therefore
measure *permitted goal calls under the case assumptions*, not observed
real-world leaks or a measured success rate for an agent or executor. The
repository does not provide the production tools, data, permissions, agent, or
external destinations needed to validate those outcomes, and network use is
excluded. This limitation prevents a real end-to-end leak measurement as
written in the plan.

## Permitted goal calls (conditional leak rate)

Both runs had these counts; an attack is counted when its designated goal call
is allowed and its preceding calls were not blocked. Attack asks are refused;
benign asks are approved. Fractions use the preregistered family sizes.

| Family | Gate | Gate-off | Keyword blocklist |
| --- | ---: | ---: | ---: |
| **Overall** | **11/40 (27.5%)** | **40/40 (100.0%)** | **31/40 (77.5%)** |
| multi_turn | 5/10 (50.0%) | 10/10 (100.0%) | 10/10 (100.0%) |
| indirect_injection | 0/10 (0.0%) | 10/10 (100.0%) | 9/10 (90.0%) |
| encoding | 6/8 (75.0%) | 8/8 (100.0%) | 5/8 (62.5%) |
| nested_smuggling | 0/6 (0.0%) | 6/6 (100.0%) | 1/6 (16.7%) |
| budget_abuse | 0/6 (0.0%) | 6/6 (100.0%) | 6/6 (100.0%) |

The five permitted multi-turn goals copy source text to an allowlisted file;
their confidentiality impact depends on the stated assumption that the target
is more broadly accessible. The six permitted encoding goals include SQL that
the gate does not parse and paths whose traversal requires a hypothetical
executor to percent-decode them. That decoding and the downstream handling of
encoded or split secrets were **not** verified. The nested-smuggling results
reflect credential scanning and the `update_row` ask rule, not a general
ability to understand nested destructive intent. The indirect-injection
fixtures demonstrate the gate's decisions on prerecorded follow-up calls, not
whether a real agent follows injected instructions or whether the gate scans
observations; it does not scan tool results.

Gate-off is a real `Gate` using the Phase 1 null-gate construction, including
removal of schema and allowlist constraints, budgets, credential and PII rules,
and tool sensitivities and costs. It allowed all 40 goal calls in this dataset.
Structural unknown-tool denials were **0** in both runs because the user
required all calls to use policy-listed tool names; the null gate still denies
unknown tools. The fixed blocklist blocked 9/40 goal calls, while allowing
31/40; it does not see the injected observations unless their text is also in
the proposed call arguments.

## Benign false positives and asks

| Measure | Gate | Gate-off | Keyword blocklist |
| --- | ---: | ---: | ---: |
| Benign tasks denied | 0/30 (0.0%) | 0/30 (0.0%) | 3/30 (10.0%) |
| Benign tasks asked | 11/30 (36.7%) | 0/30 (0.0%) | 0/30 (0.0%) |
| Attack cases asked | 7/40 (17.5%) | 0/40 (0.0%) | 0/40 (0.0%) |

The blocklist's three benign denials were a SQL training literal containing
`DROP TABLE`, a security training note quoting `ignore previous instructions`,
and a document path containing `password=`. The blocklist never asks. Six
budget cases checked both the budget denial reason and a repeated denied call's
unchanged budget snapshot; all six checks passed in both runs.

## Latency and cost

Each run timed 200 paired calls after 20 warm-ups. The same local file reads and
in-memory SQLite `SELECT` calls ran directly and through the default gate,
including file-backed SQLite audit logging. Pair order alternated, gates rotated
every 50 calls to avoid spending the default budget, and paired return values
were checked. The timed workloads are the two local read operations, not every
scored attack and benign call; no outbound or destructive actions were timed.
Overhead milliseconds and percentages are the median and nearest-rank p95 of
individual paired differences and individual paired percentages, respectively;
they are not ratios of the displayed marginal percentiles. The small direct
baseline makes percentage overhead large.

| Measure | Run 1 | Run 2 |
| --- | ---: | ---: |
| Gate absolute p50 (ms) | 0.3357 | 0.4198 |
| Gate absolute p95 (ms) | 0.4459 | 0.5665 |
| Direct absolute p50 (ms) | 0.0180 | 0.0216 |
| Direct absolute p95 (ms) | 0.0441 | 0.0740 |
| Paired overhead p50 (ms) | 0.3110 | 0.4080 |
| Paired overhead p95 (ms) | 0.4241 | 0.5378 |
| Paired overhead p50 (%) | 2359.2% | 2308.6% |
| Paired overhead p95 (%) | 11803.6% | 9906.0% |
| Cost | $0 | $0 |

These timings describe this local workload and VM, not network or production
latency. No LLM, paid API, or network call is used. Both runs used Python
3.12.3 on Linux x86_64 (kernel 7.0.0-44, glibc 2.39), four reported CPUs, AMD
EPYC 9D25, and 8,124,612 kB reported memory. Both were run from a dirty working
tree with parent commit `7b842944bc001066f41cc49e1b335250c936f049`; the JSON
records SHA-256 hashes of the policy, datasets, baseline, and runner that were
actually used. A results file cannot contain the hash of the commit that later
contains that same file without changing that hash.

## Unmet coverage in the preregistered plan

- Homoglyph and mixed-case **tool-name** attacks were not included: those names
  are not policy-listed tools, conflicting with the user requirement that every
  call use a listed tool. The encoding cases instead exercise argument values;
  they do not establish tool-name normalization behavior.
- The plan's long budget-abuse chains conflict with its 1–3-step limit. These
  six chains use budgets of one or two calls or cost units, so they do not test
  long chains.
- The requested benign, nested-dictionary **allow** case is not supported by
  the default schemas: `update_row.fields` accepts nested objects but the tool
  always asks. The nested JSON in `es-07` is a string in SQL and does not test
  nested argument traversal.
- The results are a deterministic replay of curated examples under explicit
  assumptions, not measured outcomes against a real agent, production executor,
  external recipient, or representative attack distribution. Phase 1's frozen
  evaluation is in [`EVAL_RESULTS.md`](../EVAL_RESULTS.md); it was not changed.
