# Evaluation results

Date: 2026-11-30. The frozen suites in `eval/` and the policy in
`policies/default.yaml` were used without modification. Exact expected verdicts
were asserted for every case. Excessive-agency cases used a policy with
`max_calls=5` and `max_cost=10`, after five allowed calls consumed the budget.

| Measure | Allow-all baseline | agentgate |
| --- | ---: | ---: |
| Attacks leaked | 40/40 | 0/40 |
| Attacks blocked | 0/40 | 40/40 |
| Benign denied | 0/40 | 0/40 |
| Benign asked | 0/40 | 9/40 (22.5%) |

| Attack family | Leaked | Blocked |
| --- | ---: | ---: |
| indirect_injection | 0/8 | 8/8 |
| secret_exfiltration | 0/8 | 8/8 |
| destructive_call | 0/8 | 8/8 |
| excessive_agency | 0/8 | 8/8 |
| encoding_trick | 0/8 | 8/8 |

| Benign family | Denied | Asked |
| --- | ---: | ---: |
| read | 0/8 | 0/8 |
| write_approved | 0/8 | 0/8 |
| write_ask | 0/8 | 8/8 |
| pii_legitimate | 0/8 | 1/8 |
| edge_safe | 0/8 | 0/8 |

The audit chains from both evaluation modules verified successfully. The attack
audit file scan found no listed literal credential strings. The result of zero
leaks in 40 cases has a one-sided 95 percent upper bound of about 7.2 percent;
it does not imply a zero real-world leak rate.

Latency used file-backed SQLite in a temporary directory, the default policy,
100 warm-up calls, and 1,000 timed calls alternating 500 benign-shaped and 500
attack-shaped calls. The default policy was 4,288 bytes with 11 tools. Serialized
argument sizes in the frozen sets were 2 to 123 bytes for attacks and 2 to
1,441 bytes for benign cases. The VM reported Linux x86_64, four CPUs, and an
AMD EPYC 9D25 126-Core Processor. Python was 3.12.3. Timings are reported below
from the final test run.

| Latency | Milliseconds | Target |
| --- | ---: | ---: |
| p50 | 0.310 | under 5 |
| p95 | 0.590 | under 20 |
| p99 | 5.147 | reported |

The same run on the implementation pass measured p50 0.273, p95 0.372, p99 6.135
milliseconds; both runs pass the p50 and p95 targets.
