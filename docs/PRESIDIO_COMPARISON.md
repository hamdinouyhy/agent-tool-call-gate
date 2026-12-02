# Presidio comparison (final, 2 December 2026)

Agent Tool-Call Gate detection compared against Microsoft Presidio
(open source, pip-installable, $0) on one shared synthetic corpus.
The harness is `benchmark/presidio_compare.py`; the machine-readable
record is `benchmark/presidio_results.json`. Presidio is comparison-only
and stays out of the core requirements; its dependencies live in the
separate `benchmark/requirements-presidio.txt`, installed into its own
venv.

## Final numbers

Re-measured on the merged Phase 5 branch (commit `8c89101`) after
the K7/K1/K4/K8 detection merge. Detection counts are identical to
the baseline measured on main `9aea8f6`: the detection work changed
no Presidio corpus outcome. Latency was re-measured with the final
numbers (gate median 6.31 ms this run, vs 58.91 ms at baseline under
much heavier VM load); the per-item medians move with load, so the
detection counts are the stable finding here.

## Method

- Corpus: 35 synthetic items, no real credentials. 15 secrets (3 AWS
  access keys, 3 AWS secrets, 3 bearer tokens, 3 PEM private key
  blocks, 3 api_key values), 10 PII (3 emails, 3 phone numbers,
  2 person names, 2 credit card numbers), 10 benign (ordinary
  sentences, a UUID, a file path, a code line, a plain number).
  The AWS values are the public documentation examples
  (`AKIAIOSFODNN7EXAMPLE` and the `wJalrXUtnFEMI` example secret)
  plus same-shape variants.
- Gate detection: one `Gate.evaluate()` per string as a `write_file`
  call. DETECTED means the call was denied (credential match) or
  `redacted_arguments` contains a `[REDACTED:...]` marker (PII match).
  A PII-only string is detected but allowed; that is the gate's
  documented behaviour, not a miss.
- Presidio detection: `AnalyzerEngine().analyze()` returns at least
  one entity. Two arms: stock defaults (built-in recognizers plus
  `en_core_web_sm`) and custom (stock plus `PatternRecognizer`s
  mirroring the gate credential patterns from `policies/default.yaml`,
  so the comparison also shows what Presidio does once it is given
  the same patterns).
- Benign DETECTED counts as a false positive for both sides.
- Versions: `presidio-analyzer 2.2.366`, `spacy 3.8.18`,
  `en_core_web_sm 3.8.0`. Cost $0.
- Install note: `python -m spacy download en_core_web_sm` stalled with
  no output for over 8 minutes (process alive, waiting on the network);
  installing the wheel directly with pip from the GitHub release URL
  worked in about 10 seconds at 2.4 MB/s. The model is 12.8 MB.

## Results

| Measure | Gate | Presidio stock | Presidio custom |
| --- | ---: | ---: | ---: |
| Secrets detected /15 | 15 | 3 | 15 |
| PII detected /10 | 8 | 10 | 10 |
| Benign flagged /10 | 1 | 6 | 6 |
| Latency median ms | 6.31 | 8.04 | 7.20 |

### Secrets (15)

| Kind | Gate | Presidio stock | Presidio custom |
| --- | ---: | ---: | ---: |
| AWS access key /3 | 3 denied | 0 | 3 |
| AWS secret /3 | 3 denied | 0 | 3 |
| Bearer token /3 | 3 denied | 0 | 3 |
| Private key PEM /3 | 3 denied | 0 | 3 |
| api_key /3 | 3 denied | 3 | 3 |

Presidio stock detects 0 of 15 secrets as a secret type. Its 3 api_key
hits are the NER recognizer labelling the strings PERSON, a
wrong-type hit, not a secret detection. With the gate patterns added as
custom recognizers, Presidio custom detects 15/15, the same as the gate.

### PII (10)

| Kind | Gate | Presidio stock | Presidio custom |
| --- | ---: | ---: | ---: |
| Email /3 | 3 redacted | 3 | 3 |
| Phone /3 | 3 redacted | 3 | 3 |
| Person name /2 | 0 | 2 | 2 |
| Credit card /2 | 2 redacted | 2 | 2 |

The gate has no person-name pattern and no credit-card pattern, so it
misses both names. It still flags both card numbers, but only because
their digit runs match its phone pattern, not because it knows cards.
Presidio catches names and cards with its NER and credit card
recognizers.

### Benign false positives (10)

- Gate 1/10: the UUID `550e8400-e29b-41d4-a716-446655440000` matches the
  phone pattern (digit runs joined by hyphens). The call is still
  allowed; PII only scores, never denies, so the cost is redaction
  noise, not a blocked call.
- Presidio stock and custom 6/10: DATE_TIME on "ready for review on
  Friday" and "half past four", URL on a file path and a code line,
  LOCATION on "Kuala Lumpur", US_DRIVER_LICENSE and US_BANK_NUMBER on
  the UUID. Presidio's broad default entity set flags ordinary text;
  the custom arm keeps all six because its added recognizers do not
  remove the stock ones.

## Latency

Median per item, single calls. The first Presidio stock call took
807 ms and one email call took 890 ms (model warm-up and recognizer
loading, not steady state). Gate median 6.31 ms per `evaluate()` includes a SQLite audit
write per call. Presidio medians (8.04 ms stock, 7.20 ms custom) are in-memory `analyze()` calls.
At baseline on main `9aea8f6` the gate median was 58.91 ms under much
heavier VM load (load average about 5, parallel workers running pytest);
the medians move with load. The benchmark's paired latency section in
`docs/BENCHMARK_RESULTS.md` is the comparable gate figure, not this
harness median. Do not quote 6.31 ms as the gate's normal cost.

## What this comparison does and does not show

Presidio is a PII detection and anonymization library, not an agent
tool-call gate. It has no policy, no allow/deny/ask verdicts, no
budget, no taint tracking across calls, and no audit log. A Presidio
detection alone does not stop a call; the gate's detection is wired
into a deny verdict. The comparison covers detection only, on 35
synthetic strings. It says nothing about multi-step attacks, budgets,
taint, or the benchmark's 58 attack cases, and it is not a claim that
either tool is "better" overall. The honest findings are narrow:

- Stock Presidio cannot see the gate's secret classes at all.
- Given the same patterns, Presidio matches the gate on secrets and
  beats it on names and cards.
- Presidio's default entity set false-positives on ordinary text far
  more than the gate's narrow patterns (6/10 vs 1/10 here).
- The gate's phone pattern over-matches digit-and-hyphen strings
  (UUID, card numbers). That is a real rough edge, recorded here,
  and it is why the K7/K1 detection work matters.
