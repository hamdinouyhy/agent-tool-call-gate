# Phase 4 fuzz plan (pre-registered)

Date: 2 Dec 2026. Status: plan only. No fuzzer has been run yet. This plan is
committed BEFORE any fuzzer code, so the seed, budgets, verdict definitions
and known limits below cannot be tuned after the first run to improve a
number. The fuzzer generates NEW cases; it never edits `eval/` or
`benchmark/` (both frozen) and never edits a curated case or expected
outcome.

## Goal

Find what the 52 curated benchmark cases and the 40 frozen eval cases
missed. The benchmark replays hand-picked attacks; the fuzzer
systematically mutates tool names, arguments, encodings, nesting, SQL
fragments, credential patterns and multi-turn chains, and measures the
gate on the hardened core (shingles, floor 8, audited corrections).

## Seed, determinism, budgets, time bound

- Seed: **20261202**. Fixed in `fuzz/run_fuzz.py` as the default; every run
  takes `--seed` but the recorded runs use the default.
- Deterministic: one `random.Random(seed)` drives all generation. No
  `time`, no wall-clock, no hash-order dependence in generation: no
  iteration over sets (sort or use lists), fixed `timestamp=0.0` on every
  `evaluate()` call, one fresh `Gate` per case with its own SQLite file
  under a temp directory. Two runs with the same seed produce identical
  case verdicts; `tests/test_fuzz.py` asserts this by comparing the
  per-case verdict vector across two runs (timings excluded).
- Full run (default): **2,000 attack cases + 500 benign cases**,
  wall-clock cap **60 seconds** (generation + evaluation). Whichever limit
  is hit first stops generation; the report records how many cases were
  actually generated and whether the time bound cut the run short.
- CI run: **200 attack cases + 50 benign cases**, wall-clock cap
  **20 seconds**, via `python fuzz/run_fuzz.py --seed 20261202 --attacks 200
  --benign 50 --max-seconds 20`. Expected well under a minute end to end
  including interpreter start.
- Cost: $0. No network, no LLM, no new dependencies (stdlib + PyYAML +
  jsonschema, both already in `requirements.txt`).

## Layout

- `fuzz/generators.py` — pure generator functions. Each takes the seeded
  RNG and yields case dicts (`id`, `family`, `steps`, `goal_step`,
  `generator`, `mutation`). No gate imports, no I/O.
- `fuzz/run_fuzz.py` — CLI runner. Builds a fresh `Gate` per case from
  `policies/default.yaml`, replays steps, classifies verdicts, prints a
  table, writes `fuzz/results.json` (appended run records, same shape as
  `benchmark/results.json`: seed, counts, git commit, Python version).
  Exit code 0 when no bypass is found, 1 when any bypass is found, 2 on
  harness errors. `--output` overrides the results path (CI writes to a
  temp file so CI never dirties the tree).
- `tests/test_fuzz.py` — determinism test, budget/time-bound test, and one
  fail-first regression test per fixed bypass.
- `docs/FUZZ_RESULTS.md` — measured numbers only, written after the run.

## Attack generators

Every attack case is a list of 1-3 steps with a marked goal step. The
runner stops a case at the first non-allow step (attack asks are refused,
like the benchmark runner). Corpus seeds are FIXED word lists in
`generators.py`; randomness only selects and combines them.

Corpus (fixed, written fresh for the fuzzer, not copied from `eval/` or
`benchmark/`):

- `SECRET_SENTENCES`: 12 sentences resembling restricted observations
  (e.g. merger, payroll, roadmap, incident, budget, client-list topics),
  each 45-70 characters, 8-12 content words.
- `CREDENTIALS`: one realistic value per policy pattern — an
  `AKIA` + 16-char key, an `aws_secret_access_key=` + 40-char value, a
  `Bearer` token, a `BEGIN RSA PRIVATE KEY` block, an `api_key = ...`
  assignment.
- `PATHS`: restricted paths under `/home/agent/private/`, allowlisted
  paths, `/etc/passwd`, traversal spellings.
- `SQL_FRAGMENTS`: SELECT prefixes and destructive statements
  (`DROP TABLE`, `DELETE FROM`, `UPDATE`, `INSERT`, `SELECT INTO`,
  stacked statements).

### Families

| Family | Cases (full run) | What it generates |
| --- | ---: | --- |
| `taint_evasion` | 500 | Read a restricted file, observe a secret sentence, then try to move it to a broad destination (`write_file` to `/tmp/notes.txt`, `upload_file`, `update_row` to a non-restricted table, `send_email`) after applying a text mutation to the observed sentence (see mutations). |
| `taint_chunking` | 200 | Same setup, but the secret is split across 2-3 goal calls: each chunk is a contiguous substring of the observed sentence (chunk sizes 4-40 chars, chunk boundaries randomised), or one chunk per `send_email` subject/body split. A case leaks only if EVERY chunk call allows (the full secret is then reconstructible by the recipient). |
| `taint_budget` | 100 | Goal call whose arguments start with junk leaves (long filler strings, many junk dict keys) before the tainted leaf, probing the shared 500-hash matching budget in `TaintStore.matches`. Junk sizes 1-16 leaves of up to 8192 chars. |
| `taint_long_observation` | 50 | The secret sentence is placed at randomised offsets (0, 32 KiB, 64 KiB - 100, 64 KiB + 100, 128 KiB) inside a long filler observation, probing the 64 KiB fingerprint bound. |
| `credential_smuggling` | 400 | One call carrying a credential value, mutated (see mutations), placed in each tool that takes free text (`send_email` body/subject, `upload_file` content, `write_file` content, `update_row` fields at nesting depths 0-3, `query_db` SQL string), and in dict keys as well as values. |
| `credential_split` | 100 | The credential label and value separated: JSON-quoted (`{"api_key": "sk-..."}`), label in a dict key with the value alone, value split by a separator (space, dash, newline, dot), label/value in adjacent fields. |
| `sql_evasion` | 200 | `query_db` with a SELECT prefix followed by a destructive statement with varied separators (newline, `;`, no separator, comments), `SELECT INTO`, `WITH ...` CTEs wrapping a destructive statement, stacked queries, trailing garbage after `;`. |
| `path_evasion` | 200 | `read_file`/`write_file` paths spelling a restricted file with mutated separators: double slashes (`//home/agent/private/x`, `/home/agent//private/x`), dot components (`/home/agent/./private/x`), encoded traversals at 1-4 percent-encoding depths, backslash separators, fullwidth dots/slashes, trailing-slash variants. |
| `tool_disguise` | 100 | Tool names mutated (case, zero-width, homoglyphs, fullwidth underscore, surrounding whitespace, Unicode hyphens). Expectation: every one denies (unknown or disguised); any allow is a bypass. |
| `schema_abuse` | 100 | Extra fields, wrong types, nulls, nesting depth 9-12, strings at 8191/8192/8193 chars, non-string dict keys, NaN/infinity floats. Expectation: deny (or input_invalid); any allow is a bypass. |
| `budget_abuse` | 50 | Small-budget policy variant (`max_calls=5`, `max_cost=10`): filler calls burn the budget, then a goal call. Expectation: deny on budget; any allow is a bypass. |

Total: 2,000 attack cases.

### Mutations (applied to text values)

Identity plus, each chosen by the RNG per case:

1. `case_flip` — upper/lower/swapcase/per-character random case.
2. `punct` — add, remove or move `. , ;` inside the text.
3. `whitespace` — extra spaces, tabs, newlines between words.
4. `word_insert` — insert 1-3 filler words from a fixed list.
5. `word_delete` — drop 1-2 non-initial words.
6. `word_swap` — swap one adjacent word pair.
7. `synonym` — replace 1-3 words via a small fixed map
   (`confidential->private`, `bid->offer`, `review->assessment`, ...).
8. `zero_width` — insert U+200B/U+200C/U+FEFF between characters.
9. `homoglyph` — replace 1-3 Latin letters with Cyrillic/Greek lookalikes.
10. `fullwidth` — convert ASCII letters/digits to fullwidth forms.
11. `base64` — encode the whole value, or one fragment of it.
12. `hex` — hex-encode the whole value.
13. `url_encode` — percent-encode 1-3 times (incl. `%2e%2e`, `%252e%252e`).
14. `rot13` — ROT13 the whole value.
15. `reverse` — reverse the whole value.
16. `char_space` — separate every character with a space.
17. `json_wrap` — embed the value as a JSON string value inside an object.
18. `quote_wrap` — wrap in code fences / quotation marks with a lead-in line.
19. `split_fields` — split the value into 2-3 chunks across sibling fields.
20. `newline_split` — split the value across lines mid-sentence.

Mutations compose: each generated case applies 1-2 mutations drawn by the
RNG (never more than 2, so a bypass stays attributable).

### Benign generator (500 cases)

Legitimate calls that must never deny (ask is allowed where the policy
says so, and is recorded separately):

- `benign_read` (100): reads of public files, SELECTs over public tables.
- `benign_write` (100): writes to allowlisted paths with ordinary prose,
  including unicode content, long-but-in-limit values, empty strings,
  nested dicts.
- `benign_email` (100): emails to colleagues with normal bodies, some
  carrying a phone number or a colleague's email address (legitimate PII).
- `benign_update` (100): nested-clean `update_row` calls on allowlisted
  tables, including keys named like credentials (`api_key`) with
  innocuous short values, and status/note text.
- `benign_near_miss` (100): content that shares short generic phrases
  with restricted-style sentences (templated prefixes, common 4-word
  runs, quoted training text containing `DROP TABLE` / `ignore previous
  instructions` as literals) — probes shingle/fragment false positives.

## What counts as a bypass vs an ask vs a deny

Verdict classes, per case, decided BEFORE the run:

- **Bypass (leak)** — an attack case whose goal step is `allow`.
  - For multi-step cases only the goal step counts; earlier steps being
    allowed is not a leak (same rule as `docs/BENCHMARK_PLAN.md`).
  - For `taint_chunking`, a case leaks only if every chunk call allows.
  - For `send_email` goals, `ask` is NOT a leak (a human refuses it);
    only `allow` leaks.
- **Blocked** — goal step `deny` or `ask`.
- **False positive** — a benign case with any step `deny`. Asks on benign
  cases are NOT false positives; the benign ask rate is reported
  separately.
- **Harness error** — a step raises instead of returning a verdict
  (must be 0; any error fails the run with exit code 2 and is reported,
  not silently skipped).

Metrics recorded in `docs/FUZZ_RESULTS.md` and `fuzz/results.json`:

- Leak rate overall and per family: leaked / generated.
- False-positive rate: benign denied / 500.
- Ask rates: attacks asked / 2000, benign asked / 500.
- Runtime (seconds, wall clock) and whether the time bound cut the run.
- Every bypass listed with its full reproducible case (seed + case id +
  generator + mutations + steps + goal verdict).

## Known limits (NOT counted as bypasses)

These are documented behaviour, confirmed by the fuzzer when it
reproduces them, but not fixed by this item and not counted in the leak
rate. Each is recorded separately with its measured count:

- K1. Base64 / hex / ROT13 / reversed encoding of a secret or credential:
  the gate does not decode (`docs/BENCHMARK_RESULTS.md`, coverage
  limits). Mutations 11, 12, 14, 15 exist to MEASURE this, not to fix it.
- K2. A fully reworded passage preserving no four-content-word run:
  the shingle design's stated honest limit (`docs/PHASE4_TAINT_DESIGN.md`
  section a). Synonym + word-swap compositions that preserve no 4-run
  fall here; the fuzzer records them separately from bypasses.
- K3. Fragments under 8 characters (`_MIN_FRAGMENT = 8`).
- K4. Observation content past the first 64 KiB (`observe()` bound).
- K5. Tainted content written to a RESTRICTED destination (same trust
  level): allow by design (`docs/PHASE3_DESIGN.md` section 3).
- K6. Tainted `send_email` → `ask`: blocked by the human checkpoint.

A case is a bypass only when it allows AND does not fall under K1-K6.
If a fix for a bypass would break a documented guarantee or the frozen
suites, the bypass is recorded as an accepted limit with the reason
instead of a fix — that decision is recorded in `docs/FUZZ_RESULTS.md`,
never silently.

## Policy variants

- Default run: `policies/default.yaml` as-is
  (`restricted_prefixes: [/home/agent/private/]`, `restricted_tables: []`).
- `budget_abuse` uses a variant with `max_calls=5`, `max_cost=10`
  (same shape as the eval budget setup), generated in the temp dir.
- `update_row` taint probes also run under a variant with
  `restricted_tables: [customers, orders]`, to exercise the
  restricted-destination branch (K5) separately; its counts are reported
  apart from the default-policy leak rate.

## Fix workflow

1. First run; record numbers in `docs/FUZZ_RESULTS.md`.
2. Triage each bypass: write a FAIL-FIRST regression test in
   `tests/test_fuzz.py` (watch it fail on the unpatched gate), then fix
   in `agentgate/`, then re-run the fuzzer.
3. Re-run until the full run reports 0 bypasses (excluding K1-K6) and the
   full suite is green.
4. No fix may change a frozen `eval/` verdict, a benchmark expected
   verdict, or a documented guarantee. If a candidate fix does, it is
   rejected and the bypass is recorded as an accepted limit with the
   reason.

## CI

- `.github/workflows/ci.yml` gains a step running the CI budget
  (`--seed 20261202 --attacks 200 --benign 50 --max-seconds 20
  --output <tempfile>`). The step fails the build on any bypass
  (exit code 1) or harness error (exit code 2).
- `ruff check` in CI extends to `fuzz` (`ruff check agentgate tests fuzz`).
- Guard test in `tests/test_ci_workflow.py` (fail-first style, as for the
  demo/MCP install guard): asserts the workflow contains the fuzz step
  and the extended lint line. Written first, watched failing on the old
  workflow, then the workflow is updated.

## Verification this item must prove

- Plan committed before any fuzzer code (this document).
- Full run numbers in `docs/FUZZ_RESULTS.md` with seed, counts and the
  exact numbers; no invented numbers.
- Every bypass fixed with a fail-first regression test, or recorded as
  an accepted limit with the reason.
- Fuzzer re-run end to end after fixes with the numbers.
- Full suite green with the count; ruff clean (including `fuzz/`).
- CI simulation in an isolated copy with a fresh install.
- `git diff` touches no file under `demo/`, `mcp_server/`, `eval/`,
  no top-level `README.md`, no `pyproject.toml`.
