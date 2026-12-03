# OSS-Fuzz application draft — agent-tool-call-gate (NOT SUBMITTED)

## What the project is

`agent-tool-call-gate` (`agentgate`, PyPI `agent-tool-call-gate` 0.2.0) is a
small deterministic Python library that sits between an AI agent and its
tools and decides in plain code which calls may run. No LLM in the core:
policy, risk score, secret/PII redaction, taint tracking across calls,
budget enforcement and a hash-chained SQLite audit log. It is the control
that stops prompt-injection text in tool output from turning into a
`run_shell` / `send_email` / `write_file` call that actually executes.

Repo: https://github.com/waseem1302-x/agent-tool-call-gate
License: (see repo LICENSE). Language: Python 3.12, pure Python.
Runtime deps: `pyyaml`, `jsonschema` only.

## Why it qualifies

- Open source, actively maintained, with a public test suite (622 tests),
  a frozen single-call eval (1000 cases, 0 mismatches across seeds), a
  58-attack / 34-benign benchmark (0 leaks, 0 benign denied) and a
  2000-case fuzzer run (86 leaked, all classified as documented known
  limits, 0 new bypasses, 0 false positives). Full numbers in
  `docs/BENCHMARK_RESULTS.md`, `docs/FUZZ_RESULTS.md`, `EVAL_RESULTS.md`.
- The fuzz target exercises exactly the code that must never crash on
  hostile input: `Gate.evaluate` parses untrusted tool names, arguments,
  paths, SQL text and encoded secrets. A crash or hang there is a
  fail-open hole in a security control, so continuous fuzzing has direct
  value to users.
- Honest caveat: this is a young, small project, not widely-deployed
  infrastructure. OSS-Fuzz generally prioritises projects with a
  significant user base; acceptance is NOT guaranteed and the
  maintainers may decline. This draft is ready to submit for their
  judgement, not a claim of eligibility.

## Build steps (what the OSS-Fuzz PR contains)

- `projects/agent-tool-call-gate/project.yaml` — `language: python3`,
  `libfuzzer`, sanitizers `address` + `undefined`,
  `base_os_version: ubuntu-24-04`, primary contact as in the file.
- `projects/agent-tool-call-gate/Dockerfile` — from
  `gcr.io/oss-fuzz-base/base-builder-python:ubuntu-24-04`, clones the
  repo, copies `build.sh`.
- `projects/agent-tool-call-gate/build.sh` — `pip3 install .`, then the
  documented PyInstaller loop over `*_fuzzer.py`, bundling
  `policies/default.yaml` with `--add-data`. Pure Python, so no
  `LD_PRELOAD` line in the wrapper (per the Python guide's note).
- The fuzz target lives in the project repo at
  `hidden_files/oss-fuzz/gate_evaluate_fuzzer.py` (found by the
  `find $SRC` loop). It is Atheris-based, rotates to a fresh `Gate`
  every 64 inputs (default policy budget is 100 calls), feeds only
  JSON-compatible arguments with a non-empty tool name, catches only
  the documented fail-closed `AuditError`, and lets every other
  escaping exception surface as a crash.

## Local verification done (3 Dec 2026, this VM, $0)

- `gate_evaluate_fuzzer.py --self-test=200` and `--self-test=500`:
  700 random inputs, 0 escaping exceptions. (Standalone smoke test;
  it does not replace an OSS-Fuzz run — no Atheris, no coverage, no
  sanitizer. Docker was not used: no local OSS-Fuzz build was run.)
- Files follow the live OSS-Fuzz Python guide
  (https://google.github.io/oss-fuzz/getting-started/new-project-guide/python-lang/,
  fetched 3 Dec 2026) and the merged cbor2 project pattern for the
  `compile_python_fuzzer` alternative, which is NOT used here.

## What still needs the maintainer before submitting

1. Confirm `primary_contact` (currently waseemmushtaq045@gmail.com).
2. Confirm the project is public on GitHub at the `main_repo` URL and
   that the `hidden_files/oss-fuzz/` target is merged to main.
3. Run the OSS-Fuzz helper locally once (`helper.py build_image`,
   `build_fuzzers`, `run_fuzzer`) and fix any build break before
   opening the PR — NOT done here (no Docker run in this prep).
4. Open the PR to `google/oss-fuzz` from the maintainer's account.
   Nothing in this prep contacts OSS-Fuzz or GitHub.
