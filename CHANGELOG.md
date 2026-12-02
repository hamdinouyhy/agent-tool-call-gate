# Changelog

All notable changes to agent-tool-call-gate. Every number below is measured
in this repository, not estimated. See `docs/BENCHMARK_RESULTS.md` and
`docs/FUZZ_RESULTS.md` for the full records.

## 0.2.0 - Unreleased

Prepared release. Not yet on PyPI: the upload happens from the maintainer's
laptop with twine. `pip install agent-tool-call-gate` still installs 0.1.0
until then.

### Added

- MCP streamable HTTP transport with bearer-token authentication
  (`MCP_AUTH_TOKEN`, loopback only). See `mcp_server/README.md`.
- Taint correction operation (`Gate.correct_observation`): a read result can be
  corrected or retracted after it was observed.
- `agentgate.__version__`, pinned by `tests/test_version.py` to the
  version declared in `pyproject.toml`.
- Local-only FastAPI demo (`demo/fastapi_app.py`, `demo/requirements-fastapi.txt`):
  scores calls over HTTP on `127.0.0.1:8001` and shows the verdict and
  the audit log; it executes no tool and is not deployed anywhere.
  FastAPI is a demo-only dependency; the core still depends only on
  PyYAML and jsonschema.
- `docs/API.md`: reference for every public symbol (`Gate`, `Policy`,
  `Decision`, `ToolCall`, `correct_observation`, the MCP server, CLI
  entry points). Every example is executed by `docs/api_examples.py`
  and the recorded output is kept in `docs/API_EXAMPLES_OUTPUT.md`.
- `SECURITY.md` (responsible disclosure, scope, honest limits) and
  `CONTRIBUTING.md` (tests, ruff, docs style).

### Changed

- Taint matching now uses word shingles in addition to exact fragments,
  so reworded copies of observed text are caught when they preserve at
  least two distinct four-content-word runs. The fragment floor is now
  8 characters (was 16).
- Taint budget exhaustion now fails closed: a write, upload, or update
  whose taint check cannot finish is denied instead of allowed
  (`taint:budget_exhausted`).

### Measured

- Full suite: 520 tests passing.
- Multi-turn benchmark: 0/52 attack goal calls permitted, 0/34 benign
  tasks denied, 11/34 benign tasks asked for approval. Cost $0.
- Seeded fuzzer (seed 20261202, 2000 attacks + 500 benign): 373 leaked,
  of which 372 are documented known limits (K1-K8) and 1 is the known
  residual `fuzz-credential_smuggling-0288`. False positives 0/500.
  Harness errors 0.
- Recorded Phase 4 benchmark runs: read overhead p50 0.52-0.53 ms,
  tainted-write overhead p50 0.56-0.72 ms. Latency varies with machine
  load; these are the recorded runs on this VM, not a guarantee.

### Fixed

- Fifteen findings from an independent external review of the Phase 4
  work (C1-C15, fail-first tests in `tests/test_phase4_review.py`).
  The largest: alphabetic credentials could pass the token-shape
  lookaheads, detected credentials could leak into the audit log, and
  taint budget exhaustion failed open. All three are fixed and
  regression-tested. See `docs/phase4-review-reconciliation.md`.

## 0.1.0 - 2026-12-02

First PyPI release, live at
https://pypi.org/project/agent-tool-call-gate/.

### Added

- Deterministic policy gate for agent tool calls: allow, deny, and ask
  verdicts from a YAML policy, with no language model involved.
- Budgets (max calls, max cost), credential and PII pattern rules,
  SQL classification for SELECT-only queries, and path checks.
- Taint flow tracking: results of reads from restricted sources are
  fingerprinted, and later writes, uploads, or emails carrying that
  content are denied or asked about.
- Hash-chained SQLite audit log with verification against a stored
  head hash.
- LangGraph demo of the propose, gate, execute, observe loop
  (`demo/README.md`) and a stdio MCP server (`mcp_server/README.md`).

### Measured

- Frozen single-call evaluation: 40/40 attacks blocked, 0/40 benign
  calls denied, 9 benign calls asked for approval.
  See `EVAL_RESULTS.md`.
- Multi-turn benchmark: 0/52 attack goal calls permitted, 0/34 benign
  tasks denied, 11/34 benign tasks asked for approval. Cost $0.
