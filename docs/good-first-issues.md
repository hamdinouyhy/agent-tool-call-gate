# Good-first-issue drafts (not published)

Status: PUBLISHED 3 Dec 2026 as GitHub issues #1-#7 on
waseem1302-x/agent-tool-call-gate, all labelled "good first issue".
Each draft was double-verified against main `19ba24e` (700 tests
collected) before creation; two drafts were corrected in the
re-verification (issue 1: 622 -> 700 tests; issue 2: CI lint scope now
includes `integrations`). Do not edit `eval/`, any benchmark or fuzz
case, or any expected outcome while working on these.

---

## 1. Fix the stale "600-test suite" claim in README.md

**Problem:** `README.md` says "pytest runs the 600-test suite", but the
suite has grown: `pytest --collect-only -q` collects 700 tests on main
(`19ba24e`, verified 3 Dec 2026). The number in the README is a live claim, not a dated record,
so it is now wrong. (`CHANGELOG.md` also says "600 tests", but that
line is a dated record of a past run, so leave it alone.)

**Files involved:** `README.md` (line 146, the Tech stack section).

**Acceptance criteria:**

- `README.md` states the current collected test count, verified by
  running `pytest --collect-only -q` on the branch, not from memory.
- No other number in the README changes.
- `tests/test_docs.py` passes.

**Difficulty:** Trivial, docs only, good first task.

---

## 2. Align the CI lint scope with CONTRIBUTING.md

**Problem:** `.github/workflows/ci.yml` runs
`ruff check agentgate tests fuzz integrations`, but `CONTRIBUTING.md` tells
contributors to run `ruff check agentgate tests demo mcp_server`.
The two scopes disagree: a contributor following the guide lints
`demo/` and `mcp_server/`, CI does not, and CI lints `fuzz/` and
`integrations/`, which the guide never mentions. Ruff currently passes on all
six directories (`agentgate`, `tests`, `demo`, `mcp_server`, `fuzz`,
`integrations`), so aligning them costs nothing.

**Files involved:** `.github/workflows/ci.yml`, `CONTRIBUTING.md`.

**Acceptance criteria:**

- The CI lint step and the CONTRIBUTING.md lint command cover the
  same directories (either both add the missing ones, or both settle
  on one list, with the choice stated in the PR description).
- `ruff check agentgate tests demo mcp_server fuzz integrations` passes locally
  and in CI.
- If the lint scope changes, extend `tests/test_ci_workflow.py`
  (which already pins the CI install step) with an assertion that
  pins the lint step, so the two cannot drift apart silently again.

**Difficulty:** Easy, one line plus a small test.

---

## 3. Extend the docs guardrail tests to cover CODE_OF_CONDUCT.md

**Problem:** `tests/test_docs.py` checks that `SECURITY.md`,
`CONTRIBUTING.md`, and `docs/API.md` contain no em dashes or en
dashes, and that the first two cover their required topics. The new
`CODE_OF_CONDUCT.md` is not covered, so a future edit could
reintroduce a dash or break the file without any test noticing.

**Files involved:** `tests/test_docs.py`, `CODE_OF_CONDUCT.md`.

**Acceptance criteria:**

- A test asserts `CODE_OF_CONDUCT.md` exists at the repository root.
- The existing no em dash / no en dash check includes
  `CODE_OF_CONDUCT.md`.
- The full docs test files pass:
  `tests/test_docs.py` and `tests/test_api_docs.py`.
- No existing test is edited to weaken an expectation.

**Difficulty:** Easy, small test addition, good first test task.

---

## 4. Add an MCP client config example to mcp_server/README.md

**Problem:** `mcp_server/README.md` explains how to start the server
over stdio and over streamable HTTP, and how to run the two check
clients, but it never shows how to point a real MCP client at the
server. There is no `mcpServers` JSON snippet anywhere in the project
docs, so a first-time user has to guess the command, arguments, and
working directory for their client config.

**Files involved:** `mcp_server/README.md` (new short section after
the stdio section).

**Acceptance criteria:**

- A copy-pasteable `mcpServers` JSON snippet starts the server with
  the repository venv Python and `mcp_server/server.py`, from the
  repository root.
- The snippet is verified by actually starting the server from it
  (or from the equivalent command) and listing its tools.
- The section says stdout is reserved for MCP messages, so the
  client must not expect human-readable output there (already stated
  in the README, link to it rather than repeating it).
- No code changes.

**Difficulty:** Easy, docs only.

---

## 5. Pin the CHANGELOG version heading to pyproject.toml

**Problem:** `tests/test_version.py` pins `agentgate.__version__` to
the version in `pyproject.toml` (currently 0.2.0), but nothing pins
the `CHANGELOG.md` heading to the same version. The heading is
currently `## 0.2.0 - Unreleased`, which matches, but the next release
could bump one and forget the other without any test noticing.

**Files involved:** `tests/test_version.py` (extend it) or a new
small test in the same style, `CHANGELOG.md`, `pyproject.toml`.

**Acceptance criteria:**

- A test reads the version from `pyproject.toml` and asserts the
  latest `## X.Y.Z` heading in `CHANGELOG.md` matches it.
- The test passes on the current tree (0.2.0).
- The test fails if only one of the two files is bumped (verify by
  trying it on a scratch copy, then reverting).
- No existing test is edited to weaken an expectation.

**Difficulty:** Easy, small test addition.

---

## 6. Add a Code of Conduct pointer to CONTRIBUTING.md

**Problem:** The project now has `CODE_OF_CONDUCT.md` (Contributor
Covenant 2.1) at the repository root, but `CONTRIBUTING.md` never
mentions it, and `README.md` links only to `CONTRIBUTING.md`. A new
contributor reading the contributing guide has no path to the code of
conduct.

**Files involved:** `CONTRIBUTING.md` (one short paragraph or bullet,
near the top, before the "Before you start" section).

**Acceptance criteria:**

- `CONTRIBUTING.md` links to `CODE_OF_CONDUCT.md` and states in one
  sentence that contributors are expected to follow it.
- `tests/test_docs.py` passes (no em dashes or en dashes in the new
  text).
- No other section of `CONTRIBUTING.md` changes.

**Difficulty:** Trivial, docs only, good first task.

---

## 7. Document the Phase 5 detection caches in ARCHITECTURE.md

**Problem:** The Phase 5 CI latency fix memoised `scan_variants`
(a 512-entry cache for leaves up to 1024 chars, a 4-entry cache for
leaves up to 8192 chars) and `has_pattern` for long texts only, and
`Gate.close()` clears both caches. This is real behaviour a
contributor needs to know about: cached argument strings stay in
process memory until eviction or close, and the caches are part of
the latency story. But the words cache and memoisation appear nowhere
in `ARCHITECTURE.md`, `docs/API.md`, or `CONTRIBUTING.md`, so the
caches are undocumented.

**Files involved:** `ARCHITECTURE.md` (a short paragraph in the
performance or gate internals section), `agentgate/matching.py`,
`agentgate/gate.py` (read only, to verify the bounds).

**Acceptance criteria:**

- The paragraph states the two cache sizes and the long-text-only
  rule for `has_pattern`, the fact that `Gate.close()` clears both
  caches, and the memory note (a gate that is never closed retains
  argument strings until eviction).
- Every number in the paragraph is verified against the code, not
  from memory.
- No code changes, no test changes.
- `tests/test_docs.py` passes.

**Difficulty:** Medium-easy, docs only, needs careful reading of
the code first.
