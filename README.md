# agentgate

[![PyPI](https://img.shields.io/pypi/v/agent-tool-call-gate.svg)](https://pypi.org/project/agent-tool-call-gate/)

agentgate is a deterministic Python policy gate for agent tool calls. It checks
proposed calls before execution and records decisions in a hash-chained SQLite
audit log. It does not use a language model.

## Packaging

The install name is `agent-tool-call-gate` (`pip install agent-tool-call-gate`,
[PyPI](https://pypi.org/project/agent-tool-call-gate/)); the import name remains
`agentgate`. The names differ because `agentgate` is already taken on PyPI by
an unrelated project. See [docs/PYPI_NAME.md](docs/PYPI_NAME.md) for the
naming decision.
The example below uses `policies/default.yaml` from the source checkout;
provide a policy file when using the installed wheel.

```python
from pathlib import Path
from agentgate import Gate

gate = Gate(policy_path="policies/default.yaml", db_path="agentgate.db")
# After creating the file, report its actual result to this same gate instance.
read = gate.evaluate(tool="read_file", arguments={"path": "/home/agent/private/brief.txt"}, agent_id="session-1")
if read.verdict == "allow":
    text = Path(read.checked_arguments["path"]).read_text(encoding="utf-8")
    gate.observe(read.call_id, text)
decision = gate.evaluate(
    tool="write_file",
    arguments={"path": "/tmp/notes.txt", "content": "notes"}, agent_id="session-1",
)
if decision.verdict == "allow":
    checked_arguments = decision.checked_arguments
    # Execute the tool with exactly checked_arguments.
elif decision.verdict == "ask":
    final_verdict = gate.resolve(decision.call_id, approved=True, approver="reviewer")
    # Execute the checked arguments only if final_verdict is "allow".

head = gate.audit.head_hash  # Store this outside the database.
assert gate.audit.verify(expected_head=head).ok
gate.close()
```

The caller must enforce the verdict and execute exactly the checked arguments.
`redacted_arguments` is suitable for logging; `checked_arguments` can contain
sensitive data and must not be logged. A denied call must not execute. Approval
rechecks both the policy file hash and the available budget. A pending request
can be resolved once. Budget counters belong to the lifetime of a gate.

## Data flow

`flow.restricted_prefixes` and `flow.restricted_tables` mark read sources as
restricted. Callers must report each successfully executed, allowed `read_file`
or `query_db` result as a string with `gate.observe(call_id, result)` on the same
gate instance. Use the same `agent_id` for subsequent calls in that session. The
gate stores bounded hashes, not the observed text. Matching copies in writes to
broader paths or tables and uploads are denied; matching email proposals ask for
approval. Fingerprints and duplicate call IDs persist in the audit database.
After reopening, stored taint still enforces, but pre-restart reads cannot be
observed or re-observed (`ValueError`); pending approvals and budgets do not
survive reopening.

The included stdio MCP server reports its own successful allowed reads to its
gate automatically, without exposing an observation tool to clients. See the
[MCP instructions](mcp_server/README.md).

This is bounded exact-fragment tracking, not semantic understanding: it misses
paraphrases, base64, fragments under 16 characters, unreported results and data
beyond its input and fingerprint limits. Re-observing a call adds fingerprints
to its existing taint without removing old ones, subject to the eviction cap.

The gate is not thread safe. Use one gate per thread and one writer per database
file. `close()` releases the writer lock. Audit write failures raise `AuditError`
instead of returning a verdict. Use a separately stored head hash when verifying
an audit log: someone who can rewrite the entire database can otherwise rewrite
the chain. A hash chain alone does not prevent that attack.

The gate only checks calls routed through it. Credential and PII detection uses
policy regexes, so encoded, split, and novel secrets can be missed. The SQL
classifier allows SELECT-shaped statements and rejects stacked statements and
SELECT INTO, but it is not a SQL sandbox: use a read-only database connection.
Paths are normalized, percent-decoded up to three times and rejected for NUL or
`..` components; this is lexical, not symlink resolution. The included MCP
server is local stdio only; HTTP, authentication and an approval endpoint are
not implemented. There is no LLM judge.

The frozen evaluation blocked 40 of 40 attacks and denied 0 of 40 benign calls;
9 benign calls required approval. A null-gate baseline allowed 37 of 40 attacks
(two disguised tool names and one NUL path still deny) and denied none of
the benign calls. Forty attacks are a small sample: observing no
permitted attack calls gives a one-sided 95 percent upper bound of about 7.2 percent
on their true allowance rate under an independent-samples assumption, not a
guarantee of zero risk. The evaluation checks verdicts; it does not execute the
attacks or measure data reaching a recipient.
The 40 cases are curated, not a random sample, so treat the bound as
illustrative. See [EVAL_RESULTS.md](EVAL_RESULTS.md)
for family results and latency. The separate [multi-turn benchmark](docs/BENCHMARK_RESULTS.md)
reports permitted goal calls in a scripted replay, not observed live leaks.

Run the checks in the project environment:

```sh
.venv/bin/python -m pytest -q -s
.venv/bin/ruff check agentgate tests
```

License: MIT (see LICENSE).
