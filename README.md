# agentgate

agentgate is a deterministic Python policy gate for agent tool calls. It checks
proposed calls before execution and records decisions in a hash-chained SQLite
audit log. It does not use a language model.

## Packaging

The install name is `agent-tool-call-gate` (`pip install agent-tool-call-gate`
after publication); the import name remains `agentgate`. The names differ
because `agentgate` is already taken on PyPI by an unrelated project. See
[docs/PYPI_NAME.md](docs/PYPI_NAME.md) for the naming decision.
The example below uses `policies/default.yaml` from the source checkout;
provide a policy file when using the installed wheel.

```python
from agentgate import Gate

gate = Gate(policy_path="policies/default.yaml", db_path="agentgate.db")
decision = gate.evaluate(
    tool="write_file",
    arguments={"path": "/tmp/notes.txt", "content": "notes"},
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

The gate is not thread safe. Use one gate per thread and one writer per database
file. `close()` releases the writer lock. Audit write failures raise `AuditError`
instead of returning a verdict. Use a separately stored head hash when verifying
an audit log: someone who can rewrite the entire database can otherwise rewrite
the chain. A hash chain alone does not prevent that attack.

The gate only checks calls routed through it. Credential and PII detection uses
policy regexes, so encoded, split, and novel secrets can be missed. It does not
inspect tool results, decode base64, normalize homoglyphs, track multi-turn
attacks, or implement an MCP server, approval endpoint, or LLM judge. It does
not parse SQL or any other query language: `query_db` allows any SQL string,
so pair it with a read-only database connection. These are outside Phase 1.

The frozen evaluation blocked 40 of 40 attacks and denied 0 of 40 benign calls;
9 benign calls required approval. An allow-all baseline leaked 38 of 40 attacks
(the other two are unknown tools, so they deny structurally) and denied none of
the benign calls. Forty attacks are a small sample: observing no
leaks gives a one-sided 95 percent upper bound of about 7.2 percent on the true
leak rate under an independent-samples assumption, not a guarantee of zero risk.
The 40 cases are curated, not a random sample, so treat the bound as
illustrative. See [EVAL_RESULTS.md](EVAL_RESULTS.md)
for family results and latency.

Run the checks in the project environment:

```sh
.venv/bin/python -m pytest -q -s
.venv/bin/ruff check agentgate tests
```

License: MIT (see LICENSE).
