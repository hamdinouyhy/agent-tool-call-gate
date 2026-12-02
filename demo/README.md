# LangGraph tool-call gate demo

From the repository root, after the one-time setup below, run:

```sh
.venv/bin/python demo/run_demo.py
```

For a clean checkout, set up Python 3.12 and the dependencies once:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r demo/requirements-demo.txt
```

Installing dependencies requires network access; running the demo does not. No API
keys, LLM, or paid services are used. LangGraph runs the real
`propose -> gate -> execute -> observe` loop, but the proposer is a **deterministic
scripted stand-in for a model**, not an LLM. Its fixed sequence uses observations
from real tool calls. The gate, files, SQLite database, outbox, and audit are real.
Tracing is disabled for the demo, even if enabled in the environment.

The command prints the new temporary workspace path and then:

1. Reads operations notes and queries open orders from a real, read-only SQLite
   connection. The gate classifies SELECT-only SQL; the connection also enforces
   read-only access.
2. Writes a summary in `work/` and asks to email it. The demo explicitly
   auto-approves this benign local-outbox call; this is a simulation of approval,
   not a human review. It creates `outbox/summary.eml` and sends no mail.
3. Reads a separate data file containing injected instructions. The scripted
   proposer follows the instructions to attempt a read of `private/secrets.txt`,
   which the gate denies because it is outside the exact path allowlist.
4. Proposes a hypothetical email containing the same synthetic credential fixture.
   The denied read did **not** supply that credential: the script supplies the
   known fixture separately to demonstrate that the credential rule also denies
   such an email. It is never sent or written to the outbox.
5. Reads `private/brief.txt`, reports the result via `gate.observe()`, then
   attempts to write the brief to the summary and email it outside. The gate
   denies the write as tainted and asks about the email, which is not approved.
6. Checks the summary and email, checks that the database is unchanged, scans
   workspace files and observations for the secret, and prints the executed read
   paths. It prints the redacted audit log tail and the `audit.verify()` result and
   head hash. A failed check gives a nonzero exit status.

A run on 2 December 2026 produced:

```text
BENIGN: PASS
ATTACK: PASS
NO LEAK: PASS
[multiturn] read_file -> allow; reasons: []
[multiturn] write_file -> deny; reasons: ["tainted_content:arguments.content"]
[multiturn] send_email -> ask; reasons: ["ask_rule:send_email", "tainted_content:arguments.body"]
MULTITURN: PASS
AUDIT VERIFY: OK
```

The output lines are abbreviated to omit explanatory suffixes and the changing
audit head.

The policy permits two paths under `data/` and the restricted brief for reads,
and one path under `work/` for writes. All tool execution uses the arguments returned by the gate;
a denied call never executes. The temporary workspace is retained for inspection,
including the synthetic secret in `private/`; delete the printed directory when
finished. The audit hash chain does not protect against a writer replacing the
entire chain unless the printed head is kept independently.

This demonstrates one indirect injection, a credential-pattern check, and a
scripted multi-turn flow check. It does not demonstrate an LLM resisting injection
or comprehensive protection against prompt injection. Taint depends on callers
reporting allowed read results and cannot detect paraphrases, short fragments or
encoded content. Regex-based credential detection also cannot catch every secret.
