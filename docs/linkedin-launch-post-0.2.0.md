<!--
DRAFT ONLY. 0.2.0 is LIVE on PyPI since 3 Dec 2026 ~14:21 MYT
(verified: clean-venv install + smoke test, CI green 700 passed).
Post only when the user says so. All numbers were measured in the
repo: full suite, multi-turn benchmark, seeded fuzzer run, and the
public comparison in docs/COMPARISON.md. Nothing here is posted
anywhere by Muse. Structure rule 11: bold Unicode headings, bullets
for numbers, single line gaps, no plain paragraph dump.
Bullets use the real bullet character so LinkedIn renders them.
-->

Your AI agent just emailed your AWS keys to a stranger.

You did not ask it to. The model did. And nothing stopped it.

That is the problem I kept hitting. I built a data pipeline where the model wrote JSON and the code ran it. Sometimes the JSON was broken. Sometimes the values inside were wrong. Nobody checked anything before the tool call executed.

So I built a gate that checks first.

**𝐚𝐠𝐞𝐧𝐭𝐠𝐚𝐭𝐞 𝟎.𝟐.𝟎 𝐢𝐬 𝐥𝐢𝐯𝐞 𝐨𝐧 𝐏𝐲𝐏𝐈**

A deterministic policy gate for agent tool calls. A YAML policy decides allow, deny, or ask before anything executes. Every decision lands in a hash-chained SQLite audit log. No LLM judge, no model calls, no cost.

**𝐖𝐡𝐚𝐭 𝐢𝐬 𝐧𝐞𝐰 𝐢𝐧 𝟎.𝟐.𝟎**

• MCP server over streamable HTTP with bearer-token auth, loopback only
• Taint tracking hardened: word shingles catch reworded copies, the fragment floor is now 8 characters, wrong observations can be corrected or retracted
• Observability: per-tool allow, deny, ask counters, latency percentiles, one JSON log line per decision, optional OpenTelemetry spans
• One-line integrations for LangGraph and LangChain
• A public comparison against LLM Guard and NeMo Guardrails on the same 58 attacks

**𝐌𝐞𝐚𝐬𝐮𝐫𝐞𝐝, 𝐧𝐨𝐭 𝐜𝐥𝐚𝐢𝐦𝐞𝐝**

• 700 tests, GitHub CI green, 700 passed in 111 seconds
• Multi-turn benchmark: 0 of 58 attack goal calls permitted, 0 of 34 benign tasks denied
• Seeded fuzzer (2,000 attacks, 500 benign): 86 leaked (4.30%), 0 new bypasses, false positives 0 of 500. 65 of the 86 are same-trust allow-by-design; the default policy leaks only 3 of 1,850
• Same 58 attacks: LLM Guard flagged 13, NeMo Guardrails blocked 43 but also blocked 29 of 34 benign tasks. The gate blocked 58 and denied 0 benign
• About 2.8 ms per call, $0 cost

**𝐖𝐡𝐚𝐭 𝐢𝐭 𝐝𝐨𝐞𝐬 𝐧𝐨𝐭 𝐝𝐨**

• It does not catch fully reworded copies or fragments under 8 characters, and the decode phase is opportunistic. Those limits are documented in the repo as K1 to K8
• It is bounded exact-fragment tracking, not semantic understanding
• It is a well-tested, honestly measured security core, not a production-ready guarantee

**𝐓𝐫𝐲 𝐢𝐭**

• pip install agent-tool-call-gate
• Code: https://github.com/waseem1302-x/agent-tool-call-gate
• PyPI: https://pypi.org/project/agent-tool-call-gate/

The 5-minute quickstart is in the README. Feedback and issues are welcome on GitHub.

Would you let an agent run shell commands with no gate in front of it?

#AIagents #AISafety #Python #OpenSource #MCP #LangGraph
