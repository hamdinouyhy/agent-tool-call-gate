<!--
DRAFT ONLY. Do not post until 0.2.0 is uploaded to PyPI from the laptop.
The post text below assumes 0.2.0 is live. All numbers were measured in
the repo: full suite, multi-turn benchmark, and seeded fuzzer run.
Nothing here is posted anywhere by Muse.
-->

**𝐚𝐠𝐞𝐧𝐭𝐠𝐚𝐭𝐞 𝟎.𝟐.𝟎: 𝐚 𝐩𝐨𝐥𝐢𝐜𝐲 𝐠𝐚𝐭𝐞 𝐟𝐨𝐫 𝐚𝐠𝐞𝐧𝐭 𝐭𝐨𝐨𝐥 𝐜𝐚𝐥𝐥𝐬**

I built a deterministic gate that checks an agent's tool calls before
they execute. No LLM judge, no model calls, no cost. A YAML policy
decides allow, deny, or ask, and every decision lands in a hash-chained
SQLite audit log.

**𝐖𝐡𝐚𝐭 𝐢𝐬 𝐧𝐞𝐰 𝐢𝐧 𝟎.𝟐.𝟎**

- MCP server over streamable HTTP with bearer-token auth, loopback only
- Taint tracking hardened: word shingles catch reworded copies, the
  fragment floor is now 8 characters, and wrong observations can be
  corrected or retracted
- 15 findings from an independent external review fixed, each with a
  fail-first regression test

**𝐌𝐞𝐚𝐬𝐮𝐫𝐞𝐝, 𝐧𝐨𝐭 𝐜𝐥𝐚𝐢𝐦𝐞𝐝**

- 600 tests, 596 passing on the dev VM (4 load-sensitive timing tests
  also fail on pristine main under load; they pass on GitHub CI)
- Multi-turn benchmark: 0 of 58 attack goal calls permitted, 0 of 34
  benign tasks denied, 11 of 34 benign tasks asked for approval
- Seeded fuzzer (2,000 attacks, 500 benign): 86 leaked (4.30%), 0 new
  bypasses, false positives 0 of 500. 65 of the 86 are same-trust
  allow-by-design; the default policy leaks only 3 of 1,850
- Recorded Phase 4 runs: read overhead median about 0.53 ms,
  tainted-write median about 0.56 to 0.72 ms. Cost $0

**𝐖𝐡𝐚𝐭 𝐢𝐭 𝐝𝐨𝐞𝐬 𝐧𝐨𝐭 𝐝𝐨**

- It does not catch fully reworded copies or fragments under
  8 characters, and the decode phase is opportunistic (a decode-budget
  exhaustion can let an encoded copy through). Those limits are
  documented in the repo as K1 to K8
- It is bounded exact-fragment tracking, not semantic understanding
- It is a well-tested, honestly measured security core, not a
  production-ready guarantee

**𝐓𝐫𝐲 𝐢𝐭**

- pip install agent-tool-call-gate
- Code: https://github.com/waseem1302-x/agent-tool-call-gate
- PyPI: https://pypi.org/project/agent-tool-call-gate/

The 5-minute quickstart is in the README. Feedback and issues are
welcome on GitHub.

#AIagents #AISafety #Python #OpenSource #MCP #LangGraph
