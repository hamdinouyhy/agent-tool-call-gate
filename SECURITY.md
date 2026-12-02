# Security policy

## Responsible disclosure

If you find a vulnerability in agentgate, report it privately. Do not open
a public issue, a public pull request, or a public discussion about it
until the fix is released.

Send the report by email to **waseemmushtaq045@gmail.com** with the subject
`SECURITY: agentgate`. Include:

- A short description of the vulnerability and what an attacker gains.
- The version or commit you tested, and the exact steps to reproduce it.
- A minimal proof of concept, if you have one. Use only synthetic data
  (for example the `AKIADEMO0123456789AB` fixture used by the demos), never
  a real credential, real personal data, or a real system.
- The impact you think it has, and any fix or mitigation you suggest.

## What happens next

1. **Acknowledgement.** The maintainer confirms receipt, normally within
   7 days, and tells you whether the report is in scope.
2. **Assessment.** The report is reproduced against the current `main`
   branch. If it reproduces, the maintainer writes a failing test first,
   then a fix, and runs the full test suite and the frozen evaluation.
3. **Fix and release.** The fix is released in a new version with a
   changelog entry that describes the issue honestly and credits you,
   if you want credit. The maintainer will tell you the planned release
   date before it goes out.
4. **Disclosure.** After the fixed version is released, you may publish
   your write-up. If the maintainer needs more time for a complex fix,
   they will agree a date with you instead of going silent.

No bounty is offered. The reward is credit in the changelog and in the
release notes, and a fix that is verified by tests, not by assertion.

## Scope

In scope:

- The `agentgate` package: the gate, the policy loader, risk scoring,
  redaction, normalization, the SQL classifier, taint fingerprinting,
  and the audit log.
- The MCP server in `mcp_server/` and the demos in `demo/`, including
  their authentication and local file handling.
- The evaluation and benchmark harnesses in `eval/` and `benchmark/`,
  where a flaw would make a published measurement wrong.

Out of scope:

- Vulnerabilities in third-party dependencies (PyYAML, jsonschema,
  FastMCP, LangGraph, FastAPI). Report those to their own maintainers;
  if a dependency flaw affects this project, the report is still welcome
  so the pin can be updated.
- The hosting of the PyPI package, GitHub Actions runners, or any
  deployment of the demos. The demos are local only and are not hosted
  anywhere by this project.
- Social engineering, phishing, or physical access to a machine that
  runs the gate.

## What the gate does NOT protect

Read `ARCHITECTURE.md` before trusting the gate. The limits below are
part of the design, not oversights to be reported as new findings. A
report that restates one of them is not a vulnerability.

- **Bypass.** The gate enforces decisions only on calls that pass
  through it. Code that calls a tool directly, without asking the gate,
  is not stopped. Callers must enforce verdicts and execute exactly the
  arguments the gate checked.
- **Secrets.** Credential detection uses regex patterns plus deterministic
  decoding: a base64, hex, ROT13, or reversed credential is decoded and
  checked, singly and in pairs, and a credential split across fields
  raises the risk score for a human to decide. Novel secrets, triple
  encodings, and paraphrase still escape it. A base64 blob with no
  detectable secret is not caught by the secret check.
- **SQL.** The SQL classifier rejects non-SELECT statements, stacked
  statements, and SELECT INTO. It is not a complete SQL parser or a
  sandbox. SELECT statements can have engine-specific effects or
  consume resources. Use a read-only, constrained database executor.
- **Taint.** Taint tracks bounded matching fragments and word shingles
  from observations the caller reports. It tracks fragments, not intent
  or meaning. Paraphrase that preserves no four-content-word run,
  fragments under 8 characters, and content outside the caps can escape
  it. An encoded sentence is decoded and checked, including a sentence
  split across calls, except where the decode budget runs out: the
  decode check is opportunistic, so a long filler before an encoded
  sentence can leave it unchecked. Observations the caller never
  reports create no taint.
- **Audit log.** The hash chain detects accidental corruption and
  tampering by anyone who does not hold a prior head hash. It does NOT
  stop an attacker with full write access to the SQLite file who
  rewrites the whole chain from scratch. Detection requires comparing
  the head hash against a copy kept outside the database.
- **Concurrency.** The gate is single-writer and not thread safe. Two
  processes sharing one database file is unsupported and fails loudly.
- **No LLM in the core.** The gate is deterministic code. It cannot
  judge intent, and it cannot protect a caller that lets model text
  reach a tool without going through the gate.

## Threat model

The gate assumes the attacker controls tool output text (indirect
injection), can propose arbitrary tool calls through the agent, and can
try to smuggle secrets, encoded content, or destructive SQL through
arguments. It assumes the operator writes a correct policy, keeps the
policy file and the audit database out of the attacker's write access,
and keeps the audit head hash somewhere outside the database. If any of
those assumptions fails, the gate cannot compensate for it.

## Supported versions

Only the latest released version receives security fixes. The `main`
branch is where fixes land first; a release follows with a changelog
entry.
