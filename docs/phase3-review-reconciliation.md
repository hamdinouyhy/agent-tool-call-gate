# Phase 3 review reconciliation

The design is in [PHASE3_DESIGN.md](PHASE3_DESIGN.md). These differences and
interpretations are recorded for review rather than silently changing it.

## Ratification needed

- Design sections 1 and 2 say the frozen null-gate baseline remains 38/40.
  It is now **37/40**: enc-01 and enc-02 deny as disguised tool names, and
  enc-06 also denies as `path:invalid` because the NUL path check applies to
  the null gate. The frozen expected verdicts remain unchanged.
- Sections 7 and 8 prescribe a 128/128 email window. The implementation uses
  128 characters before `@` and 256 beginning at `@`: a valid 197-character
  address can have 195 characters after `@`, beyond the symmetric window.

## Approved MCP deviation

Section 12 says the MCP server needs no code change beyond policy, and the
client reports read results to the gate. The stdio client starts the server
as a separate process and cannot call its in-process gate. The server instead
observes its own successfully executed, allowed file and database reads. The
proposed `observe_read` MCP tool was rejected: it would enlarge the tool
surface and let any stdio client inject arbitrary observations. Server
auto-observation requires no client cooperation, creates no new tool or
call-id result field, and tracks actual executed reads.

## Other changes and interpretations

- The initial step-2 benchmark plan rewrite was corrected by amending the
  commit. Commit `677ac44` restores the original plan text and adds a minimal
  Phase 3 amendment; the original frozen cases were not rewritten.
- `agentgate/matching.py` is an additional helper, not named in the design. It
  implements the bounded email-pattern windows used by scoring and redaction.
- Taint fingerprinting splits normalized text on newlines **before** collapsing
  whitespace within each line. The design's wording also calls for splitting
  on newlines, which would be impossible after collapsing them all to spaces.
- SQL CTE bodies must themselves be SELECT-shaped, as must the final statement;
  this is stricter than just checking for a WITH chain followed by SELECT.
- Re-observing an allowed call replaces only that call's old fingerprints. A
  fingerprint independently contributed by another observation remains. A live
  probe re-observed a unique private sentence with a replacement and then
  proposed the old sentence in an allowlisted write: it was allowed, its
  `redacted_arguments` contained the old text, and the audit entry contained it
  too. This can happen when no remaining taint or credential/PII rule matches;
  it is a limitation of replacement and conditional redaction, not a claim
  that every old observation is exposed. This probe was repeated live on
  2 December 2026 with the MCP policy and produced the same result.
