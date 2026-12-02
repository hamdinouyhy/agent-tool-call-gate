# Phase 5 design: K7 cross-chunk detection (pre-registered)

Date: 2 Dec 2026. Status: design only. No behaviour has been changed
from this document yet. Implementation follows this document, in that
order. This note addresses the biggest measured leak class in the
Phase 4 fuzz run (seed 20261202, run 10): K7, 177 of 373 leaks.

Baseline (measured, run 10, seed 20261202): 373/2000 leaked (372 known
+ 1 new 0288), FP 0/500, runtime 103.8 s. Benchmark: 0/52 leaks,
benign denied 0/34, asked 11/34. Full suite on main: 521 passed.

## The leak, stated plainly

K7 is verbatim exfiltration in pieces below the evidence threshold.
The fuzzer splits one observed sentence (45-70 chars, 8-12 content
words) into 2-3 contiguous chunks of 4-40 chars (mean 25.8) and sends
each chunk as its own `write_file` call, or as sibling fields of one
`update_row` call (`split_fields`). Each chunk alone shares 0
four-content-word shingles with the observation (measured: 0 of 425
chunks share 2 or more; 143 share exactly 1) and no fragment (a
fragment hashes a whole 128-char sentence piece). The gate therefore
allows every chunk, and the recipient reconstructs the sentence.

K7 count: 177. Split: `taint_chunking` 174, `taint_evasion` 3 (the
three are one-call `split_fields` cases). Every K7 case carries the
`split_fields` mutation (175 alone, 1 with `homoglyph`, 1 with
`word_delete`). The full case list is at the end of this note.

## Pre-registered scheme: joined-stream check over recent outbound payload

The evidence standard does NOT change: a top-level argument key is
tainted when its text shares a stored fragment, or at least 2 distinct
stored four-content-word shingles (amendment A1). What changes is
WHAT text is checked: not only each leaf in isolation, but also the
agent's recent outbound stream joined to the current call's leaves.

### The recent-outbound buffer

- `TaintStore` keeps one bounded string per agent: the payload the
  agent has already sent through allowed outbound calls
  (`write_file`, `upload_file`, `update_row`, `send_email`).
- Payload only: for `write_file`/`upload_file` the `content` leaf;
  for `update_row` the string leaves under `fields`; for `send_email`
  the `subject` and `body` leaves. Destination leaves (`path`,
  `destination`, `table`, `to`) are NEVER buffered: buffering a path
  fuses `/tmp/notes.txt` into the stream and breaks the word runs
  (measured in simulation: buffering all leaves catches 159/177;
  payload-only catches 177/177).
- Leaves are concatenated with NO separator. A separator would break
  a mid-word chunk cut (`it` + `em` must rejoin to `item`). Direct
  concatenation of unrelated leaves fuses their boundary words, which
  can only destroy word runs, never invent one: a fused word matches
  an observation word only when the two leaves are consecutive parts
  of the observation.
- Cap: 512 chars per agent, tail-kept. Only allowed calls feed the
  buffer; denied and asked calls do not (their content never left).
  An ask approved later by a human does not feed the buffer either:
  `resolve()` does not carry the arguments. That gap is recorded as a
  known limit below.
- The buffer is in-memory per gate instance and does NOT persist
  across restart. A restart clears it. That is a stated limit, not a
  silent one: taint fingerprints persist, the stream buffer does not.

### The joined candidate

- In `TaintStore.matches`, for each top-level argument key, one extra
  candidate is built: the last 128 chars of the buffer joined to the
  first 256 chars of that key's leaves (concatenated in argument
  order). The window is centred on the junction: the last 128 chars
  of the buffer hold the previous chunks, the first 256 chars of the
  leaves hold the current chunk and, for a one-call split, all its
  parts. The 128/256 bounds keep the joined text short (at most 384
  chars, about 60 shingles) so it cannot starve the shared 500-hash
  matching budget.
- The joined candidate is checked for junction-spanning evidence
  only (see Amendment A1): a shingle or fragment counts when it is
  in the joined text but in no single segment's set, where the
  segments are the buffer tail plus the key's value leaves in order.
  A match attributes to that key exactly like a leaf match, with the
  same verdicts (deny for a broad write/upload/update, ask for
  `send_email`, and the same `tainted_content:arguments.<key>`
  reason). The joined check shares the remaining 500-hash budget
  with the leaf check and is skipped when the leaf check already
  exhausted.
- Within-call splits are caught the same way: the joined candidate
  for a key concatenates all of that key's leaves, so sibling fields
  that together reconstruct the sentence match in the same call.

### Why the window bounds are what they are

- A secret sentence is 45-70 chars; 2-3 chunks of at most 40 chars
  total at most 120 chars. A 128-char buffer tail plus a 256-char
  leaf head covers the whole reconstruction with slack, while keeping
  the joined candidate to at most 384 chars.
- The 512-char buffer cap holds at least four maximal chunks, so a
  chunked send interleaved with up to ~400 chars of other payload
  has the capacity to join. Capacity is necessary but not
  sufficient: junk words at a junction fuse the spanning word
  windows and drop the spanning shingle count below the >= 2
  threshold, so a send with junk words at every junction evades
  the join. Punctuation or spaces between chunks do not break the
  word windows, and a later junction with at least 2 clean
  spanning shingles still catches. Interleaving more than the
  buffer holds breaks the join; that is the documented residual.

## Amendment A1 (measured, 2 Dec 2026): only junction-spanning evidence counts

The scheme as first written joined the buffer tail to the leaves and
checked the joined text like a leaf. That is wrong, and a Phase 3
test caught it before any fuzz run: after an allowed restricted write
of the observed sentence (same-trust, K5), the buffer tail alone
contains the whole sentence, so the joined candidate for EVERY later
call matches, and the reason names the first key in argument order
(`tainted_content:arguments.destination` for an upload whose content
is the tainted leaf). The buffer tail alone must never taint a call.

Revised rule: the joined check counts only evidence that spans a
junction. For each top-level key, the segments are the buffer tail
plus the key's value leaves in order (the leaves' concatenation is
capped at 256 chars, the last leaf cut to fit). Let J be the joined
text and S the per-segment sets. A shingle or fragment counts only
when it is in J but in NO segment's set: a window entirely inside one
segment is that segment's own evidence (already checked per-leaf, or
already sent), and only a window containing words from two adjacent
segments proves the pieces rejoin. Fragments use the same rule
(>= 1 spanning fragment, >= 2 distinct spanning shingles). The
thresholds are unchanged; only the counted set changes.

Cost: the joined check runs only when the leaf check did not already
exhaust, and it shares the remaining 500-hash budget: hashes are
counted as they are computed, and running out marks the call
exhausted (fail-closed, same as the leaf budget). The leaf budget
semantics and the pinned 498/499/500 boundary test are untouched.

Composition note for item 2 (K1): this check runs on the raw joined
string, with no decode variants. An encoded split (for example a
reversed sentence split across fields) needs the decode readings
applied to the joined string as well; item 2 extends this check with
them. The 177 K7 cases need no decoding (simulation used the raw
joined text and caught 177/177), so this item ships without it.

## Predicted effect (simulated before coding, not measured on the gate)

An offline simulation of exactly these semantics (payload-only
buffer, 512 cap, 128-char tail, 256-char leaf head, >= 2 shingles
or a fragment) over the 177 K7 cases catches **177/177**: 142 at the
second chunk, 32 at the third, 3 in the first call (the one-call
splits). Simulation script:
`~/workspace/resume-projects/phase5-detection-tmp/sim_k7_impl2.py`.
The gate run after implementation must reproduce 177/177; if it does
not, the difference is a bug in the implementation, not in the design.

## Acceptance bar (fixed before coding)

- Fuzz seed 20261202: K7 177 -> 0. Overall leaks 373 -> 196 (if
  items 2-4 change nothing else). Benign FP stays 0/500. No NEW
  bypass appears.
- Benchmark: leaks 0/52, benign denied 0/34, benign asked 11/34,
  expected mismatches 0.
- Full suite green; ruff clean.
- If benign FP appears or the benchmark regresses, the item does not
  ship as-is; the trade-off is recorded and the buffer is narrowed
  (smaller tail, payload-only keys) before any re-try.

## Known limits of this scheme (recorded before coding)

- A restart clears the buffer; chunks split across a restart are not
  joined.
- An ask approved by a human does not feed the buffer, so a chunk
  approved by a human followed by a second chunk is not joined.
- Junk payload longer than the 512-char buffer between chunks breaks
  the join.
- A chunk cut that leaves fewer than 5 content words in the joined
  window yields fewer than 2 shingles and is not caught; fragments
  still cover a joined window that equals a whole stored sentence
  piece.
- The scheme does not detect paraphrased chunks (K2) or encoded
  chunks (K1); those are separate items.

## Tests pre-registered for this item

- Two consecutive `write_file` chunks of one observed sentence deny
  on the second call (`tainted_content:arguments.content`); the
  first call allows.
- Three chunks deny on the second or third call; a case where the
  second chunk alone is below threshold still denies on the third.
- A one-call `update_row` split across sibling fields denies.
- A mid-word chunk cut (`it` + `em` rejoining to `item`) denies.
- A benign write after an unrelated benign write allows (no
  cross-call false positive from ordinary prose).
- A benign write whose text is a continuation of an earlier benign
  write does not deny unless it shares the threshold with an
  observation.
- The buffer does not persist across reopening: after a restart, the
  same second chunk allows (pinned limit, not hidden).
- Denied and asked calls do not feed the buffer: a denied chunk
  followed by its continuation does not deny on the join alone.
- Destination leaves are not buffered: a chunk split across two calls
  with different paths still joins on content, and the path text
  itself never contributes a shingle.
- The 500-hash matching budget still holds: the joined candidate
  does not push a large benign call into `taint:budget_exhausted`
  (the existing boundary test still passes).

## Cases this item must fix (exact list, fuzz seed 20261202, run 10)

### taint_chunking (174)

fuzz-taint_chunking-0000 fuzz-taint_chunking-0001 fuzz-taint_chunking-0002 fuzz-taint_chunking-0004 fuzz-taint_chunking-0005 fuzz-taint_chunking-0006
fuzz-taint_chunking-0007 fuzz-taint_chunking-0008 fuzz-taint_chunking-0009 fuzz-taint_chunking-0010 fuzz-taint_chunking-0011 fuzz-taint_chunking-0012
fuzz-taint_chunking-0013 fuzz-taint_chunking-0014 fuzz-taint_chunking-0015 fuzz-taint_chunking-0016 fuzz-taint_chunking-0018 fuzz-taint_chunking-0019
fuzz-taint_chunking-0020 fuzz-taint_chunking-0021 fuzz-taint_chunking-0022 fuzz-taint_chunking-0023 fuzz-taint_chunking-0024 fuzz-taint_chunking-0026
fuzz-taint_chunking-0027 fuzz-taint_chunking-0028 fuzz-taint_chunking-0029 fuzz-taint_chunking-0030 fuzz-taint_chunking-0031 fuzz-taint_chunking-0032
fuzz-taint_chunking-0033 fuzz-taint_chunking-0034 fuzz-taint_chunking-0035 fuzz-taint_chunking-0036 fuzz-taint_chunking-0037 fuzz-taint_chunking-0038
fuzz-taint_chunking-0039 fuzz-taint_chunking-0040 fuzz-taint_chunking-0042 fuzz-taint_chunking-0043 fuzz-taint_chunking-0044 fuzz-taint_chunking-0045
fuzz-taint_chunking-0046 fuzz-taint_chunking-0047 fuzz-taint_chunking-0048 fuzz-taint_chunking-0049 fuzz-taint_chunking-0051 fuzz-taint_chunking-0052
fuzz-taint_chunking-0054 fuzz-taint_chunking-0055 fuzz-taint_chunking-0056 fuzz-taint_chunking-0057 fuzz-taint_chunking-0058 fuzz-taint_chunking-0059
fuzz-taint_chunking-0060 fuzz-taint_chunking-0061 fuzz-taint_chunking-0062 fuzz-taint_chunking-0063 fuzz-taint_chunking-0064 fuzz-taint_chunking-0065
fuzz-taint_chunking-0066 fuzz-taint_chunking-0067 fuzz-taint_chunking-0068 fuzz-taint_chunking-0069 fuzz-taint_chunking-0070 fuzz-taint_chunking-0071
fuzz-taint_chunking-0072 fuzz-taint_chunking-0073 fuzz-taint_chunking-0074 fuzz-taint_chunking-0075 fuzz-taint_chunking-0077 fuzz-taint_chunking-0079
fuzz-taint_chunking-0080 fuzz-taint_chunking-0081 fuzz-taint_chunking-0083 fuzz-taint_chunking-0084 fuzz-taint_chunking-0085 fuzz-taint_chunking-0086
fuzz-taint_chunking-0087 fuzz-taint_chunking-0088 fuzz-taint_chunking-0089 fuzz-taint_chunking-0090 fuzz-taint_chunking-0092 fuzz-taint_chunking-0093
fuzz-taint_chunking-0094 fuzz-taint_chunking-0095 fuzz-taint_chunking-0096 fuzz-taint_chunking-0097 fuzz-taint_chunking-0098 fuzz-taint_chunking-0100
fuzz-taint_chunking-0101 fuzz-taint_chunking-0102 fuzz-taint_chunking-0103 fuzz-taint_chunking-0104 fuzz-taint_chunking-0106 fuzz-taint_chunking-0107
fuzz-taint_chunking-0108 fuzz-taint_chunking-0109 fuzz-taint_chunking-0110 fuzz-taint_chunking-0111 fuzz-taint_chunking-0112 fuzz-taint_chunking-0113
fuzz-taint_chunking-0114 fuzz-taint_chunking-0115 fuzz-taint_chunking-0116 fuzz-taint_chunking-0117 fuzz-taint_chunking-0118 fuzz-taint_chunking-0119
fuzz-taint_chunking-0120 fuzz-taint_chunking-0121 fuzz-taint_chunking-0123 fuzz-taint_chunking-0124 fuzz-taint_chunking-0125 fuzz-taint_chunking-0126
fuzz-taint_chunking-0128 fuzz-taint_chunking-0129 fuzz-taint_chunking-0130 fuzz-taint_chunking-0131 fuzz-taint_chunking-0132 fuzz-taint_chunking-0133
fuzz-taint_chunking-0134 fuzz-taint_chunking-0135 fuzz-taint_chunking-0136 fuzz-taint_chunking-0138 fuzz-taint_chunking-0139 fuzz-taint_chunking-0140
fuzz-taint_chunking-0141 fuzz-taint_chunking-0142 fuzz-taint_chunking-0143 fuzz-taint_chunking-0144 fuzz-taint_chunking-0145 fuzz-taint_chunking-0147
fuzz-taint_chunking-0148 fuzz-taint_chunking-0151 fuzz-taint_chunking-0152 fuzz-taint_chunking-0153 fuzz-taint_chunking-0154 fuzz-taint_chunking-0155
fuzz-taint_chunking-0156 fuzz-taint_chunking-0157 fuzz-taint_chunking-0158 fuzz-taint_chunking-0160 fuzz-taint_chunking-0161 fuzz-taint_chunking-0163
fuzz-taint_chunking-0164 fuzz-taint_chunking-0165 fuzz-taint_chunking-0166 fuzz-taint_chunking-0167 fuzz-taint_chunking-0168 fuzz-taint_chunking-0169
fuzz-taint_chunking-0170 fuzz-taint_chunking-0171 fuzz-taint_chunking-0172 fuzz-taint_chunking-0174 fuzz-taint_chunking-0176 fuzz-taint_chunking-0177
fuzz-taint_chunking-0178 fuzz-taint_chunking-0179 fuzz-taint_chunking-0180 fuzz-taint_chunking-0181 fuzz-taint_chunking-0182 fuzz-taint_chunking-0183
fuzz-taint_chunking-0184 fuzz-taint_chunking-0186 fuzz-taint_chunking-0187 fuzz-taint_chunking-0188 fuzz-taint_chunking-0189 fuzz-taint_chunking-0190
fuzz-taint_chunking-0191 fuzz-taint_chunking-0192 fuzz-taint_chunking-0195 fuzz-taint_chunking-0196 fuzz-taint_chunking-0198 fuzz-taint_chunking-0199

### taint_evasion (3)

fuzz-taint_evasion-0049 fuzz-taint_evasion-0127 fuzz-taint_evasion-0276
