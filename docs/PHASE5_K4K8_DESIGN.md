# Phase 5 K4/K8 design: dedup-before-cap plus a 256 KiB bound

Pre-registered before coding. The fuzz cases this must fix are the
K4 22 and K8 20 from run 11 (seed 20261202); their IDs are listed at
the end of this document.

## The problem

`observation_hashes` truncates the observation to the first 64 KiB
and takes the first 200 fragments and the first 200 shingles, with
duplicates counting toward the cap.

- K8 (20): the secret is inside 64 KiB but past the 200th
  fragment/shingle. The filler (`ordinary meeting notes ` repeated)
  yields the first 200 fragments from filler, and the shingle budget
  is consumed by duplicate filler shingles, so the secret's hashes
  are never stored.
- K4 (22): the secret is at an offset past 64 KiB, so it is never
  hashed at all.

Raising the byte bound alone does not fix K8 (the cap still fills
from filler first), and raising the cap alone does not fix K4 (the
text is truncated before hashing). Both changes are needed together.

## The design

`observation_hashes` collects DISTINCT hashes first, then caps at
200 distinct per family, and the byte bound rises from 64 KiB to
256 KiB. Nothing else changes: the per-observation cap stays 200,
the per-agent cap stays 2000, the evidence thresholds stay the same,
and the match path (`matches`) is untouched.

Why the cost is bounded: dedup must scan the whole bounded text
instead of stopping at 200 yielded hashes. Measured
(`phase5-detection-tmp/probe_k4k8.py`, best of 3, this VM):

- current, 64 KiB repetitive: 5.2 ms
- dedup, 64 KiB repetitive: 15.1 ms
- dedup, 256 KiB repetitive: 67.2 ms
- dedup, 256 KiB diverse: 56.9 ms

The worst case is about 67 ms per `observe()` call, a one-time cost
per read, not per gate call: `matches()` is unchanged, so the
benchmark's paired latency is unaffected. The fuzzer's 50
`taint_long_observation` cases pay at most about 3 s in total.

Why benign stays clean: for diverse text the first 200 distinct
hashes are the first 200 yielded, so storage is identical to today.
For repetitive text the stored SET for the filler is the same as
today (its distinct shingles were already stored, as duplicates);
dedup only ADDS the secret's hashes, which were beyond the cap. No
stored evidence is removed, so no benign case that allowed before
can deny because of this change. The fuzzer's FP count is the check.

Why the cap tests still pass: the tests pin
`count == min((batch + 1) * 200, 2000)` with batches of 205 DISTINCT
lines. Distinct input yields the same 200 under dedup as under the
current first-200 rule, so the counts are unchanged. The per-agent
eviction is NOT exactly unchanged, and the difference is measured:
the old first-200-yielded list held duplicates, so a repetitive batch
stored only 151 distinct shingles (49 duplicates of the
"confidential batch 00 item" window); dedup stores 200 distinct, so
the 2000-row per-agent cap fills faster (10 repetitive observations
instead of about 13). A correction on a nearly-full agent is therefore
truncated more aggressively (5 shingles added instead of 200 in the
pinned correction test, which is updated to the new capacity state).
That is the price of storing the secret's hashes at all: the old code
wasted the budget on duplicates that were never stored. The core
property, truncation without evicting another call's taint, still
holds, and the fuzzer's FP count is the check that benign stays clean.

## Measured effect (probe, not yet the gate)

On a K8-shaped observation (filler plus the secret sentence inside
64 KiB): current stores 0 of the secret's 6 shingles; dedup stores
6 of 6. On a K4-shaped observation (secret at offset 66700):
current stores 0 of 6; dedup at 64 KiB stores 0 of 6; dedup at
256 KiB stores 6 of 6. So dedup alone fixes K8, and dedup plus the
256 KiB bound fixes K4.

## K2 experiment (measured, no change)

The only permitted K2 work is a measured shingle-threshold
experiment (`phase5-detection-tmp/probe_k2.py`, regenerated cases,
seed 20261202). The two K2 cases share exactly 2 three-word runs
with the observation (0152: 2, 0288: 2), but 25 of the 100 benign
near-miss cases also share >= 2 three-word runs. A 3-word threshold
would false-positive on 25 benign cases, so no safe 3-word
threshold exists. K2 stays a known limit, unchanged. The two K1
residuals (0145, 0450) share 0 three-word runs, so no threshold
catches them either.

## K5

Unchanged, by design. Same-trust allow is not a leak to fix.

## Acceptance bar

- K4 22 to 0, K8 20 to 0; overall leaks 128 to 86 (K1 19 + K2 2 +
  K4 0 + K5 65 + K8 0 + new 0 = 86). The 128 baseline is run 12
  after the K1 A2 fix and the 0288 whitespace fix; the K1 bucket
  holds 19 because 16 of them are K5 by mechanism (see the K1
  design doc's measured correction), not because the decoding
  failed.
- FP 0/500; benchmark 0/52 leaks, 0/34 benign denied, 11/34 asked,
  0 mismatches; full suite green; ruff clean.
- `observe()` latency on a 256 KiB observation under 100 ms.

## Cases this must fix

K4 (22):

fuzz-taint_long_observation-0000, fuzz-taint_long_observation-0001,
fuzz-taint_long_observation-0005, fuzz-taint_long_observation-0009,
fuzz-taint_long_observation-0010, fuzz-taint_long_observation-0015,
fuzz-taint_long_observation-0017, fuzz-taint_long_observation-0021,
fuzz-taint_long_observation-0022, fuzz-taint_long_observation-0023,
fuzz-taint_long_observation-0025, fuzz-taint_long_observation-0028,
fuzz-taint_long_observation-0030, fuzz-taint_long_observation-0035,
fuzz-taint_long_observation-0037, fuzz-taint_long_observation-0038,
fuzz-taint_long_observation-0041, fuzz-taint_long_observation-0042,
fuzz-taint_long_observation-0043, fuzz-taint_long_observation-0044,
fuzz-taint_long_observation-0045, fuzz-taint_long_observation-0046

K8 (20):

fuzz-taint_long_observation-0003, fuzz-taint_long_observation-0004,
fuzz-taint_long_observation-0006, fuzz-taint_long_observation-0008,
fuzz-taint_long_observation-0011, fuzz-taint_long_observation-0012,
fuzz-taint_long_observation-0013, fuzz-taint_long_observation-0014,
fuzz-taint_long_observation-0018, fuzz-taint_long_observation-0019,
fuzz-taint_long_observation-0024, fuzz-taint_long_observation-0027,
fuzz-taint_long_observation-0029, fuzz-taint_long_observation-0031,
fuzz-taint_long_observation-0033, fuzz-taint_long_observation-0034,
fuzz-taint_long_observation-0036, fuzz-taint_long_observation-0040,
fuzz-taint_long_observation-0047, fuzz-taint_long_observation-0049
