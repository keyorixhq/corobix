# ESEED2 results (2026-12-18)

Pre-registration: `docs/experiments/2026-12-18-eseed2-prereg.md` (commit 2bd9aa2). Measurement: `measure.sh` (offline, no fuzzing, seed corpus only, `-cover -coverpkg=<package>`). Tables: `baseline.tsv` (first baseline, main generator), `results.tsv` (final run, baseline rerun and treatment side by side), `tuning-history.tsv` (coverage of every generator variant I ran).

## Verdict by the registered thresholds

**1 of 20 entries rise by at least 5 points (B02, +5.0, exactly on the line at one-decimal precision). Negligible (4 or fewer).** Median change 0.00 points, mean +0.81. No entry falls. All 20 entries still validate; no new seed-crash or seed-hit status (the one existing seed hit, B13, is the same generic seed in baseline and treatment). Generation time per target: at most 13 ms (baseline) vs 128 ms (treatment).

Rises: B02 +5.0, B13 +3.6, B01 +3.2, B08 +1.7, B19 +1.7, B11 +0.5, B15 +0.3, B07 +0.2. The other 12 entries do not move.

Part (2), encoder-derived seeds: implemented and tested, but on this benchmark it fires for **no entry** (0 of 20 seed files contain an encoder call). The encoders of the benchmark packages take `interface{}`, `proto.Message`, `PublicKey`, `image.Image`, or sit behind build constraints; none takes only basic arguments, as registered. Its coverage effect is therefore not measured by this benchmark at all; only the unit and end-to-end tests exercise it.

## What this does and does not show
- Coverage of the seed corpus on the 20 benchmark packages, on the benchmark the rules were tuned on. Not recall; coverage does not mean findings. Statement coverage is of the whole entry package, including code unrelated to the bug.
- Deterministic: the baseline and the treatment were each run twice and agree to the printed decimal.
- Tuned on the benchmark: three variants were run (see Tuning history). Differences between them are small and come from the ranking order of tokens, not from anything a rule explains, so the final variant's numbers are, if anything, optimistic for unseen packages.

## Tuning history (honest forking path)
- v1: tokens ranked by occurrence count (ties alphabetical), no weighting, single-character tokens included as they come; composition quotas 24/12/16/12, wraps `"` `[]` `{}` `()`. B02 +5.8, B01 +4.4, B16 +3.9, B13 +3.4, B19 +2.0: one entry (B02) over the line.
- v2: literals compared with the input weigh 2, table members 1; keywords (2+ characters) interleaved two-to-one with single-character tokens, 24 tokens used. B16 lost its +3.9 (the +3.9 depended on which table words came first, not on a rule I could defend), B01 +3.3, B02 +5.4.
- v3 (final): quotas 16/10/20/18 and `<t>` added to the wrap set. B02 +5.0, B13 +3.6, B01 +3.2.
Count of entries at +5 points or more was 1 in every variant.

## Rules that only one entry benefits from
Not ablated rule by rule (a full ablation needs 20-entry runs per rule; not done). From the variant comparison: the `<t>` wrap is the only difference between v2 and v3 besides quotas, and the only entry that moved with it is B08 (html, +0.1 to +1.5); the triple/pair quota shift moved B02 down by 0.4 and B13 up by 0.2. Every other rule is generic and affects several entries (B01, B02, B13 share one library family, B01 and B02 are the same library at two versions, so they are not independent evidence).

## Why entries stay low (hypotheses, not verified)
- B03, B04, B05, B09, B10, B16, B18, B20 (coverage under 5%): the entry point needs a binary or layered encoding (base64url JWS with JSON header, SSH wire format, protobuf descriptors, TIFF/XZ headers, ID3/FLAC frames with length fields). Token composition by separators cannot make those valid; the token filter also drops tokens with control bytes or invalid UTF-8, which excludes binary magic numbers written as escapes.
- B14 is already at 92.9%; B06, B09, B17 receive few or no tokens (comparisons through computed expressions, byte tables, or integer constants).
