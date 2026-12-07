# Version-differential and fuzz-the-diff: plan and success rule

Written 2026-11-06, before the first run. The result section at the end is
filled in after running, whatever it says.

## Question

Crash-only fuzzing of the pinned version keeps rediscovering bugs upstream has
already fixed (KFZ-2026-038, -041) and says nothing about silent behaviour
changes. Two cheap additions:

1. **Version-differential replay (`vdiff.py replay`).** Build the harness twice,
   once at the pinned dependency versions and once at the latest release of the
   module under test (the `--target latest` machinery of `run-wave.sh`), feed
   both builds the same corpus, and compare one digest per input (result word
   plus a hash of the normalised output). A Go binary cannot link two versions
   of one module, hence two builds and a digest diff. Classes:
   `fixed-in-latest` (pin panics or times out, latest does not),
   `regression-in-latest` (the reverse), `behaviour-change` (accept/reject or
   normalised output differs, no panic involved).
2. **Fuzz the diff (`vdiff.py funcs`, `vdiff.py focus`).** List the functions
   that differ between the two versions (`fdiff`, gofmt-normalised text,
   comments ignored), measure which of them the corpus reaches (per-input
   coverage of the pinned build, mapped onto the OLD function ranges), report
   the reached/unreached split and build a seed set from the corpus entries
   that reach changed functions.

## Scope of the first run

Four harnesses with outputs that are easy to normalise: `yaml`, `jsonschema`
(the two single-library targets), `uritemplate`, `pkcs8`. Corpus = fuzz cache of
the pinned build (grown with a short pin-only fuzz run) plus every saved
crasher of that harness in the private tree. Two cores, short runs, the Mac
only (pve01 is busy with the wave-2 campaign).

## Pre-registered success rule

Success = at least one **real behaviour difference** between pin and latest on
the four harnesses, that

- the single-version fuzzing did not report (no KFZ record, no crasher), **and**
- is explained by an upstream commit or release note (found by reading the
  library diff for the differing function, not by guessing).

A difference only counts when it reproduces from a synthetic input outside the
private tree.

Secondary (reported, not part of the rule): the share of changed functions the
corpus reaches; whether `focus` seeds reach changed functions the plain corpus
does not.

**Did not pay off** = no differing input at all, or only differences with no
upstream cause that survive a re-run (non-determinism) or are artefacts of the
probe (normalisation, timestamps). That is recorded as such, with the counts,
and the mode stays available but is not scheduled.

## Limits stated up front

- Only the module(s) in `primary_mods` move; other dependencies stay at the
  pinned version unless Go has to raise them.
- The digest is only as good as the probe's normalisation; the probes are
  small and live in `vdiff/probes/<harness>/`.
- Fatal errors (stack overflow, OOM kill) end the replay process; the driver
  records them as `fatal` for the input in flight and resumes.
- The corpus is what the fuzzer kept (coverage-interesting inputs), not a
  random sample.

## Result

Run 2026-11-06 on the Mac, two cores. Corpus = pin-only fuzz cache grown 150 s per
fuzz function (40 s for the first smoke run) plus saved crashers plus hand-written
seeds under `vdiff/seeds/`. Sizes: yaml 266, jsonschema 760, uritemplate 213, pkcs8 26.

| Comparison | yaml | jsonschema | uritemplate | pkcs8 |
|---|---|---|---|---|
| pin vs latest release | 3 modules moved, 0 differences | pin is latest | pin is latest | pin is latest |
| pin vs default branch | 2 modules moved, 0 differences | 1 module moved, **6 differences** | pin is latest | pin is latest |

Planted-defect control (a copy of uritemplate v3.0.2 with one escape rule changed,
`--against patch:...`): detected, 2 of 213 inputs differ. The control also shows
the corpus is small for this: the same planted change hit 1 of 80 inputs with
the first 40-second corpus.

Changed functions (fuzz-the-diff): yaml (oasdiff/yaml, oasdiff/yaml3) 6 changed or
removed, 4 reached by a 100-entry sample; jsonschema-go default branch 1 changed
(`(*state).applyDefaults`), 0 reached by the sample.

**The one difference.** The unreached changed function `applyDefaults` pointed at
the cause: with the plain corpus the pin and the default branch were identical on
all 738 inputs, and the digest even hid it at first (the probe compared verdicts
only; it now also digests the instance after `ApplyDefaults`). Reading the diff
(one commit, `794ce5e42` "resolve default through ref unless default exists at
same level", jsonschema-go #69, 2026-05-22; `compare` says the default branch is
1 commit ahead of v0.4.3) gave three synthetic seeds in which a property is a
`$ref` to a definition carrying a `default`. On those, v0.4.3 leaves the property
absent and the default branch fills it in (the verdict words stay the same, only the
instance after `ApplyDefaults` differs). 6 differing
corpus entries = 3 seeds x the 2 jsonschema fuzz functions sharing the probe.

**Against the pre-registered rule.** Met in the letter, on the default branch and
not on a release: a real behaviour difference, no KFZ record, explained by an
upstream commit, reproducible from synthetic input. Honest reading:

- It is a benign upstream feature change (defaults now follow `$ref`), not a bug
  and not a vulnerability. It is a behaviour change a pin bump would bring, which
  is what the mode is for.
- The differential replay alone did not find it. The fuzz-the-diff step found it,
  by naming a changed function the corpus never reached.
- On the releases, plain replay found nothing: yaml moved three modules (6 changed
  functions, 4 of them reached) with identical output on 266 inputs; the other
  three harnesses have no newer release than the pin.
- Hit rate is low for a corpus this size (control: 2 of 213), so "no difference"
  on yaml, uritemplate and pkcs8 means "none in this corpus", not "none".

Decision recorded: keep both modes, run `vdiff.py all --against head` before a pin
bump and whenever the drift report flags a bump candidate. Not scheduled on its
own. Grow the corpus on pve01 once the wave-2 campaign is done.
