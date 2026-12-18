# DUALV1 part 2: live differential fuzzing of the old and the new version in one process

Status: design only, no code. Part 1 (replay of kept inputs on two versions: `crbx-fz vdiff`, `vdiff-feed`, `vdiff-night`,
`bump-check`) is built.

## 1. Why replay is not enough

Replay sees only differences on inputs that were found by fuzzing ONE version. A branch the new version added is never
entered by an input found on the old one, so `bump-check` cannot see it (see its runbook, section 3). A live differential
fuzzer feeds the same mutated input to both versions and treats "they disagree" as the signal, so coverage of both versions
steers the mutation.

## 2. Shape

One fuzz binary links both versions. Go allows one version of a module path per build, so the second version is imported
under another path:

- `lib` (pinned, `x1`) and `lib2` (the other version, `x2`): a `-next` sibling module made by copying the other tree and
  rewriting its module path (and the import paths inside it) to `example.com/lib/_next`; or `replace lib2 => ../lib-next`
  in the harness module. The sibling is generated, never edited by hand, and re-synced when the pin or the other version moves.
- Harness `FuzzDiffXxx(f *testing.F)`: `a := x1.Xxx(data)`, `b := x2.Xxx(data)` inside `withinDeadline`, each under `recover`; the
  oracle is the `vdiff.Classify` of the two digests (same normalisation as the replay: result word, plain values, error type;
  panic text and error wording ignored). A pointer or struct result is compared by a declared projection (`Normalise`
  per library), otherwise on the result word alone.
- A disagreement is a kept input plus a lead record (target, both versions, class, 12-digit digest). Never a finding by itself.
- Shared global state (registries, `init` side effects, `sync.Once`) is the main hazard: two copies of a library in one process
  have separate package variables, but a library that registers with a third package (a codec table, a global algorithm
  registry) can have both copies write to it.

## 3. What it needs

1. The `-next` generator and its sync (weekly, or on a bump): copy tree, rewrite module and import paths, run the library's
   tests once as a sanity check. Rewriting fails on `go:linkname`, cgo, generated code with a path embedded, and `internal/`
   packages shared with a third module.
2. A per-library projection for non-plain results, and a per-library nondeterminism list (maps, time, randomness) so that
   self-disagreement is measured first: run the harness with `x1` against `x1`; a library that disagrees with itself cannot
   be used.
3. An allowlist row per library (the BACKLOG DUALV1 allowlist), and the engine's `harness` template for the two-call shape.
4. Corpus: seed from the kept inputs of both versions (`vdiff-feed` already keeps the ones that reach changed code).
5. The finding path: a disagreement is a lead (`library_version` already records the fuzzed version).

## 4. Cost

- Build: about two libraries' compile time plus the generated sibling; the binary is twice as large.
- Throughput: each input runs twice, so execs per second are about half of a single-version target; coverage is instrumented
  for both copies, so the corpus grows faster.
- Budget: DUALV1 proposed 70 % single-version fuzzing, 30 % differential. A library is worth the 30 % only when it has a recent
  bump or a pin behind.
- People: the first library costs the generator and the projection (effort not measured; a guess of a few days); each further library is a
  projection, a nondeterminism check and an allowlist row.
- Risk: false leads from intended behaviour changes (every bump has some). The triage rubric must say "a difference between
  versions is a lead"; a changelog check (not built) would cut the noise.

## 5. Which libraries first

| library | why first | hazard |
|---|---|---|
| pkcs7 (`go.mozilla.org/pkcs7` and forks) | many forks and pins behind; parsers with plain results (`error` type, decoded bytes) | results are `*PKCS7`: needs a projection (content, signer count, certificate count) |
| saml (`crewjam/saml`, `russellhaering/gosaml2`) | security-relevant verification outcomes (accepted or rejected) are the exact thing a bump can flip | XML library state, time-dependent validation: inject a fixed clock |
| jwt (`golang-jwt/jwt`, `lestrrat-go/jwx`) | small input, a boolean verdict, many releases, bumps are frequent | key material fixed in the harness; algorithm registry is global in some libraries |

Order: jwt (simplest oracle, proves the generator), then pkcs7 (projection), then saml (clock and XML state).

## 6. Not decided here

Whether the second version is the newest release, the newest patch of the pinned minor, or each in turn; where the
`-next` modules live; whether a live differential target runs in the nightly or only after a bump (`bump-check` says `differs`
or `no-diff` first and is the cheap trigger).
