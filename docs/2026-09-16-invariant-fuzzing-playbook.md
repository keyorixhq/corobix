# Playbook — invariant fuzzing across keyorix / dashdiag / third-party libs

Date: 2026-09-16. The reusable method behind the novel fuzzers, extracted so the next harness
is a fill-in-the-table exercise, not a fresh design. The **harnesses stay domain-specific**
(they encode what a verdict/decision/signature *means* — generalising the oracle itself would
reintroduce the "AI-as-oracle" unsoundness we avoid). What generalises is the **method + a small
set of oracle scaffolds + the sound-assertion discipline**.

## The shape every one of our fuzzers has
1. A harness at a **real entry point** (a parse boundary, an API, a CLI dispatch).
2. A **sound oracle that is NOT "did it crash"** — one of the five types below.
3. **Assert only the direction that cannot false-positive** (deny/agree/bounded/unchanged),
   never the direction with legitimate exceptions ("must accept", "must 200", "must differ").
4. For **walled** entry points (signature/MAC/checksum/magic-bytes/compression), **seed the pour
   inside the wall**: start from a valid fixture and mutate outward, because random mutation
   can't manufacture a valid wall but a real attacker presents one. (You pour where the attacker
   can pour — see the reachability note in the article draft.)

## The five oracle types (the portable pieces)

| Oracle | Needs | Assert (sound direction) | keyorix | dashdiag | third-party libs |
|---|---|---|---|---|---|
| **Differential** — two impls agree | 2 implementations | error-CLASS + value agree after normalising ids/timestamps/order | dual-backend PG⇄SQLite | old-vs-new version; parser-vs-reference | lib-vs-lib, pinned-vs-latest, signed-vs-mutated (SAML XSW ✅) |
| **Model** — re-derive a robust property from a tiny lockstep rule | a checkable rule | the real output == the rule's output (deny-direction for authz) | authz shadow model (`FuzzCoreOperationSequence`) | verdict-count re-derivation (`FuzzCollectDNFVerdict` ✅) | rarely (parsers are stateless) |
| **Metamorphic** — a transform that must / must-not change the output | *nothing extra* | output unchanged under neutral transforms; changes by exactly the expected delta | (add later) | **the gap** — permutation / neutral-mutation invariance of a verdict | **the gap** — round-trip / idempotence / neutral-mutation |
| **Bounded-work** — time/allocs bounded vs input size | a resource guard | work ≤ O(input); no hang; depth-capped | `fuzzutil.Guard` | none yet (add a Guard) | digitorus BER→DER DoS class |
| **In-wall seeding** — seed from a valid fixture, mutate outward | a real fixture | (enables the others behind a wall) | SAML signed fixture | real captured tool output (Replay) | valid PKCS7/JWT/XML |

Note (2026-11-18) on bounded-work: for length-prefixed protocols the bound is the product's own
cap (an absolute ceiling), not a per-input-byte slope; the harness must also be built through the
same hardened constructor as the product (see the pgx/mysql root-cause doc).

**Metamorphic is the highest-leverage generalisation** because it needs no second implementation
and no state, so it covers exactly the cases where differential and model are awkward — stateless
parsers (libs) and dashdiag's mostly-stateless collectors. Examples:
- dashdiag: reorder the `dpkg -l`/apt lines → the "missing security updates" count must not
  change; insert a blank/comment line → unchanged; add exactly one advisory line → count +1.
- libs: `parse(serialize(parse(x))) == parse(x)` (etree, xml-roundtrip); a whitespace/attribute-
  reorder mutation must not flip a JWT's verify decision.

## Per-project fit (what to skip so it stays high-signal)
- **keyorix** (stateful service, security boundaries): all five. The live-API / stateful tiers are
  its sweet spot *because* it is a stateful app — that part does NOT travel to the others.
- **dashdiag** (CLI, little state, no trust decision → no bypass oracle): model ✅ + **metamorphic**
  + **cross-version differential** + in-wall Replay seeding + a **Guard** for the DoS class. Skip
  live-API/stateful.
- **third-party libs** (parsers, supply chain): **differential** + **metamorphic** + **bounded-work**
  + in-wall seeding. Skip model and live-API. Endgame = coordinated disclosure, not a merge; scope
  to *our* call path at the *pinned* version.

## The reusable-asset decision
Do **not** build a shared Go module first — dashdiag is a separate module that deliberately has no
`fuzzutil`, and a cross-repo dependency adds tag/version drag across three repos for thin code.
Instead:
1. This playbook + copy-paste scaffold snippets per repo: a `metamorphic(relations)` runner, a
   `differential(a,b,normalise)` runner, a `guard`.
2. Extract a tiny shared module **only** for the two truly generic bits (`Guard` + the
   metamorphic/differential runners) *if/when* the duplication actually hurts.
   (2026-11-16 update: the resguard extraction backlog item is that decision, for the resource half.)

## Scaffold sketches (copy-paste per repo)
```go
// metamorphic: f(x) and f(T(x)) must satisfy rel for every neutral transform T.
func metamorphic[I, O any](t testing.TB, x I, f func(I) O,
    transforms []func(I) I, rel func(base, mutated O) bool) {
    base := f(x)
    for _, T := range transforms {
        if got := f(T(x)); !rel(base, got) {
            t.Fatalf("metamorphic violation: transform changed the output")
        }
    }
}

// differential: two impls must agree after normalisation.
func differential[I, O any](t testing.TB, x I, a, b func(I) (O, error), agree func(O, O) bool) {
    ao, ae := a(x); bo, be := b(x)
    if (ae == nil) != (be == nil) { t.Fatalf("error-class disagreement: %v vs %v", ae, be) }
    if ae == nil && !agree(ao, bo) { t.Fatalf("value disagreement") }
}
```

## Instantiation backlog (ordered — see the two source docs)
- **dashdiag** (`claude/2026-09-15-dashdiag-verdict-integrity-harness-and-soaking-strategy.md`):
  metamorphic verdict-invariance on the apt/dnf/tdnf counters (this session, item b); then
  virt/container Replay + verdict; a `Guard` for the DoS class.
- **third-party** (`claude/2026-09-15-thirdparty-libs-invariant-harness-targets.md`): jwt
  algorithm-confusion (this session, item c); xmlenc decryption-oracle; digitorus bounded-work;
  etree/xml-roundtrip idempotence.

## Related
- `claude/2026-09-16-spec-live-api-invariant-fuzzing.md`, `...spec-stateful-operation-sequence...`,
  `...spec-dual-backend-differential...` (the three keyorix novel-fuzzer specs).
- `claude/2026-09-16-article-ai-fuzzing-draft.md` (the "you pour where the attacker can pour"
  reachability argument that underpins in-wall seeding).
