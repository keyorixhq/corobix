# saml-wrapping

Structure-aware XML-signature-wrapping fuzzer for the SAML service-provider
path Keyorix uses: `crewjam/saml` v0.5.1 `ServiceProvider.ParseResponse` over
`goxmldsig` v1.6.1 and `beevik/etree` v1.8.1 (pins: `keyorix-87586ad0e.tsv`).
The service provider is configured as in Keyorix `internal/saml/provider.go`
(`AllowIDPInitiated`, `ValidateAudienceRestriction` requiring a matching
audience). Keyorix's own extra checks (`strictAssertionShape`, the epilogue
check) are deliberately not reproduced: this harness measures the library, and
what reaches Keyorix is decided per candidate (below).

## Invariant ("what was signed" = "what was interpreted")

If the service provider accepts a document, the identity it extracts (assertion
ID, NameID, the `mail` and `eduPersonAffiliation` attribute values, audience,
`NotOnOrAfter`) equals the identity the IdP signed, computed from the generator
spec alone. Rejection is always safe. Classes:

- `wrapping-accept`: accepted, and the identity carries the attacker marker
  (`evil-wrap`). A vulnerability candidate.
- `identity-mismatch`: accepted with a different reading of the signed content
  (for example a NameID cut at a comment). A defect to triage.

## How it works

`gen_test.go` is the IdP: it writes a Response from a `Spec` (which element is
signed, four namespace layouts, five canonicalization algorithms, NameID and
email values split by comments, CDATA or processing instructions), signs with
goxmldsig, then serializes and reparses (so the stale-parent bug of
`SignEnveloped`, KFZ-2026-040, is never in play). `attacks_test.go` has 23
attacker-side operations on the signed tree: unsigned assertion before or after,
wrapped in Extensions, Advice, ds:Object or EncryptedAssertion, ID collision
and rename, duplicated Signature, SignedInfo or Reference, Transform order and
canonicalization swaps, namespace rebinding and dropped declarations, comments
in NameID and attribute values, injected Subject, NameID or AttributeStatement,
signature hoisting, duplicated assertion, stripped signatures.

| Test | Role |
|---|---|
| `TestControl` | all 60 unattacked Specs are accepted with the signed identity (the harness is not passing by rejecting everything) |
| `TestCatalogue` | 23 operations x 3 signing modes x 2 layouts x 2 variants, plus the IdP-side comment/CDATA/PI cases: rejected or identity-preserving |
| `TestPlantedNaiveVerifierCaught` | a verifier that checks the first signature found and reads the first assertion must be flagged by `evil-before`, `wrap-advice`, `dup-id`, `encrypted-wrapper` through the same oracle |
| `TestAcceptanceProbe` | a share of fuzz-shaped inputs is still accepted, so the oracle is exercised |
| `FuzzSAMLWrapping` | input bytes pick the Spec and up to three operations |

## Pre-registered success rule (written before the first fuzz run)

Success needs all of:

1. control, catalogue, planted-defect and acceptance-probe tests pass;
2. `FuzzSAMLWrapping` runs 30 minutes at `-parallel 2` on the Mac with no
   failure, or with failures that triage as real route disagreements;
3. the result is recorded as one of: a candidate (class words and operation
   names only, input kept in the private crashers tree), or "clean negative
   within this operation set" (the honest wording; it does not say the library
   is free of wrapping defects).

A failure caused by the harness (a generator that builds the wrong expected
identity) is fixed and counted as a harness fix, not a finding.

## From a candidate to Keyorix

A candidate is against the library alone. Before it is more than that, replay
the saved input through Keyorix's `Provider.ParseResponse` (origin/main), which
adds namespace-strict shape checks, and record whether Keyorix still accepts
it. Do not post or send anything before that.

## Run

```
cd harnesses/upstream-wave1
./run-wave.sh --only '^saml-wrapping:' --fuzztime 30m --parallel 2
```

Waivers: none (see `known_test.go`); `WAVE1_NO_WAIVERS=1` is honoured for the
replay convention.

## Results (2026-11-06, MacBook Air, 2 workers)

- Tests: control 60/60 accepted with the signed identity; catalogue 301
  documents (23 operations plus the IdP-side cases), 83 accepted and all
  identity-preserving, 218 rejected; planted naive verifier flagged by
  `evil-before`, `wrap-advice`, `dup-id`, `encrypted-wrapper`; acceptance
  probe 84 of 300.
- Fuzz run 1: stopped after 25,441 executions on a panic in the harness
  (`indexIn` returned -1 for a NameID that is not a direct child of Subject).
  Fixed; counted as a harness fix, not a finding.
- Fuzz run 2: 30 minutes, 310,981 executions, no failure.
- Verdict against the pre-registered rule: success, recorded as a clean
  negative within this operation set. It does not say crewjam/saml 0.5.1 is
  free of wrapping defects: it covers 23 operations, three chained at most,
  four namespace layouts and five canonicalization algorithms, against the
  library with Keyorix's audience hook and without Keyorix's shape checks.
- Not covered: encrypted assertions, the artifact binding, Response-level
  attribute and Destination attacks, signature algorithms other than
  RSA-SHA256, and XML parser differentials below etree (the document reaches
  the service provider as bytes, so those are exercised only as far as the
  mutations produce them).
