# etree-xmldsig-sibling

Pair 2 of the sibling-entry-point differential pilot. Compares routes inside
and between `beevik/etree` v1.8.1 and `russellhaering/goxmldsig` v1.6.1 (the
Keyorix pins, `keyorix-87586ad0e.tsv`). It does not look for crashes or the
signed-content property; the goxmldsig harness does that.

| Oracle | Route A | Route B | Target |
|---|---|---|---|
| PARSE-SIBLINGS | `ReadFromBytes` | `ReadFromString`, `ReadFrom` over a one-byte reader and 7-byte chunks | `FuzzEtreeParseSiblings` |
| CANON-PURE | element before `Canonicalize` | element after | `FuzzDsigCanonSiblings` |
| C14N-SIBLINGS | C14N 1.0 | C14N 1.1 (no `xml:*` attribute near the element) | `FuzzDsigCanonSiblings` |
| SIGN-DIGEST | `SignEnveloped` on the tree | `SignEnveloped` on its serialize + reparse | `FuzzDsigSignVerifySiblings` |
| VERIFY-SIBLINGS | `Validate` on the in-memory signed tree | `Validate` on its serialize + reparse | `FuzzDsigSignVerifySiblings` |

A flag is a candidate. Read both routes before recording anything, and keep
inputs only in the private crashers layout.

## Known differences (known_test.go, each with a canary)

- K1: exclusive C14N `Canonicalize` rewrites its input element in place.
  Waived for the exclusive canonicalizer only.
- K2: `SignEnveloped` appends the Signature to a copy without setting its
  parent, so `Validate` on the returned tree can reject what the reparse
  accepts. Waived only for that exact shape (stale parent, in-memory reject,
  reparse accept).

- K3: for a non-root element, C14N 1.0 renders ancestors' in-scope xmlns
  declarations and the goxmldsig C14N 1.1 route does not. Waived only when the
  outputs are equal once all xmlns declarations are removed.

K2 and K3 are real route disagreements, not noise; they are waived so the
fuzzers can look past them, and are candidates for upstream triage.
`WAVE1_NO_WAIVERS=1` turns the waivers off.

## Calibration

`./plant.sh` plants one defect per oracle in temp copies of the libraries and
requires a flag for each, then runs an unpatched control (waivers on) that
must produce none. VERIFY-SIBLINGS is checked against K2 with waivers off.
Run it after any change to the oracles.

## Long run

```
./run-wave.sh --only 'etree-xmldsig-sibling:Fuzz' --fuzztime <d> --rounds <n>
```
