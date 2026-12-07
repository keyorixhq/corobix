# upstream-wave1/goxmldsig

**Library under test:** `github.com/russellhaering/goxmldsig` v1.6.1 with
`github.com/beevik/etree` v1.8.1 (Keyorix origin/main 87586ad0e pins; reached via
`internal/saml` → `crewjam/saml`).

**Property:** `ValidationContext.Validate` accepts exactly the content that was
signed, and the element it returns is that content.

**Upstream coverage, read first:** goxmldsig's six fuzz targets are crash/hang-only.
`FuzzSignRoundTrip` signs and validates but never checks the result.
`harnesses/libs` `FuzzSAMLSignatureWrapping` mutates the signature machinery of
one fixed SAML response at the crewjam layer. This harness lets the fuzzer choose
the document's shape, mutates the signed content, and judges the result with a
fingerprint that is independent of the library.

**What a case does:** sign (real ECDSA P-256; canonicalizer chosen by the fuzzer:
C14N 1.1 [library default], exclusive C14N 1.0, or C14N 1.0) → serialize and
reparse → the baseline must verify → apply one of 12 mutations → serialize,
reparse, `Validate`.

| Oracle | Fires when |
|---|---|
| CRITICAL-1 | accepted, and the mutated tree's fingerprint ≠ the signed tree's |
| CRITICAL-2 | accepted, and the element `Validate` returns fingerprints ≠ the signed content |
| PRESERVE | a mutation that preserves content under all three canonicalizers (attribute reorder, comment insertion, `<a/>`→`<a></a>`, redundant ns redeclaration) is rejected (interop, not security) |

The CRITICAL checks key on the fingerprint (`fingerprint_test.go`), not on the
mutation label, so a mutation that turns out to be a no-op cannot raise a false
alarm. The fingerprint deliberately ignores prefixes. C14N treats prefixes as
significant, so prefix renaming is **not** in the preserving set: renaming one
breaks signatures by design.

| Target | Document source | Measured on Mac (2 workers, 45 s) |
|---|---|---|
| `FuzzXMLDSigGeneratedContentMutation` | `genDoc`: grammar over fuzz bytes, always well-formed | ~2.5k execs/s, 100% reach the oracle |
| `FuzzXMLDSigSignedContentMutation` | raw XML bytes | ~25k execs/s, but 92% stop at "does not parse" (4% reach the oracle) |

Prefer the generated target for long runs.

**Calibration:** `TestOracleCalibration` runs every seed × canonicalizer × op.
Each content-changing op must change the fingerprint (so CRITICAL-1 can fire) and
must be rejected; each preserving op must leave the fingerprint equal and must
verify. It passes.

**Reach accounting:** `WAVE1_REACH=<file>` appends one byte per execution:
`p` unparseable, `b` baseline does not verify, `m` mutated doc unparseable,
`a` accepted, `r` rejected.

**Side observation, triaged (observation, not a finding):** in the raw-bytes
target, 3.8% of inputs signed but did not verify after a serialize and reparse
(`b`). `TestTriageBaselineFailures` (`WAVE1_TRIAGE_CORPUS=<corpus dir>`) took the
20 such inputs in the cached corpus:
- **All 20 fail `Validate` even in memory**, with no serialization involved. So
  this is not an artifact of the reserialize step.
- **All 20 are not namespace-well-formed:** an element or attribute prefix has no
  binding, which etree accepts.
- **They occur only with the inclusive canonicalizers** (C14N 1.1 and 1.0), never
  with exclusive C14N.
- **Where they fail:** 12 at the reference digest (the canonical form changes
  around namespace declarations or the ID attribute once the Signature element is
  added and removed), and 8 at the SignedInfo signature check.

No namespace-well-formed document failed. The generated target, which always
declares its prefixes, had none of these in 157k executions. The failure is
fail-closed (a valid signature is rejected), so it has no security impact; at most
`SignEnveloped` could refuse such input. The raw target now skips
non-namespace-well-formed documents (reach stage `n`). A fresh 30 s run then
showed `b` = 0 over 1.31M executions.
