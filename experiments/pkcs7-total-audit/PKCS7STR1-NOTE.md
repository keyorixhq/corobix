# PKCS7STR1: strengthening the Keyorix pkcs7 fuzz targets (code only)

Library pin: github.com/digitorus/pkcs7 a476de3098e4 (read from the module download, not modified).
Harness: `harnesses/pkcs7/lc` (package `lcpkg`, copies of keyorix/internal/libconformance/*_pkcs7_fuzz_test.go) and
`harnesses/pkcs7/fuzzutil`; the package runs when placed at `aiharness3/pkcs7/lc` inside a copy of the library.
Nothing in the library or in Keyorix was touched. No fuzzing and no `crbx-fz health` were run.

## What "killed" means here (and what it does not)
"Seed run" = `go test -count=1 -run '^FuzzTarget$'` in a throwaway copy of the pinned library with ONE mutant
applied by hand (`PKCS7STR1-tools/mutate.py`, mutants from the 12 health JSONs, 96 unique mutants,
operators cond-negate / cmp-flip / cmp-boundary, applied by line; for cmp operators the first occurrence on the line is
flipped). The harness lives inside the copy, so no `-modfile`/`replace` is needed (same effect, module cache untouched).
A mutant counts as addressed when that seed run FAILS on it and PASSES on the unchanged library
(`go test -count=1 ./aiharness3/pkcs7/lc/` passes, 18 s; `crbx-fz check --seeds`: 14 fuzz targets, 0 without positive control, 0 failing seeds).
This is stricter than the health run for killing (no fuzz time), but it is NOT the health measurement: the owner's number
can differ (other mutant file path, `--time 5s`, seeds-only reach). "Before" below is the same replay run on the baseline
harness (commit a46d027), not the health numbers (which also got kills from 5 s of fuzzing).

Result per target (rows = mutant x target; before/after = killed by the seed run):

| target | rows | before | after | left |
|---|---|---|---|---|
| VerifyWithOpts | 20 | 4 | 20 | - |
| VerifyWithChain | 5 | 1 | 4 | verify-97 (dead code for this entry point) |
| VerifyWithChainAtTime | 5 | 1 | 5 | - |
| Decrypt (incl. 11 ML-KEM mutants in kem.go) | 20 | 0 | 20 | - |
| DecryptUsingPSK | 1 | 0 | 1 | - |
| Encrypt | 20 | 4 | 20 | - |
| EncryptUsingPSK | 14 | 4 | 12 | encrypt-98, encrypt-156 (dead for this entry point) |
| AddSigner (FuzzPKCS7Sign, includes the Finish mutant) | 15 | 7 | 12 | sign-169 (dead), sign-237 x2 (equivalent) |
| AddSignerChain (FuzzPKCS7SignWithChain) | 20 | 9 | 19 | sign-237 `>` to `>=` (equivalent) |
| SignWithoutAttr | 9 | 1 | 9 | - |
| DegenerateCertificate | 3 | 0 | 3 | - |

Left, with reason:
- verify.go:97 for VerifyWithChain: the loop only runs when `opts.CurrentTime` is non-zero; `VerifyWithChain` never sets it. Dead code from this entry point (it is killed from VerifyWithOpts and VerifyWithChainAtTime).
- encrypt.go:98 (GCM `rand.Read` error) and :156 (DES `rand.Read` error) for EncryptUsingPSK: inside `if key == nil`, and `EncryptUsingPSK` never passes a nil key (ErrPSKNotProvided first). Dead for this entry point; killed from Encrypt.
- sign.go:169 for AddSigner: `verifyPartialChain` is only called when `len(parents) != 0`; `AddSigner` has no parents. Dead for this entry point; killed from AddSignerChain.
- sign.go:237 `len(parents) > 0` (cond-negate, `>` to `>=`): the guarded statement is `append(sd.certs, parents...)`, a no-op for an empty list. Equivalent mutants (the cond-negate one is killed from AddSignerChain, where parents exist).
Per-mutant table: appendix at the end; raw replay results: `PKCS7STR1-tools/replay-before.tsv`, `replay-after.tsv`, `replay-summary.tsv`.

## Design (one mechanism, used in every harness)
Each Fuzz function gets extra `uint8` arguments. The value 0 keeps the original behaviour byte for byte (every original seed is kept
with 0 appended; original oracles are untouched, `verifyPKCS7ReferenceAccepts` is not modified). A non-zero value selects a
CONSTRUCTED scenario: the fuzz bytes become the content (or plaintext), the harness builds the message with the library's public API
from a multi-key-type PKI, calls the target, and compares with an exact expectation computed from the scenario facts by plain
comparisons (validity windows, EKU lists, signing-time attribute, tampering), never by calling the library under test.
Seeds enumerate the scenarios; the fuzzer mutates content, scenario and call bytes. Every oracle is separated from the library call
through a small `...Impl` function type, so `TestPositiveControl_<Name>` plants known bugs (wrappers/fakes) and fails if one is not caught,
and fails if the oracle fires on the unchanged library. New files: `strengthen_pki_test.go` (PKI: ECDSA, RSA-2048, Ed25519, ML-DSA-44,
EKU codeSigning / timeStamping, expired, not-yet-valid, via intermediate), `verify_scenarios_test.go`, `envelope_scenarios_test.go`,
`envelope_encrypt_test.go`, `sign_scenarios_test.go`, `misc_scenarios_test.go`. Edited: all eight `*_fuzz_test.go`.

### Per function: what is asserted (and what is not)
- VerifyWithOpts / VerifyWithChain / VerifyWithChainAtTime / Verify (144 leaf x mode scenarios x 120 call variants; `scen`, `call`): exact accept/reject for: key types (ECDSA, RSA, Ed25519, ML-DSA), EKU lists incl. nil (library default Any), expired / not-yet-valid leaf, explicit and missing signing time, signing time outside the certificate window, zero vs explicit `CurrentTime` (before, inside, after, inside the expired window), nil truststore, intermediate supplied or not (`opts.Intermediates`, or taken from the message by the Chain variants), missing signer certificate, no authenticated attributes, detached content supplied / missing, tampered content, tampered signature, two signers (second expired, both orders), SHA-256/384/512. 14 planted bugs per entry point. Not asserted: content-type attribute (the library has a TODO and ignores it), error text, CRLs, name constraints, RSA-PSS.
- Decrypt (16 cases x 5 algorithms x 6 tamper variants; `scen`, `tamper`): plaintext round trip for DES-CBC, AES-128/256-CBC, AES-128/256-GCM; RSA one / two / mixed with ML-KEM-768 / -1024 recipients, opener first / second; error kinds (`ErrNotEncryptedContent`, `ErrUnsupportedAlgorithm`, "no enveloped recipient", nil certificate, wrong key, KEM key vs RSA-only envelope, KEM parameter mismatch, version 3 requirement, AES-CBC requirement, unknown content-encryption OID); tampering (last byte, near end, truncation, version patch, OID patch): GCM must fail, CBC must not return the original. 11 planted bugs. Not asserted: confidentiality, interop, RSA-OAEP.
- DecryptUsingPSK: 36 scenarios x 4 tamper variants: right key, wrong key, short key, empty key (must be a key-size error), message that is not EncryptedData (`ErrNotEncryptedContent`), GCM/CBC behaviour. 6 planted bugs.
- Encrypt / EncryptUsingPSK: round trip through Decrypt / DecryptUsingPSK for all five algorithms, content lengths 0..40 and block boundaries, every recipient mix; DER structure decoded with the harness's own types (content types, version 0/3, recipient count, algorithm OID, IV length, GCM nonce 12 / ICV 16, exact ciphertext length, plaintext not visible); two encryptions differ (fresh key/IV); caller's content unchanged; the package variable `ContentEncryptionAlgorithm` is set and restored around every call (`withAlg`, restored also on panic) and Encrypt does not change it; exact errors (`ErrUnsupportedEncryptionAlgorithm`, `ErrPSKNotProvided`, ML-KEM without AES-CBC). 10 / 7 planted bugs.
- AddSigner / AddSignerChain / SignWithoutAttr / Finish: the output is Parsed and compared with the request: certificate list and order, signer issuer and serial, digest and signature OIDs per key type, set and multiplicity of signed attributes, message digest (recomputed with crypto/sha*), signing time (first explicit value wins, skip drops explicit ones, default is now), extra signed/unsigned attributes, detached content, parent list validity (error kind), RemoveAuthenticatedAttributes, non-signer key, signer with an unsupported public key type, DSA key (signature checked independently with crypto/dsa). Verification through `VerifyWithChain` must succeed exactly where the scenario says so. Not asserted: SetEncryptionAlgorithm in AddSigner/AddSignerChain (the library ignores it there), the `config` argument of SignWithoutAttr (ignored by the library).
- GetOnlySigner / UnmarshalSignedAttribute: expectation from `p7.Signers` / `p7.Certificates`; seeds include tokens whose certificate order, missing certificates and zero signers matter.
- DegenerateCertificate: valid certificate sequences must succeed and Parse back to the same certificates, no signers, no content. Not asserted: rejection of garbage (the library does not validate its input).

## Findings made while building the oracles (none asserted by a harness; each replayed 3 times on the pin)
No reach into Keyorix for any of them: Keyorix calls only `pkcs7.Parse` and `PKCS7.VerifyWithOpts`, none of these functions. Proposals are issue-ready text; no tracking issue was checked or created (TODO-ISSUE).
1. DEFECT (robustness, API misuse): `pkcs7.Encrypt(content, []*x509.Certificate{nil})` panics with a nil dereference in `makeRecipientInfo` (`recipient.PublicKey`). Proposal: return an error for a nil recipient (the ML-KEM path already does).
2. HARDENING: `pad()` appends to the caller's slice (`append(data, pad...)`), so `Encrypt`/`EncryptUsingPSK` write the padding into the spare capacity of the caller's backing array (replay: a 5-byte slice with 59 spare bytes of 0xAA is modified). Proposal: copy before padding.
3. HARDENING (interoperability): the content-encryption key length is not tied to the algorithm OID: `EncryptUsingPSK` with AES-128-GCM and a 32-byte key succeeds and labels the message AES-128-GCM although AES-256 was used (24-byte keys likewise). Proposal: require the key length of the selected algorithm.
4. By code reading only, not replayed: verification does not compare the content-type attribute with the encapsulated content type (the TODO(fullsailor) comments in verifySignature and verifySignatureAtTime), and `SetEncryptionAlgorithm` has no effect on `AddSigner`/`AddSignerChain`. Relevant to Keyorix only as a documented limitation of `VerifyWithOpts`.

## Honest account of the work
Planted-bug controls were watched fail while the harness was built (examples, all fixed in the oracle, not in the expectation: "short-key-padded" and "ignores-gcm-auth" passed an oracle that only compared plaintext, "errors-swallowed", "dsa-signs-wrong-content" and "first-certificate" / "zero-signers-ok" needed a stronger fixture or check). Three premises were wrong at first and were corrected in the expectation after reading the library code: KEM-key decrypt of an RSA-only envelope reports the version-3 requirement before it looks for a recipient; the GCM parameters are a SEQUENCE inside the AlgorithmIdentifier parameters; `DES-CBC` is not an acceptable content cipher for ML-KEM recipients (only AES-CBC).

## Not verified
- No fuzzing was run; the new oracles are exact expectations over a finite scenario grid and are untested against fuzz-found inputs (false positives on exotic mutated scenario/call bytes would show up as a failing fuzz run and need triage).
- The kill rate under `crbx-fz health` (different mutant path, 5 s budget, extra start-up per process of about one second for key generation) was not measured. Seeds: about 750 per verify target, 190 for Decrypt, about 270 for Encrypt; each target's seed run takes under 1 s.
- Only the operator kinds present in the health JSONs were replayed (cond-negate, cmp-flip, cmp-boundary), by line, first occurrence of the operator.
- Assertions depend on `time.Now()` only through windows of 2000..2100 and the leaf valid from 2090; they are computed from `now`, but a clock before 2000 or the fixed times 1990/2026/2150 relative to future certificate windows were not re-reasoned beyond 2100.
- Tests that mutate the process-wide `ContentEncryptionAlgorithm` serialize through one mutex; running them concurrently with other code that sets it is not supported.

## Carrying a change back into keyorix/internal/libconformance
1. Copy the 8 edited `*_fuzz_test.go` and the 6 new `*_test.go` files (same package `lcpkg`); fix the single import path of `fuzzutil` to the Keyorix one (only `fuzzutil.Guard` is used). Needs Go 1.27 (crypto/mldsa, crypto/mlkem) as the pin does.
2. The Fuzz signatures changed (extra `uint8` arguments). Existing corpus files under `testdata/fuzz/Fuzz*/` have the old argument list and must be migrated by appending the missing `byte(0)` lines (value 0 = old behaviour); otherwise `go test` fails on them.
3. Run `gofmt`, `go vet`, `go test -count=1 ./...` (about 18 s) and `crbx-fz check --seeds` there; then re-measure with `crbx-fz health`.
4. Keep `PKCS7STR1-tools/mutate.py` + `mutants.tsv` to replay the hand-applied mutants: `sync.sh LIBCOPY` copies the harness into a copy of the pinned library, `mutate.py LIBCOPY mutants.tsv OUT.tsv [ID_REGEX]` replays.

## Appendix: per-mutant seed replay (before = baseline harness a46d027, after = this change)
| mutant (file-line-operator) | was | target | seed replay before | after |
|---|---|---|---|---|
| decrypt-28-cond-negate | `!ok` | PKCS7Decrypt | survived | killed |
| decrypt-34-cond-negate | `err != nil` | PKCS7Decrypt | survived | killed |
| decrypt-46-cond-negate | `ok` | PKCS7Decrypt | survived | killed |
| decrypt-47-cond-negate | `data.Version != 3` | PKCS7Decrypt | survived | killed |
| decrypt-56-cond-negate | `err != nil` | PKCS7Decrypt | survived | killed |
| decrypt-70-cond-negate | `!ok` | PKCS7DecryptUsingPSK | survived | killed |
| decrypt-201-cmp-flip | `!=` | PKCS7Decrypt | survived | killed |
| decrypt-201-cond-negate | `raw.Class != 0 || raw.Tag != asn1.TagSequence` | PKCS7Decrypt | survived | killed |
| decrypt-206-cond-negate | `err != nil` | PKCS7Decrypt | survived | killed |
| decrypt-212-cond-negate | `isCertMatchForIssuerAndSerial(cert, recp.Issu...` | PKCS7Decrypt | survived | killed |
| encrypt-93-cond-negate | `key == nil` | PKCS7Encrypt | survived | killed |
| encrypt-93-cond-negate | `key == nil` | PKCS7EncryptUsingPSK | survived | killed |
| encrypt-98-cond-negate | `err != nil` | PKCS7Encrypt | survived | killed |
| encrypt-98-cond-negate | `err != nil` | PKCS7EncryptUsingPSK | survived | survived |
| encrypt-107-cond-negate | `err != nil` | PKCS7Encrypt | survived | killed |
| encrypt-107-cond-negate | `err != nil` | PKCS7EncryptUsingPSK | survived | killed |
| encrypt-113-cond-negate | `err != nil` | PKCS7Encrypt | survived | killed |
| encrypt-113-cond-negate | `err != nil` | PKCS7EncryptUsingPSK | survived | killed |
| encrypt-118-cond-negate | `err != nil` | PKCS7Encrypt | survived | killed |
| encrypt-118-cond-negate | `err != nil` | PKCS7EncryptUsingPSK | survived | killed |
| encrypt-131-cond-negate | `err != nil` | PKCS7Encrypt | survived | killed |
| encrypt-131-cond-negate | `err != nil` | PKCS7EncryptUsingPSK | survived | killed |
| encrypt-151-cond-negate | `key == nil` | PKCS7Encrypt | survived | killed |
| encrypt-151-cond-negate | `key == nil` | PKCS7EncryptUsingPSK | survived | killed |
| encrypt-156-cond-negate | `err != nil` | PKCS7Encrypt | killed | killed |
| encrypt-156-cond-negate | `err != nil` | PKCS7EncryptUsingPSK | survived | survived |
| encrypt-164-cond-negate | `err != nil` | PKCS7Encrypt | killed | killed |
| encrypt-164-cond-negate | `err != nil` | PKCS7EncryptUsingPSK | killed | killed |
| encrypt-170-cond-negate | `err != nil` | PKCS7Encrypt | killed | killed |
| encrypt-170-cond-negate | `err != nil` | PKCS7EncryptUsingPSK | killed | killed |
| encrypt-175-cond-negate | `err != nil` | PKCS7Encrypt | killed | killed |
| encrypt-175-cond-negate | `err != nil` | PKCS7EncryptUsingPSK | killed | killed |
| encrypt-208-cond-negate | `key == nil` | PKCS7Encrypt | survived | killed |
| encrypt-221-cond-negate | `err != nil` | PKCS7Encrypt | survived | killed |
| encrypt-227-cond-negate | `err != nil` | PKCS7Encrypt | survived | killed |
| encrypt-232-cond-negate | `err != nil` | PKCS7Encrypt | survived | killed |
| encrypt-286-cond-negate | `err != nil` | PKCS7Encrypt | survived | killed |
| encrypt-299-cond-negate | `err != nil` | PKCS7Encrypt | survived | killed |
| encrypt-302-cond-negate | `usesOtherRecipientInfo` | PKCS7Encrypt | survived | killed |
| encrypt-315-cond-negate | `err != nil` | PKCS7Encrypt | survived | killed |
| encrypt-334-cond-negate | `key == nil` | PKCS7EncryptUsingPSK | survived | killed |
| encrypt-352-cond-negate | `err != nil` | PKCS7EncryptUsingPSK | killed | killed |
| encrypt-362-cond-negate | `err != nil` | PKCS7EncryptUsingPSK | survived | killed |
| encrypt-381-cond-negate | `ok` | PKCS7Encrypt | survived | killed |
| kem-227-cond-negate | `!ok` | PKCS7Decrypt | survived | killed |
| kem-232-cmp-flip | `!=` | PKCS7Decrypt | survived | killed |
| kem-236-cond-negate | `err != nil` | PKCS7Decrypt | survived | killed |
| kem-239-cond-negate | `!other.Type.Equal(OIDOtherRecipientInfoKEM)` | PKCS7Decrypt | survived | killed |
| kem-248-cond-negate | `len(rest) != 0` | PKCS7Decrypt | survived | killed |
| kem-255-cond-negate | `!matches` | PKCS7Decrypt | survived | killed |
| kem-258-cond-negate | `info.Version != 0` | PKCS7Decrypt | survived | killed |
| kem-264-cond-negate | `algorithmIdentifierHasParameters(info.KEM)` | PKCS7Decrypt | survived | killed |
| kem-270-cmp-flip | `!=` | PKCS7Decrypt | survived | killed |
| kem-270-cond-negate | `!info.Wrap.Algorithm.Equal(OIDKeyWrapAES256) ...` | PKCS7Decrypt | survived | killed |
| kem-280-cond-negate | `err != nil` | PKCS7Decrypt | survived | killed |
| sign-103-cond-negate | `err != nil` | PKCS7SignWithChain | killed | killed |
| sign-155-cond-negate | `err != nil` | PKCS7Sign | killed | killed |
| sign-155-cond-negate | `err != nil` | PKCS7SignWithChain | killed | killed |
| sign-164-cond-negate | `len(parents) == 0` | PKCS7Sign | survived | killed |
| sign-164-cond-negate | `len(parents) == 0` | PKCS7SignWithChain | survived | killed |
| sign-169-cond-negate | `err != nil` | PKCS7Sign | survived | survived |
| sign-169-cond-negate | `err != nil` | PKCS7SignWithChain | killed | killed |
| sign-179-cond-negate | `err != nil` | PKCS7Sign | killed | killed |
| sign-179-cond-negate | `err != nil` | PKCS7SignWithChain | killed | killed |
| sign-192-cond-negate | `!config.SkipSigningTime && !hasExplicitSignin...` | PKCS7Sign | survived | killed |
| sign-197-cond-negate | `attr.Type.Equal(OIDAttributeSigningTime)` | PKCS7Sign | survived | killed |
| sign-197-cond-negate | `attr.Type.Equal(OIDAttributeSigningTime)` | PKCS7SignWithChain | survived | killed |
| sign-198-cond-negate | `config.SkipSigningTime || addedExplicitSignin...` | PKCS7Sign | survived | killed |
| sign-198-cond-negate | `config.SkipSigningTime || addedExplicitSignin...` | PKCS7SignWithChain | survived | killed |
| sign-206-cond-negate | `err != nil` | PKCS7Sign | killed | killed |
| sign-206-cond-negate | `err != nil` | PKCS7SignWithChain | killed | killed |
| sign-214-cond-negate | `err != nil` | PKCS7Sign | killed | killed |
| sign-214-cond-negate | `err != nil` | PKCS7SignWithChain | killed | killed |
| sign-219-cond-negate | `err != nil` | PKCS7Sign | killed | killed |
| sign-223-cond-negate | `err != nil` | PKCS7Sign | killed | killed |
| sign-223-cond-negate | `err != nil` | PKCS7SignWithChain | killed | killed |
| sign-235-cond-negate | `!config.SkipCertificates` | PKCS7Sign | killed | killed |
| sign-235-cond-negate | `!config.SkipCertificates` | PKCS7SignWithChain | killed | killed |
| sign-237-cmp-boundary | `>` | PKCS7Sign | survived | survived |
| sign-237-cmp-boundary | `>` | PKCS7SignWithChain | survived | survived |
| sign-237-cond-negate | `len(parents) > 0` | PKCS7Sign | survived | survived |
| sign-237-cond-negate | `len(parents) > 0` | PKCS7SignWithChain | killed | killed |
| sign-254-cond-negate | `err != nil` | PKCS7SignWithoutAttr | survived | killed |
| sign-259-cond-negate | `err != nil` | PKCS7SignWithoutAttr | survived | killed |
| sign-267-cond-negate | `err != nil` | PKCS7SignWithoutAttr | survived | killed |
| sign-329-cond-negate | `err != nil` | PKCS7Sign | survived | killed |
| sign-359-cond-negate | `len(parents) == 0` | PKCS7SignWithChain | survived | killed |
| sign-363-cond-negate | `err != nil` | PKCS7SignWithChain | survived | killed |
| sign-366-cond-negate | `len(parents) == 1` | PKCS7SignWithChain | survived | killed |
| sign-384-cond-negate | `ok` | PKCS7SignWithoutAttr | killed | killed |
| sign-390-cond-negate | `!ok` | PKCS7SignWithChain | survived | killed |
| sign-390-cond-negate | `!ok` | PKCS7SignWithoutAttr | survived | killed |
| sign-393-cond-negate | `ok` | PKCS7SignWithChain | survived | killed |
| sign-393-cond-negate | `ok` | PKCS7SignWithoutAttr | survived | killed |
| sign-398-cond-negate | `signatureOID == nil` | PKCS7SignWithChain | survived | killed |
| sign-398-cond-negate | `signatureOID == nil` | PKCS7SignWithoutAttr | survived | killed |
| sign-401-cond-negate | `err != nil` | PKCS7SignWithChain | survived | killed |
| sign-401-cond-negate | `err != nil` | PKCS7SignWithoutAttr | survived | killed |
| sign-406-cond-negate | `ok` | PKCS7SignWithoutAttr | survived | killed |
| sign-457-cond-negate | `err != nil` | PKCS7DegenerateCertificate | survived | killed |
| sign-467-cond-negate | `err != nil` | PKCS7DegenerateCertificate | survived | killed |
| sign-478-cond-negate | `err != nil` | PKCS7DegenerateCertificate | survived | killed |
| verify-76-cond-negate | `opts.KeyUsages == nil` | PKCS7VerifyWithChain | survived | killed |
| verify-76-cond-negate | `opts.KeyUsages == nil` | PKCS7VerifyWithChainAtTime | survived | killed |
| verify-76-cond-negate | `opts.KeyUsages == nil` | PKCS7VerifyWithOpts | survived | killed |
| verify-80-cond-negate | `len(p7.Signers) == 0` | PKCS7VerifyWithChain | killed | killed |
| verify-80-cond-negate | `len(p7.Signers) == 0` | PKCS7VerifyWithChainAtTime | killed | killed |
| verify-80-cond-negate | `len(p7.Signers) == 0` | PKCS7VerifyWithOpts | killed | killed |
| verify-86-cond-negate | `opts.CurrentTime.IsZero()` | PKCS7VerifyWithChain | survived | killed |
| verify-86-cond-negate | `opts.CurrentTime.IsZero()` | PKCS7VerifyWithChainAtTime | survived | killed |
| verify-86-cond-negate | `opts.CurrentTime.IsZero()` | PKCS7VerifyWithOpts | survived | killed |
| verify-88-cond-negate | `err != nil` | PKCS7VerifyWithChain | survived | killed |
| verify-88-cond-negate | `err != nil` | PKCS7VerifyWithChainAtTime | survived | killed |
| verify-97-cond-negate | `err != nil` | PKCS7VerifyWithChain | survived | survived |
| verify-97-cond-negate | `err != nil` | PKCS7VerifyWithChainAtTime | survived | killed |
| verify-97-cond-negate | `err != nil` | PKCS7VerifyWithOpts | survived | killed |
| verify-107-cond-negate | `ee == nil` | PKCS7VerifyWithOpts | killed | killed |
| verify-110-cond-negate | `len(signer.AuthenticatedAttributes) > 0` | PKCS7VerifyWithOpts | killed | killed |
| verify-117-cond-negate | `err != nil` | PKCS7VerifyWithOpts | survived | killed |
| verify-121-cond-negate | `err != nil` | PKCS7VerifyWithOpts | survived | killed |
| verify-134-cond-negate | `err != nil` | PKCS7VerifyWithOpts | survived | killed |
| verify-138-cond-negate | `err == nil` | PKCS7VerifyWithOpts | survived | killed |
| verify-148-cond-negate | `opts.Roots != nil` | PKCS7VerifyWithOpts | survived | killed |
| verify-150-cond-negate | `err != nil` | PKCS7VerifyWithOpts | killed | killed |
| verify-164-cond-negate | `ee == nil` | PKCS7VerifyWithOpts | survived | killed |
| verify-168-cmp-boundary | `>` | PKCS7VerifyWithOpts | survived | killed |
| verify-172-cond-negate | `err != nil` | PKCS7VerifyWithOpts | survived | killed |
| verify-182-cond-negate | `subtle.ConstantTimeCompare(digest, computed) ...` | PKCS7VerifyWithOpts | survived | killed |
| verify-189-cond-negate | `err != nil` | PKCS7VerifyWithOpts | survived | killed |
| verify-195-cond-negate | `signingTime.After(ee.NotAfter) || signingTime...` | PKCS7VerifyWithOpts | survived | killed |
| verify-203-cond-negate | `opts.Roots != nil` | PKCS7VerifyWithOpts | survived | killed |
| verify-206-cond-negate | `err != nil` | PKCS7VerifyWithOpts | survived | killed |
