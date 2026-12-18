# ETHARD2: strengthening h01, h03, h05, h16, h17 after `crbx-fz health --callees`

Library pins: digitorus/pkcs7 a476de3098e4, golang-jwt/jwt v5.4.0 (source read from the module cache, downloaded with `go mod download`).
Method (as ETHARD1): each harness keeps its original assertions and seeds and gains an `oracle()` that checks results against an independent
expectation (a model or reference decoder written in the harness, constructed messages with known answers, error kind and message checks) plus a
`TestPositiveControl_*Oracle` that runs the oracle on the unchanged library (must be silent) and on planted-bug wrappers (each must be flagged).
**"Killed" below means: the harness's seed run (`go test -count=1`, no fuzzing) fails when that single mutant is applied to a copy of the library
(`go test -modfile` with a `replace`). This is a local red/green check, NOT the `crbx-fz health` measurement; the kill rate is still to be measured by the owner.**
The replay applied every one of the 20 reported mutants per harness (also the ones the health run already killed) to the pinned source by the line, `was` and `now` fields of the JSON; the mutant file paths in the JSON (`/srv/md/...`) are the copies the health run used.

## h01 `harnesses/pkcs7/h01_pkcs7_Decrypt` (20 mutants, 1 killed in the health run)

| id | line | operator | health class | what the mutant changes | how the harness now observes it |
|----|------|----------|--------------|-------------------------|---------------------------------|
| h01-28 | 28 | cond-negate | reachable-unobserved | enveloped data rejected as 'not encrypted content' / other types fall through | round trip of every cipher must succeed; signed data must give ErrNotEncryptedContent (errors.Is) |
| h01-34 | 34 | cond-negate | reachable-unobserved | recipient-selection error ignored / success reported as error | RSA round trip must return the plaintext; wrong recipient must fail with 'no enveloped recipient' and no bytes |
| h01-46 | 46 | cond-negate | not-reached | ML-KEM key type not recognised / foreign key types enter the KEM branch | ML-KEM-768/1024 round trip (fake cert + mlkem key, Encrypt then Decrypt); ecdsa key must give ErrUnsupportedAlgorithm; RSA envelope + ML-KEM key must give the version-3 error |
| h01-47 | 47 | cond-negate | not-reached | EnvelopedData version 3 check inverted | ML-KEM round trip (version 3 accepted); envelope re-encoded with version 0 / 2 must fail |
| h01-56 | 56 | cond-negate | not-reached | decryptKEMRecipientKey error ignored | ML-KEM round trip; wrong ML-KEM key, other certificate, tampered envelopes must fail |
| h01-201 | 201 | cond-negate | reachable-unobserved | non-SEQUENCE recipient entries processed / SEQUENCE entries skipped | RSA round trip (SEQUENCE must be used); [INTEGER, valid recipient] must still decrypt (entry skipped) |
| h01-201b | 201 | cmp-flip | reachable-unobserved | non-SEQUENCE recipient entries processed / SEQUENCE entries skipped | RSA round trip (SEQUENCE must be used); [INTEGER, valid recipient] must still decrypt (entry skipped) |
| h01-206 | 206 | cond-negate | panic-nil | malformed KeyTransRecipientInfo not reported / valid one reported | round trip; a malformed SEQUENCE recipient must give the 'malformed KeyTransRecipientInfo' error |
| h01-212 | 212 | cond-negate | reachable-unobserved | certificate match inverted | round trip with 1 and 2 recipients; wrong certificate must fail with 'no enveloped recipient' |
| h01-227-kem | 227 | cond-negate | not-reached | decapsulator check inverted | ML-KEM round trip |
| h01-232-kem | 232 | cmp-flip | not-reached | OtherRecipientInfo class/tag filter | ML-KEM round trip |
| h01-236-kem | 236 | cond-negate | not-reached | parseOtherRecipientInfo error ignored | ML-KEM round trip |
| h01-239-kem | 239 | cond-negate | not-reached | OtherRecipientInfo type check inverted | ML-KEM round trip; envelope with another OtherRecipientInfo OID must fail |
| h01-248-kem | 248 | cond-negate | not-reached | trailing-data check inverted | ML-KEM round trip |
| h01-255-kem | 255 | cond-negate | not-reached | recipient-id match inverted | ML-KEM round trip; recipient id of another certificate must fail |
| h01-258-kem | 258 | cond-negate | not-reached | KEMRecipientInfo version check inverted | ML-KEM round trip; KEM info version 1 must fail |
| h01-264-kem | 264 | cond-negate | not-reached | KEM AlgorithmIdentifier parameters check inverted | ML-KEM round trip; KEM / KDF / wrap parameters present must fail; swapped KEM OID must fail |
| h01-270-kem | 270 | cond-negate | not-reached | KDF/wrap/KEK-length check inverted (cond-negate and cmp-flip) | ML-KEM round trip; wrong KDF OID, wrong wrap OID, KEKLength 16 must fail |
| h01-270b-kem | 270 | cmp-flip | not-reached | KDF/wrap/KEK-length check inverted (cond-negate and cmp-flip) | ML-KEM round trip; wrong KDF OID, wrong wrap OID, KEKLength 16 must fail |
| h01-280-kem | 280 | cond-negate | not-reached | AES key-unwrap error ignored | ML-KEM round trip; damaged wrapped key and damaged ciphertext must fail |

## h03 `harnesses/pkcs7/h03_pkcs7_VerifyWithOpts` (20 mutants, 6 killed in the health run)

| id | line | operator | health class | what the mutant changes | how the harness now observes it |
|----|------|----------|--------------|-------------------------|---------------------------------|
| h03-76 | 76 | cond-negate | reachable-unobserved | nil KeyUsages not defaulted to Any (x509 then wants serverAuth) | leaf has only EKU codeSigning: nil / Any / CodeSigning usages must verify with Roots, ServerAuth must not |
| h03-80 | 80 | cond-negate | reachable-unobserved | signer-less message accepted / signed message rejected | 'no signers' case must fail with and without Roots; good messages must pass |
| h03-86 | 86 | cond-negate | reachable-unobserved | explicit CurrentTime ignored or zero time takes the other branch | model of chain time: explicit time, else signing time, else now; boundary seeds winLo/winHi; zero time = all-ones fuzz value |
| h03-97 | 97 | cond-negate | unclassified | verification errors swallowed on the explicit-time path | tampered content, tampered signature, expired second signer must fail at every time |
| h03-164 | 164 | cond-negate | panic-nil | missing signer certificate (zero time) | as line 107, zero-time branch |
| h03-168 | 168 | cmp-boundary | reachable-unobserved | len>0 boundary of the attribute branch (zero time) | SignWithoutAttr message (zero attributes) must verify on the zero-time path |
| h03-172 | 172 | cond-negate | reachable-unobserved | digest attribute error (zero time) | tampered signature must fail |
| h03-182 | 182 | cond-negate | reachable-unobserved | digest comparison inverted | good passes; tampered content must be *MessageDigestMismatchError (errors.As) |
| h03-189 | 189 | cond-negate | reachable-unobserved | marshalAttributes error (zero time) | tampered signature must fail |
| h03-195 | 195 | cond-negate | reachable-unobserved | signing-time window check (zero time) | signing time inside leafB window / after it / before leafA window / on edges |
| h03-203 | 203 | cond-negate | reachable-unobserved | Roots check inverted (zero time) | Roots vs no Roots with expired leafB signer and a signing time inside its window (chain at signing time) |
| h03-206 | 206 | cond-negate | not-reached | chain error ignored (zero time) - was not reached | zero-time + Roots + failing chain (ServerAuth usage, signing-time outside chain window) now reached by seeds and by the constructed cases |
| h03-107 | 107 | cond-negate | panic-nil | missing signer certificate accepted / present one rejected (explicit time) | SkipCertificates message must fail ('No certificate for signer'); good messages pass |
| h03-110 | 110 | cond-negate | reachable-unobserved | authenticated-attribute branch inverted (explicit time) | messages with attributes and SignWithoutAttr messages both must verify; attributes stripped from an attribute-signed message must fail |
| h03-117 | 117 | cond-negate | unclassified | digest-attribute error ignored (explicit time) | tampered signature (digest still matches) must fail; good messages pass |
| h03-121 | 121 | cond-negate | unclassified | hash lookup error ignored (explicit time) | good messages pass (negated version fails every message) |
| h03-134 | 134 | cond-negate | unclassified | marshalAttributes error ignored (explicit time) | tampered signature must fail |
| h03-138 | 138 | cond-negate | reachable-unobserved | signing-time check inverted (explicit time) | explicit signing times inside / outside / on the edges of the leaf window; no signing-time attribute |
| h03-148 | 148 | cond-negate | reachable-unobserved | Roots check inverted (explicit time) | Roots set vs not; chain time outside the window must fail only with Roots |
| h03-150 | 150 | cond-negate | reachable-unobserved | chain error ignored (explicit time) | at outside [winLo,winHi] with Roots must fail; with ServerAuth must fail |

## h05 `harnesses/jwt-v5/h05_jwt_Parser_ParseWithClaims` (20 mutants, 3 killed in the health run)

| id | line | operator | health class | what the mutant changes | how the harness now observes it |
|----|------|----------|--------------|-------------------------|---------------------------------|
| h05-60 | 60 | cond-negate | unclassified | ParseUnverified error ignored | malformed table (13 shapes) must fail with kind and message; self-signed must parse |
| h05-65 | 65 | cond-negate | reachable-unobserved | valid-methods restriction applied when empty / ignored | WithValidMethods(HS256): HS384..EdDSA must be ErrTokenSignatureInvalid; default parser unrestricted |
| h05-69 | 69 | cond-negate | not-reached | allowed alg never matches (was not reached) | HS256 token must pass under WithValidMethods(HS256) |
| h05-74 | 74 | cond-negate | not-reached | inverted rejection (was not reached) | same two checks |
| h05-81 | 81 | cond-negate | reachable-unobserved | nil keyfunc handling inverted | nil keyfunc: ErrTokenUnverifiable; non-nil keyfunc: self-signed parses |
| h05-95 | 95 | cond-negate | not-reached | empty VerificationKeySet not rejected (was not reached) | empty key set -> ErrTokenUnverifiable |
| h05-102 | 102 | cond-negate | not-reached | key loop stops on the first failure (was not reached) | [wrong,right], [wrong,wrong,right], [right,wrong] key sets must verify |
| h05-109 | 109 | cond-negate | reachable-unobserved | signature error ignored / success treated as error | forged payload: ErrTokenSignatureInvalid (also under WithoutClaimsValidation); self-signed parses |
| h05-114 | 114 | cond-negate | reachable-unobserved | claims validation inverted | expired: ErrTokenExpired+ErrTokenInvalidClaims; WithoutClaimsValidation accepts it |
| h05-116 | 116 | cond-negate | reachable-unobserved | parser's validator replaced by defaults | WithIssuer: wrong issuer -> ErrTokenInvalidIssuer |
| h05-140 | 140 | cond-negate | panic-index | segment-count check inverted | 'no dot', 'one dot', 'three dots', 'empty' in the table |
| h05-148 | 148 | cond-negate | reachable-unobserved | header base64 error ignored | 'header not base64'; kind+message checked |
| h05-151 | 151 | cond-negate | reachable-unobserved | header JSON error ignored | 'header not json', 'header json array' |
| h05-159 | 159 | cond-negate | reachable-unobserved | claims base64 error ignored | 'claims not base64' |
| h05-166 | 166 | cond-negate | reachable-unobserved | useJSONNumber branch inverted | WithJSONNumber parser: MapClaims numbers must be json.Number, default float64 |
| h05-177 | 177 | cond-negate | not-reached | MapClaims special case under JSONNumber (was not reached) | same check, MapClaims carrier, jsonnumber parser (reached via WithJSONNumber seeds) |
| h05-183 | 183 | cond-negate | panic-nil | claims JSON error ignored | 'claims not json'; nil claims must give ErrTokenMalformed |
| h05-188 | 188 | cond-negate | reachable-unobserved | alg type check inverted | 'alg missing', 'alg not a string' -> ErrTokenUnverifiable 'unspecified' |
| h05-189 | 189 | cond-negate | reachable-unobserved | unknown-alg check inverted | 'alg unknown' -> ErrTokenUnverifiable 'unavailable' |
| h05-198 | 198 | cond-negate | reachable-unobserved | signature base64 error ignored | 'signature not base64' |

## h16 `harnesses/jwt-v5/h16_jwt_Parser_ParseUnverified` (20 mutants, 2 killed in the health run)

| id | line | operator | health class | what the mutant changes | how the harness now observes it |
|----|------|----------|--------------|-------------------------|---------------------------------|
| h16-140 | 140 | cond-negate | panic-index | segment-count check inverted | reference decoder + table: wrong segment counts must fail without token/parts |
| h16-148 | 148 | cond-negate | reachable-unobserved | header base64 error ignored | table; reference decoder compares kind+message on every fuzz input |
| h16-151 | 151 | cond-negate | reachable-unobserved | header JSON error ignored | table; reference decoder |
| h16-159 | 159 | cond-negate | reachable-unobserved | claims base64 error ignored | table; reference decoder |
| h16-166 | 166 | cond-negate | reachable-unobserved | useJSONNumber branch inverted | self-signed MapClaims: n is json.Number with the option, float64 without |
| h16-168 | 168 | cond-negate | reachable-unobserved | MapClaims special case inverted (default decoding) | MapClaims must be filled in place; RegisteredClaims filled and token.Claims identical to the object passed |
| h16-177 | 177 | cond-negate | not-reached | MapClaims special case under JSONNumber - was not reached | same checks with WithJSONNumber (sel/3 bit 2, and the oracle's own mode table) |
| h16-183 | 183 | cond-negate | reachable-unobserved | claims JSON error ignored | table; reference decoder |
| h16-188 | 188 | cond-negate | reachable-unobserved | alg type check inverted | table; reference decoder |
| h16-189 | 189 | cond-negate | panic-nil | unknown alg check inverted | table; reference decoder |
| h16-198 | 198 | cond-negate | reachable-unobserved | signature base64 error ignored | table; variants; reference decoder |
| h16-211 | 211 | cond-negate | reachable-unobserved | first Cut failure ignored | 'no dot'/'one dot'/'empty' |
| h16-216 | 216 | cond-negate | reachable-unobserved | second Cut failure ignored | 'one dot' / 'a.b' |
| h16-224 | 224 | cond-negate | reachable-unobserved | extra delimiter check inverted | 'three dots'; planted bug extra-segments-tolerated |
| h16-74-errors | 74 | cond-negate | reachable-unobserved | explanatory message dropped / empty message formatted | error text must start with '<kind>: ' and contain the library's message, for every table row |
| h16-237 | 237 | cond-negate | reachable-unobserved | CR/LF check inverted | variants 'LF in header', 'CR in claims', 'CRLF in signature', 'CR before the dot' must fail in every decode mode |
| h16-243 | 243 | cond-negate | reachable-unobserved | padding option inverted | padded segments: rejected by default/strict, accepted with WithPaddingAllowed |
| h16-244 | 244 | cond-negate | not-reached | len%4 > 0 guard (cond-negate and cmp-boundary) - were not reached | tokens whose segments have length%4==0 and the empty signature must parse under WithPaddingAllowed (otherwise '====' is appended) |
| h16-244b | 244 | cmp-boundary | not-reached | len%4 > 0 guard (cond-negate and cmp-boundary) - were not reached | tokens whose segments have length%4==0 and the empty signature must parse under WithPaddingAllowed (otherwise '====' is appended) |
| h16-250 | 250 | cond-negate | reachable-unobserved | strict option inverted | non-canonical trailing bits in header/claims/signature: accepted leniently, rejected with WithStrictDecoding |

## h17 `harnesses/jwt-v5/h17_jwt_Validator_Validate` (20 mutants, 5 killed in the health run)

| id | line | operator | health class | what the mutant changes | how the harness now observes it |
|----|------|----------|--------------|-------------------------|---------------------------------|
| h17-103 | 103 | cond-negate | reachable-unobserved | injected clock ignored / used when nil | fixed-clock model; separate real-clock scenarios (no WithTimeFunc) |
| h17-112 | 112 | cond-negate | panic-nil | exp error dropped | model: expired set must equal; exp and nbf wrong types in MapClaims |
| h17-124 | 124 | cond-negate | reachable-unobserved | iat check inverted | iat in the future under WithIssuedAt must be ErrTokenUsedBeforeIssued; ignored without it |
| h17-131 | 131 | cond-negate | reachable-unobserved | audience expectation inverted | aud expected+absent -> ErrTokenRequiredClaimMissing 'aud claim is required'; not expected -> ignored |
| h17-132 | 132 | cond-negate | reachable-unobserved | audience error dropped | table of audience lists, any/all |
| h17-139 | 139 | cond-negate | reachable-unobserved | issuer error dropped | issuer match / mismatch / absent |
| h17-145 | 145 | cond-negate | reachable-unobserved | subject expectation inverted | subject match / mismatch / absent |
| h17-154 | 154 | cond-negate | panic-nil | ClaimsValidator type assertion inverted | claims with Validate() returning errCustom must report it; plain claims must not |
| h17-160 | 160 | cond-negate | unclassified | empty-error-list check inverted | accepting scenarios return nil; any error scenario returns the joined error |
| h17-181 | 181 | cond-negate | panic-nil | exp nil check inverted | exp absent: ok unless WithExpirationRequired ('exp claim is required') |
| h17-223 | 223 | cond-negate | panic-nil | nbf nil check inverted | nbf absent: ok unless WithNotBeforeRequired (mask bit 7) |
| h17-198 | 198 | cond-negate | reachable-unobserved | iat getter error dropped | MapClaims iat of wrong type under WithIssuedAt -> ErrInvalidType |
| h17-239 | 239 | cond-negate | reachable-unobserved | aud getter error dropped | MapClaims aud of wrong type -> ErrInvalidType |
| h17-245 | 245 | cmp-flip | reachable-unobserved | empty-audience test flipped (two cmp-flip mutants on the line) | aud absent / [] / [""] / ["","a"] against expected audiences |
| h17-245b | 245 | cmp-flip | reachable-unobserved | empty-audience test flipped (two cmp-flip mutants on the line) | aud absent / [] / [""] / ["","a"] against expected audiences |
| h17-250 | 250 | cond-negate | reachable-unobserved | any-of vs all-of inverted | WithAudience vs WithAllAudiences, partial and full matches |
| h17-253 | 253 | cond-negate | reachable-unobserved | slices.Contains inverted | match / no match in the audience list |
| h17-281 | 281 | cond-negate | reachable-unobserved | iss getter error dropped | MapClaims iss of wrong type under WithIssuer |
| h17-289 | 289 | cmp-flip | reachable-unobserved | issuer comparison flipped | issuer equal / different |
| h17-305 | 305 | cond-negate | reachable-unobserved | sub empty check inverted | subject absent under WithSubject -> 'sub claim is required' |
## Fixture and structure changes (no assertion weakened, no seed removed)

- h03: the time argument was `u>>2` (every seed ~4x too early, zero time unreachable); now `atFrom` as in h02 (`u%4e9`, all-ones = zero `time.Time`). Original seeds kept, constructed-case seeds added. Fuzz bytes are the signed content of constructed messages.
- h01: the first byte of the input selects cipher / ML-KEM parameter set for the constructed messages; the whole input is still parsed as DER for the original relations. The oracle sets `pkcs7.ContentEncryptionAlgorithm` (a package variable) under a mutex while calling `Encrypt` and restores it.
- h17: signature and original seeds unchanged. Mask bits 5-6 (claims carrier) and 7 (WithAllAudiences + WithNotBeforeRequired) were unused before; the aud string is split on "," ("@" = the single empty audience).
- h16: signature unchanged; `sel%3` still picks the claims type, `sel/3` (was always 0 in the original seeds) picks parser options.
- h05: input layout unchanged (first byte = claims type); the oracle's constructed tokens are signed by the harness; the first byte of the token part picks the method.
- All five: the oracle is more expensive per input than before (several signatures / parses per call), so executions per second drop; that is a cost of the independent expectations.

## Finding F1 (library behaviour, classification HARDENING; not a vulnerability)

`jwt.Parser.ParseUnverified` with `WithJSONNumber()` accepts claims JSON followed by trailing bytes (e.g. segment `{"sub":"a"}x`), the default parser rejects the same token with "invalid character 'x' after top-level value". Cause: with the option the claims are read with `json.Decoder.Decode`, which stops after the first value, while `json.Unmarshal` requires end of input. Found while sweeping single-byte mutations of the h16 seeds through the new oracle (my premise "WithJSONNumber changes number types only" was wrong; the relation was corrected to "must not turn an accept into a reject", and the exact reference comparison is restricted to the non-JSONNumber modes). Minimised to one token, replayed 3 times (same result). The signature covers the whole claims segment, so a verified token cannot be altered this way; for the verifying `Parse`/`ParseWithClaims` the extra bytes are only accepted if they were signed. No reachability trace to keyorix was done; no claim about it. Proposed upstream issue text: "ParseUnverified/ParseWithClaims: with WithJSONNumber trailing data after the claims object is silently accepted (json.Decoder vs json.Unmarshal)"; TODO-ISSUE (no tracking issue exists; not filed).

## Survivors left

None by local replay: all 100 mutants (20 per harness) make the harness seed run fail. h01 `kem.go:227` and the ML-KEM lines were "not-reached" in the health run because no seed carried an ML-KEM message; they are reached by constructed messages now (fake certificate with ML-KEM SPKI + `crypto/mlkem` keys, as the library's own tests do). No line was found unreachable from its target.

## Not verified / limits

- The kill rate under `crbx-fz health` is NOT measured here (different mutant file path, health samples its own 20 mutants, seeds-only reach, fuzz time). Mutants outside the 20 listed were not replayed.
- No fuzzing was run (instruction). The new oracles are exact expectations; a 210k-input single-byte-mutation sweep of h16 and a 2.6k sweep of h05 (temporary tests, not committed) found only F1. h01, h03, h17 were not swept; false positives on exotic fuzz inputs would show as a failing fuzz run and need triage before being read as a library bug.
- Expectations in h03 assume the clock lies in (1.75e9, 1.9e9) (until 2030-03); outside that the constructed cases are skipped. h01/h03 `Encrypt`/signing use `time.Now()` for the default signing time.
- Oracles do not verify: cryptographic soundness beyond the stated relations (h01: that the ML-KEM/RSA ciphertext is secure; h03: signature algorithms other than ECDSA-P256/RSA-PKCS1 with SHA-256, DSA, PSS, ML-DSA paths), x509 name constraints / policies, CRL; h05/h16: anything about HMAC/RSA/EC verification itself; h17: custom `Claims` implementations beyond RegisteredClaims, MapClaims and one `Validate()` carrier, `time` precision settings (`jwt.TimePrecision`).
- Killed here also includes mutants that fail the seed run by panicking; health treats a failing run the same way, but I did not check each kill for its cause beyond the red/green planted-bug controls.
