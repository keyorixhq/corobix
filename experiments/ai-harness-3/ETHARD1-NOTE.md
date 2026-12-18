# ETHARD1: strengthening h02 (pkcs7) and h04 (jwt) after `crbx-fz health --callees`

Library pins: digitorus/pkcs7 a476de3098e4, golang-jwt/jwt v5.4.0 (source read from the module cache).
All mutants are `cond-negate`; "kill" below means: the harness's seed run (`go test`, no fuzzing) fails
when that single mutant is applied to a copy of the library (`go test -modfile` with a `replace`).
This is a local red/green check, **not** the health measurement; the kill rate is still to be measured by the owner.

## h02 `harnesses/pkcs7/h02_pkcs7_VerifyWithChainAtTime` (5 survivors)

Existing relation (chain-checked success implies nil-truststore success) compares two calls of the same code, so a
mutant that breaks both is invisible. Added `oracle()` with independent expectations (chain root -> leaf with EKU
codeSigning, known validity window; fuzz bytes are the signed content) and 9 planted-bug wrappers.
Also fixed a fixture defect: the time was `u>>2`, so every seed was 4x too early (the "inside validity" seed was
year 1984) and `time.Time{}` was unreachable. Now `u%4e9`, and all-ones = zero `time.Time`. Seeds kept, 5 added.

| id | line | change | how it is now observed |
|----|------|--------|------------------------|
| h02-76 | 76 `KeyUsages == nil` | KeyUsages stays nil, x509 then defaults to ServerAuth | leaf has only EKU codeSigning; good message inside window must verify with a truststore |
| h02-80 | 80 `len(Signers)==0` | signer-less message returns nil, others error "no signers" | signer-less message built by the harness must fail (pool and nil) |
| h02-86 | 86 `CurrentTime.IsZero()` | explicit time ignored (verifies at now / signing time) | `at` outside window must be rejected; inside accepted; x509 cross-check |
| h02-88 | 88 `err != nil` (zero-time loop) | verification errors swallowed on the zero-time path | zero time seed (all-ones) with tampered content must fail; two-signer case |
| h02-97 | 97 `err != nil` (explicit-time loop) | errors swallowed, returns nil | tampered content and expired second signer must fail at every `at` |

h02-88 was "not reached" because the zero time was unreachable (see fixture fix); now reached by a seed.

## h04 `harnesses/jwt-v5/h04_jwt_Parser_Parse` (10 survivors, 2 already killed: lines 60, 109)

The old oracle only inspected successes, so rejecting good tokens went unnoticed. `oracle()` keeps the old checks
verbatim and adds: self-signed tokens (method chosen by first input byte) must parse, with fields set as documented;
restricted/issuer/skip-claims parsers (Parse is called on `NewParser(opts...)`, still the target); error kinds via
`errors.Is`; key sets; planted bugs (10 wrappers).

| id | line | change | observed by |
|----|------|--------|-------------|
| h04-65 | `validMethods != nil` | restriction ignored / applied when empty | HS384 etc. must fail ErrTokenSignatureInvalid under WithValidMethods(HS256) |
| h04-69 | `m == alg` | allowed alg never matches | HS256 must pass under WithValidMethods(HS256) (was not-reached: no restricted parser) |
| h04-74 | `!signingMethodValid` | inverted rejection | same two checks |
| h04-81 | `keyFunc == nil` | nil keyfunc dereferenced / non-nil rejected | nil keyfunc must give ErrTokenUnverifiable; self-signed must parse |
| h04-87 | `err != nil` (keyfunc) | keyfunc error ignored / success treated as error | keyfunc error must be ErrTokenUnverifiable wrapping it; self-signed must parse |
| h04-95 | `len(have.Keys)==0` | empty set not rejected | empty VerificationKeySet -> ErrTokenUnverifiable (was not-reached) |
| h04-102 | `err == nil` (key loop) | loop stops on first failure | [wrong, right] set must verify (was not-reached) |
| h04-114 | `!skipClaimsValidation` | claims validation inverted | expired token: ErrTokenExpired+ErrTokenInvalidClaims; WithoutClaimsValidation accepts it |
| h04-116 | `validator == nil` | parser options (leeway, issuer...) replaced by defaults | wrong issuer under WithIssuer must be ErrTokenInvalidIssuer |
| h04-120 | `err != nil` (validate) | claim errors swallowed / valid rejected | expired and wrong-issuer must fail; valid must pass |

## Local verification (this session)
- `go vet` and `go test -count=1` pass on both directories; `crbx-fz check --seeds` clean (0 without positive control, 0 failing seeds).
- Mutant replay on a library copy: all 12 jwt mutants (incl. the 2 previously killed) and all 5 pkcs7 mutants make the seed run FAIL.
- Each `TestPositiveControl_*Oracle` plants known bugs (wrappers/fakes) and fails if the oracle misses one; it also asserts the oracle is silent on the real library.

## Not verified / limits
- Kill rate under `crbx-fz health` (different mutant file path, fuzz time, seeds-only reach). Not run, by instruction.
- No fuzzing was run: the added oracle checks are exact expectations but untested against fuzz-found inputs; false positives on exotic fuzz inputs (e.g. the nil-keyfunc error-kind rule, h04 b) are possible and would show as a failing fuzz run, not a library bug, until triaged.
- Expectations depend on `time.Now()` lying in the root validity window [1.7e9, 1.9e9] (until 2030-03); the zero-time and signing-time expectations are skipped outside it.
- Only `cond-negate` mutants were considered; the oracles do not check cryptographic soundness beyond the stated relations.
- Existing assertions and seeds were not removed; the only changed existing behaviour is the h02 time mapping (fixture fix above).
