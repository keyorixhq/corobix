# upstream-wave1/cbor

**Library under test:** `github.com/fxamacker/cbor/v2` v2.9.4, driven through
`github.com/go-webauthn/webauthn` v0.18.2's `protocol/webauthncbor` wrappers
(both pinned to Keyorix origin/main 87586ad0e).

**Why:** this is the CBOR decoder a WebAuthn relying party runs on
unauthenticated registration data (attestation objects, COSE keys). Keyorix
reaches it via `internal/webauthnrp` → `go-webauthn/protocol`. cbor has no
public fuzz targets; its README says fuzzing happens privately before each
release, so expect low crash yield. The value is in the property oracles.

**Decoder settings:** go-webauthn's real CTAP2 `DecMode`
(`DupMapKeyEnforcedAPF`, `MaxNestedLevels: 5`, `IndefLengthForbidden`,
`TagsForbidden`). The harness calls the exported wrappers, so the options cannot
drift from what go-webauthn ships.

| Target | Input | Oracle |
|---|---|---|
| `FuzzCBORWebAuthnModeAny` | arbitrary bytes → `any` | if accepted: an independent structural walker (`cborwalk_test.go`, no shared code) confirms completeness, depth ≤ 5, no indefinite lengths, no tags, no value-equal duplicate keys; `UnmarshalFirst` agrees on n; canonical re-encode is stable; plus FuzzGuard + bounded allocation |
| `FuzzCBORWebAuthnTyped` | two inputs → COSE key structs, `ParsePublicKey`, `AttestationObject` | no panic/hang/alloc blow-up; at most one of `AttStatement`/`SubStatements` populated, the latter only for `compound`; decoding into a reused `AttestationObject` equals a fresh decode (the type's documented reset) |

**Calibration:** `TestOracleFiresOnPermissiveMode` shows each restriction oracle
going red on an input that the library's default (permissive) mode accepts, and
green on go-webauthn's mode. Seeds (`seeds_test.go`) are valid none, packed and
compound attestation objects plus EC2/RSA/OKP COSE keys, built with go-webauthn's
own encoder. All of them pass every oracle.

**Not duplicated:** `harnesses/libs` `FuzzWebAuthnAttestationObjectMutation`
mutates valid objects field-by-field to test verification logic. It never feeds
arbitrary bytes to the CBOR layer.

**Helpers:** `fuzzcorpus/fuzzguard` (the `harnesses/libs` PR #42 helpers, in an
importable dependency-free module).

**Run:** `GOWORK=off go test -run='^$' -fuzz='^FuzzCBORWebAuthnModeAny$' -fuzztime=5m -parallel=N .`
