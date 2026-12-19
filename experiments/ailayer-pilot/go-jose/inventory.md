# go-jose/v4: existing targets, oracles, gaps

Sources searched: keyorix (whole tree, including `internal/libconformance`: no go-jose import anywhere), corobix-private
(`harnesses/`, `experiments/ai-harness-3|4|5`, `experiments/recall`, `bench/recall`), fuzz-corpus (`recall-benchmark`, `registry`,
`crashers`, `retired/`). Machine-readable: `targets.tsv`, `gaps.tsv` (script `tools/gaps.sh`).

## Existing targets

There is no go-jose fuzz harness in any of the three repositories. `experiments/ai-harness-3` and `ai-harness-4` cover
go-toml-v2, jwt-v5 (`golang-jwt/jwt/v5`, a different library) and pkcs7; `ai-harness-5` has no harness directory.
The only coverage is two rows of the recall benchmark, whose engine-generated harnesses were run in recall run 3:

| id | symbol | what | oracle kind | last known kill rate |
|---|---|---|---|---|
| J1 | `jose.ParseSignedCompact` | recall row B03 (published CVE-2025-27144, v4.0.4 -> v4.0.5; before the cutoff, so not a pilot pin), fuzz-corpus `docs/recall-benchmark/run3/B03.jose.ParseSignedCompact.{vuln,fixed}.json` | crash only (engine default); the row lists a cost oracle as needed | not measured as a kill rate; recall run 3 recorded 0 findings on the vulnerable and on the fixed version |
| J2 | `jose.ParseSigned` | recall row B20 (v4.1.4 -> v4.1.5; this is GO-2026-6812 / GHSA-vvm8-gf78-28g4, one of the pilot pins), `run3/B20.jose.ParseSigned.{vuln,fixed}.json` | crash only (engine default); the row lists a stack-depth oracle and size-aware input as needed | not measured as a kill rate; recall run 3 recorded 0 findings on the vulnerable and on the fixed version |

Consequence for the pilot: B20 is already a recall-benchmark row, and run 3 did not find it with the crash-only engine harness.
GO-2026-6812 is therefore not a fresh, uncontaminated retro-discovery item for the AI layer if recall rows are shown to it; it is
a known miss of the baseline. The other three go-jose pins have no existing row.

## Gaps and priority

Keyorix does not reach go-jose (`reachability.md`), so every row of `gaps.tsv` has priority 5 or 6: 55 plausible
(2 of them with the J1/J2 crash-only targets), 55 not plausible. The heuristic over-includes test helpers (`testutils/assert`,
`testutils/require`) and the `jose-util` generator; the curated list below replaces it.

### Start list (plausible fuzz targets, no Keyorix reach to rank by; ordered by the pinned advisories)

1. `json.Unmarshal`, `json.Decoder.Decode` (package `go-jose/v4/json`, a fork of encoding/json) and `jose.ParseSigned`,
   `ParseSignedJSON`, `ParseEncrypted`, `ParseEncryptedJSON`: deep nesting (GO-2026-6812/6813). Existing J2 is crash only;
   needs size-aware input.
2. `cipher.NewCBCHMAC` and its `Open`, and `jose.JSONWebEncryption.Decrypt` / `DecryptMulti` with CBC-HMAC content encryption (GO-2026-6811/6813).
   No target. Parse and decrypt over a fixed key.
3. `jose.JSONWebKey.UnmarshalJSON` (GO-2026-6810, cost oracle) and `jose.JSONWebKeySet`: parsers over JSON, no target.
4. `jose.ParseSignedCompact`, `ParseEncryptedCompact`, `ParseDetached`: compact serialization parsers; J1 crash only.
5. `jose.JSONWebSignature.Verify*`, `DetachedVerify*`: verification over a parsed signature; metamorphic and round-trip oracles
   (sign then verify, tamper then reject) are available; no target.
6. `jwt.ParseSigned`, `ParseEncrypted`, `ParseSignedAndEncrypted`, `Claims`, `Claims.Validate`, `NumericDate.UnmarshalJSON`, `Audience.UnmarshalJSON`:
   token and claims parsers; no target.
7. `cipher.KeyWrap`/`KeyUnwrap`, `DeriveECDHES`, `NewConcatKDF`: byte-level primitives; round-trip oracle for wrap/unwrap.

### Not plausible fuzz targets

`SignerOptions`/`EncrypterOptions` builders, `NewSigner`/`NewEncrypter` constructors, `JSONWebKey` accessors (`Thumbprint`,
`IsPublic`, `Public`), `testutils/*`, `jose-util/generator` (key-file loaders for the CLI), `cryptosigner`.
