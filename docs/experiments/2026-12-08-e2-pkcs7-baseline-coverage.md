# E2: what the maintainer's tests and fuzz target already cover in digitorus/pkcs7 (2026-12-08, Madrid)

Commit a476de3098e4 (Go 1.27). `go test -count=1 -coverprofile ./...` on a clean clone, per function with `go tool cover -func`, joined to the inventory (`e1-pkcs7/api-inventory-chain.json`) by file and line (all 37 symbols matched).

## Numbers

- Whole package: **81.1%** of statements by the full test suite.
- The only fuzz target, `FuzzParse` (`ber_test.go:220`): its seed run covers **9.5%** of statements of the package and 58.8% of `Parse`. It is a run of the seed corpus (`go test -run FuzzParse`), not a fuzzing session; coverage reached while fuzzing is not measured here.
- Every other exported symbol gets **0%** from the fuzz target.
- 7 interop tests (OpenSSL and Bouncy Castle, classical, ML-DSA, ML-KEM) were skipped on this machine: upstream runs them in CI, so the coverage of the interop paths is a lower bound.

## Per symbol (functions and methods; 10 excluded methods of unexported types left out)

| symbol | inventory status (after chain) | statements covered by the maintainer tests | by the seed run of FuzzParse |
|---|---|---|---|
| DegenerateCertificate | fuzzable | 80.0% | 0.0% |
| EncryptUsingPSK | fuzzable | 76.5% | 0.0% |
| NewSignedData | fuzzable | 83.3% | 0.0% |
| PKCS7.DecryptUsingPSK | fuzzable | 75.0% | 0.0% |
| PKCS7.GetOnlySigner | fuzzable | 0.0% | 0.0% |
| PKCS7.Verify | fuzzable | 100.0% | 0.0% |
| Parse | fuzzable | 82.4% | 58.8% |
| SignedData.Detach | fuzzable | 100.0% | 0.0% |
| SignedData.Finish | fuzzable | 83.3% | 0.0% |
| SignedData.GetSignedData | fuzzable | 100.0% | 0.0% |
| Encrypt | not_fuzzable | 89.3% | 0.0% |
| GetDigestOIDForSignatureAlgorithm | not_fuzzable | 66.7% | 0.0% |
| MessageDigestMismatchError.Error | not_fuzzable | 0.0% | 0.0% |
| PKCS7.Decrypt | not_fuzzable | 80.0% | 0.0% |
| PKCS7.UnmarshalSignedAttribute | not_fuzzable | 71.4% | 0.0% |
| PKCS7.VerifyWithChain | not_fuzzable | 100.0% | 0.0% |
| PKCS7.VerifyWithChainAtTime | not_fuzzable | 100.0% | 0.0% |
| PKCS7.VerifyWithOpts | not_fuzzable | 92.3% | 0.0% |
| SignedData.AddCertificate | not_fuzzable | 0.0% | 0.0% |
| SignedData.AddSigner | not_fuzzable | 100.0% | 0.0% |
| SignedData.AddSignerChain | not_fuzzable | 85.2% | 0.0% |
| SignedData.RemoveAuthenticatedAttributes | not_fuzzable | 0.0% | 0.0% |
| SignedData.RemoveUnauthenticatedAttributes | not_fuzzable | 0.0% | 0.0% |
| SignedData.SetContentType | not_fuzzable | 100.0% | 0.0% |
| SignedData.SetDigestAlgorithm | not_fuzzable | 100.0% | 0.0% |
| SignedData.SetEncryptionAlgorithm | not_fuzzable | 100.0% | 0.0% |
| SignedData.SignWithoutAttr | not_fuzzable | 85.0% | 0.0% |

## What it shows

1. The maintainer fuzzes one entry point. `Verify` is 100% covered by tests but with valid fixtures, and 0% by the fuzz target; the same holds for `DecryptUsingPSK` (75% / 0%), `Finish`, `GetSignedData`, `Detach`. These are exactly the symbols the chained targets now reach, so this is where a contribution can be measured against a baseline, not asserted.
2. Five symbols have 0% from tests as well: `PKCS7.GetOnlySigner` (chained target now exists), `SignedData.AddCertificate`, `RemoveAuthenticatedAttributes`, `RemoveUnauthenticatedAttributes` (not reachable by the generator: certificate parameters or builder state), and `MessageDigestMismatchError.Error`.
3. Coverage is not hostile-input coverage. 100% by tests means the statements run on well-formed fixtures, not that malformed input to them was tried. The E4/E5 questions (do oracles stay alive, do references disagree) are not answered by this table.

## Not done

- No fuzzing session of the chained targets, so "coverage gained over baseline" is still open; that is the next measurement (same coverage method after a fixed fuzz time on pve01 within its limits).
- The 15 symbols with certificate or OID parameters remain unreachable by the generator.
