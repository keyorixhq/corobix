# E1: API inventory of digitorus/pkcs7 (2026-12-07, Madrid evening)

Commit under test: `a476de3098e4dce1906e945d771f6ea722c1daae` (2026-11-04, the pin used by Keyorix), Go 1.27, MIT.
Tool: `crbx-fz discover --inventory` (branch `engine-finding-model`, not yet merged). Output: `e1-pkcs7/api-inventory.json` (schema `api-inventory/1`). Two runs on the same commit give the same bytes (md5 compared).

## Result

37 exported functions and methods: **4 fuzzable, 23 not_fuzzable, 10 excluded**. fuzzable + not_fuzzable + excluded = exported, checked in code (`Inventory.Check`) and by tests: a symbol without a reason, a duplicate or a dropped symbol fails the run.

| status | n | what |
|---|---|---|
| fuzzable | 4 | `Parse`, `NewSignedData`, `EncryptUsingPSK`, `DegenerateCertificate` |
| excluded | 10 | methods of unexported types (`asn1Primitive`, `attributeSet`, ...): not public API |
| not_fuzzable, stateful | 8 | the input is the receiver's state: `PKCS7.Verify`, `GetOnlySigner`, `SignedData.Finish`, ... |
| not_fuzzable, parameter type | 15 | `*x509.Certificate`, `*x509.CertPool`, `x509.VerifyOptions`, `asn1.ObjectIdentifier`, `[]*Certificate` (`Encrypt`, `Decrypt`, `VerifyWithChain*`, `AddSigner*`, ...) |

## What it shows

1. **The generator reaches 4 of 37 symbols (11%).** The parts that matter for a signature library are outside it: `Verify`, `VerifyWithChain`, `VerifyWithChainAtTime`, `VerifyWithOpts`, `Decrypt`, `DecryptUsingPSK` all sit behind `Parse` or need certificate objects. The two historical defect classes (BER bounds, CBC padding) lived in `Parse` and `Decrypt`; `Decrypt` is not reachable by the generator today.
2. **The next gain is a call chain, not more oracles.** `Parse(b)` then `Verify()` / `Decrypt(cert, key)` is the shape of 8 stateful symbols and most of the 15 parameter-type ones. This is `chain_deps` in module-spec 2.2, not implemented. Building certificates from a fixed test key would cover most of the rest.
3. **Before this change the reason for `Verify` was misleading** ("no parameter that carries input"). It now says the input is receiver state and chains are not built. The first run had silently put 8 symbols under a wrong reason; the totals could not have caught that, a reading of the list did.
4. No test coverage is in this document (E2): `ber_test.go` has the only `Fuzz*` of the 19 test files.

## Not done

- Second library for portability: only the engine's own module was run (it builds and the totals add up); no external second library yet.
- `reach`, `existing_coverage`, `chain_deps` fields of module-spec 2.2 are not produced.
- Types, constants and variables are not inventoried (functions and methods only).

## After the call chain (branch engine-chain, same evening)

A receiver type with no argument-free constructor but with an exported `Parse`/`Decode`/`Unmarshal`/`Read`/`Load`/`From`/`New` that takes `[]byte` or `string` and returns that type now gets a chained target: the harness runs the producer on part of the input, then calls the method. A method with its own payload parameter gets a length-prefixed chunk for the producer and the rest for itself. Inventory: `e1-pkcs7/api-inventory-chain.json`.

| | before | after |
|---|---|---|
| fuzzable | 4 | 10 |
| not_fuzzable | 23 | 17 |
| excluded | 10 | 10 |

Newly reachable: `PKCS7.Verify`, `PKCS7.GetOnlySigner`, `PKCS7.DecryptUsingPSK`, `SignedData.Detach`, `Finish`, `GetSignedData`. Still not reachable: everything that takes `*x509.Certificate`, `*x509.CertPool`, `x509.VerifyOptions`, `asn1.ObjectIdentifier` (15 symbols), including `Decrypt`, `VerifyWithChain*`, `AddSigner*`.

`crbx-fz harness` on a throwaway copy (compile, seeds clean, planted panic seen): 9 of 10 validated, `PKCS7.Verify` and `GetOnlySigner` among them. `PKCS7.DecryptUsingPSK` is rejected ("the harness never reached the function"): the seeds hold no PSK-encrypted message, so Parse succeeds only on signed data and the method is never called. The rejection is the check doing its job; the fix is a fixture seed, not a weaker check.

Two defects found on the way, both fixed in the same branch:
1. `--seeds 0` ("default") reached `CollectSeeds` as "collect nothing", so a default run never used the package's own testdata or test literals, only generic seeds. Default is now 32.
2. Test fixtures kept as PEM blocks longer than 400 bytes were skipped; they are now decoded and used as seeds (smallest first), which is what lets Parse accept a seed.

Not measured: whether the chained targets find anything (no fuzzing run yet), and the 4096-byte seed limit drops the larger fixtures (5050 and 4176 bytes in verify_test.go).
