# E3: coverage of the chained pkcs7 targets, seeds vs a 60 s fuzz session (2026-12-08, Madrid)

Library: digitorus/pkcs7 commit a476de3098e4 (Go 1.27.4, linux/amd64). Engine: crbx-fz from corobix-private `engine-chain` at d6cab24. Host: pve01, 8 cores, run under its gate (`GATE=ALLOW`, 85/89 C), `GOMAXPROCS=2`, `nice 10`. Started 01:08, finished 01:30 Madrid. Coverage is whole-package statement coverage (`-coverpkg=github.com/digitorus/pkcs7`), same method as E2.

## Setup

- 10 harnesses generated with `crbx-fz harness --max 12 --seed-dir seeds .`; all 10 passed validation (compile, seeds clean, planted-defect red proof).
- "Before": one run of the seed corpus of the 10 targets (PEM fixtures from the library's tests decoded to DER, plus the PSK seed `[len16][DER][key]`).
- Fuzz: each target 60 s (`-fuzztime 60s -parallel 2`), one after another; the script waited when the host was hot (temp >= 88 C, up to 5 min per target).
- "After": replay of the resulting corpus (1380 entries) against the package.

## Numbers

| measurement | statements covered |
|---|---|
| E2: `FuzzParse` seed run (maintainer's only fuzz target) | 9.5% |
| E3 before: seed run of the 10 chained targets | **28.5%** |
| E3 after: 60 s fuzz per target, corpus replay | **31.3%** |
| E2: maintainer test suite | 81.1% |

Functions with any coverage: 37 of 90 before, 39 of 90 after; 51 functions stay at 0%.
Crashers: **0** in 10 x 60 s (all 10 targets `PASS`, rc 0). Crash inputs are not in this repository in any case.

## What fuzzing added (functions that changed between "before" and "after")

| function | before | after |
|---|---|---|
| EncryptUsingPSK | 41.2% | 70.6% |
| encryptDESCBC | 35.0% | 70.0% |
| marshalEncryptedContent | 0.0% | 100.0% |
| pad | 0.0% | 71.4% |
| parseEnvelopedData | 75.0% | 100.0% |
| readObject (ber.go) | 84.0% | 93.8% |
| isIndefiniteTermination | 66.7% | 100.0% |

Every other function is unchanged, including all of the other nine target symbols.

## Per target symbol (before -> after, statements of the symbol itself)

| symbol | maintainer tests (E2) | chained targets, seeds | after 60 s |
|---|---|---|---|
| Parse | 82.4% | 82.4% | 82.4% |
| PKCS7.Verify | 100.0% | 100.0% | 100.0% |
| PKCS7.GetOnlySigner | 0.0% | 100.0% | 100.0% |
| PKCS7.DecryptUsingPSK | 75.0% | 75.0% | 75.0% |
| EncryptUsingPSK | 76.5% | 41.2% | 70.6% |
| NewSignedData | 83.3% | 83.3% | 83.3% |
| DegenerateCertificate | 80.0% | 80.0% | 80.0% |
| SignedData.Finish | 83.3% | 83.3% | 83.3% |
| SignedData.GetSignedData | 100.0% | 100.0% | 100.0% |
| SignedData.Detach | 100.0% | 100.0% | 100.0% |

## Executions per target in 61 s

Parse 1.12M, Verify 1.16M, GetOnlySigner 0.86M; the rest 70k to 144k (DegenerateCertificate 71k, Detach 70k, DecryptUsingPSK 83k, EncryptUsingPSK 123k, Finish 125k, NewSignedData 126k, GetSignedData 144k). The slow ones do key generation or DES/RSA work per input. "New interesting" inputs per target: 4 to 27 (most for DecryptUsingPSK, 27, and Verify, 23).

## What it shows

1. The jump from 9.5% to 28.5% comes from the chain and the seeds, not from fuzzing: with the chained targets and fixtures taken from the library's own tests, the seed run alone reaches what the maintainer tests reach on nine of the ten symbols (and 100% on `GetOnlySigner`, which the tests do not cover at all).
2. One minute of fuzzing per target added 2.8 points of package coverage, almost all of it on the encrypt path (`EncryptUsingPSK` and its helpers) and in the BER reader. The other nine target symbols did not move.
3. 0 crashers in 10 minutes of total fuzz time is not evidence that there is nothing to find: it is a short run, one machine, one pass.

## Not shown, and why

- Coverage is not strength of the check. Whether the oracles would notice a wrong result (E4, planted defects) and whether references disagree (E5) are separate questions; this table does not answer them.
- 60 s per target is a smoke-length session. Whether coverage keeps growing with longer sessions is not measured.
- `DecryptUsingPSK` stays at 75%, equal to the tests: its remaining statements may need a valid enveloped message with a matching key, which the seed has only in one shape.
- One run, no repetitions, so differences of a few tenths of a point are not meaningful.
