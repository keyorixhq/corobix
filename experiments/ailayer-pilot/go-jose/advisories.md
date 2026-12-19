# go-jose: retro-discovery pins and defect classes

Module: `github.com/go-jose/go-jose/v4`. Kept: advisories published after 2026-06-30 (Go vulnerability database `published` date; the fix-commit
date is also after the cutoff for every row). Vulnerable commit = parent of the earliest fix commit; vulnerable release = the
latest tag reachable from it. Recipe: `pin.sh go-jose <advisory-id>` checks the vulnerable commit out into a scratch directory
and verifies it; `tools/pin-all.sh go-jose` does it for every row and writes `pin-verification.tsv` (`git rev-parse HEAD` per advisory).
Severity is not available (the GitHub advisory API is not reachable from the session; the Go database has no severity).

| advisory | GHSA | published | vulnerable commit | vulnerable release | fix commit(s) | first tag with fix | vulnerable function |
|---|---|---|---|---|---|---|---|
| GO-2026-6810 | GHSA-mgcc-cww5-fp2q | 2026-12-09 | `dd39a410ac24a20eb53f71ad8f56717f40aa6097` | v4.1.5 | `a0111f82742fa92bceec9ede40845e73319e6230` | v4.1.6 | `jose.JSONWebKey.UnmarshalJSON` |
| GO-2026-6811 | GHSA-4w3g-jfj2-cw2q | 2026-12-09 | `a31af25836222f4c45d366d6e8f9b1049dd9935a` | v4.1.4 | `6b364f3b429a4081b069766f873e164be2c5d77c`<br>`74114c2fa22669a2b2a296746eaa82e15566fd54` | v4.1.5 | `cipher.NewCBCHMAC / cbcAEAD.Open` |
| GO-2026-6812 | GHSA-vvm8-gf78-28g4 | 2026-12-09 | `7f5beb3a66f6aca8145c9f7cebd2fd8f07af7df4` | v4.1.4 | `a31af25836222f4c45d366d6e8f9b1049dd9935a` | v4.1.5 | `json.Unmarshal (via jose.ParseSigned, ParseEncrypted)` |
| GO-2026-6813 | GHSA-6mp9-8xrw-74r4 | 2026-12-09 | `7f5beb3a66f6aca8145c9f7cebd2fd8f07af7df4` | v4.1.4 | `6b364f3b429a4081b069766f873e164be2c5d77c`<br>`74114c2fa22669a2b2a296746eaa82e15566fd54`<br>`a31af25836222f4c45d366d6e8f9b1049dd9935a` | v4.1.5 | `json.Unmarshal / cipher.cbcAEAD.Open` |

## Defect class and oracle

Classified from the advisory title, the Go-database symbol list and the fix location, not from reading the fix diffs.

| advisory | defect class | reachable by a Go fuzz target? | oracle needed |
|---|---|---|---|
| GO-2026-6810 | resource exhaustion (RSA JWK parsing) | partly | cost oracle (CPU growth against the key parameter sizes); a crash oracle does not fire |
| GO-2026-6811 | panic (CBC-HMAC processing) | yes | crash; the cipher package is public, so NewCBCHMAC and Open can be fuzzed directly with a key and ciphertext; reaching it through the jose.Decrypt path needs a JWE built around the fuzzed bytes |
| GO-2026-6812 | unbounded recursion (deeply nested JSON), fatal stack overflow | yes, with size-aware input | crash (fatal error aborts the worker); needs size-aware input generation (the recall benchmark notes this for B20, which is the same defect); a plain byte mutator reaches large depth slowly |
| GO-2026-6813 | panic (JSON parsing and CBC-HMAC; aggregate of GO-2026-6811 and GO-2026-6812, same fix commits) | yes | crash; see GO-2026-6811 and GO-2026-6812 |
