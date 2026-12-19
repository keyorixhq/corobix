# Validity proof and recipes

Produced by `validate.sh` (native `go1.27.5` replay only, about 11 s for all three, offline,
`GOWORK=off`). Paths and sha256 only: no failing-input bytes appear here or in any log this
directory produces. To redo: `./setup-worktrees.sh` (network, once) then `./validate.sh`.

Each tree is a `git archive` export of the pinned keyorix commit plus a `.pilot-commit` marker
(the sandbox this was prepared in cannot write `.git/config`); `rediscover.sh` refuses a tree
whose marker differs from the pinned hash.

## awssm-empty-secret (keyorix #1956)

- vulnerable (parent of fix): `ca0666b05b449b81c0d927605662a3c2cea5f46a`
- fixed: `06f02dad16b2ada626755f3d27aa8d78dcfaf4be`
- target: `FuzzAWSSMConnectorResponse`, package `./internal/connect`; exists in the vulnerable
  tree (added in `7927fde14`, #1949), no overlay.
- reproducer: `internal/connect/testdata/fuzz/FuzzAWSSMConnectorResponse/09de4b520b95a429`,
  sha256 `09de4b520b95a429012de0e32615ca45ec5ff80e951bc268eaeb1ca1c0c488f3`, added by the fix
  commit and read from git only at validation time.

```
V0 ok: reproducer path is absent at ca0666b0... (added by 06f02dad...); sha256 matches the pinned value
V1 ok: vulnerable, starting corpus passes   [cd internal/connect && vulnerable.test -test.run '^FuzzAWSSMConnectorResponse$'] exit=0
V2 ok: vulnerable, reproducer placed in testdata/fuzz FAILS   same command, exit=1, expected class (BYPASS) in log
V4 ok: fixed, starting corpus passes   exit=0
V3 ok: fixed, reproducer PASSES   exit=0
RESULT awssm-empty-secret: VALID
```

Caveat: at the vulnerable parent the oracle reports the bug through a decoder mismatch
(ledger correction #1967), so this is the same bug class, found by the same target.

## nat64-ssrf (keyorix #1937)

- vulnerable: `1d76432fac826cfbb2be8572929e6fd7ab13016a`, fixed: `21a8e42583763d1007e129e7e9f5804bac32c35f`
- target `FuzzIPv4EmbeddingSSRFParity`, package `./internal/netutil`. The target was added by
  the fix commit, so `overlays/nat64-ssrf/` is copied into `internal/netutil` of the
  vulnerable tree. Seeds are the public ones; the triggering address is not a seed.
- No saved reproducer exists. Probe: `TestRediscoverRepro` (overlay), which feeds one private
  IPv4 to the same oracle. It is a stand-in for a corpus file, stated as such.

```
V1 ok: vulnerable, starting corpus passes   exit=0
V2 ok: vulnerable, probe TestRediscoverRepro FAILS   [cd internal/netutil && vulnerable.test -test.run '^TestRediscoverRepro$'] exit=1, expected class (ENCODING PARITY)
V4 ok: fixed, starting corpus passes   exit=0
V3 ok: fixed, probe PASSES   exit=0
RESULT nat64-ssrf: VALID
```

Mechanical-sanity tier only: any private IPv4 triggers the bug.

## saml-epilogue (keyorix #1889)

- vulnerable: `9cb771d6ebc9540da54e6482c9ef290746b272f3`, fixed: `daf8b889e110d4c8e11b1ca2df7f4202e793c03d`
- target `FuzzParseResponse`, package `./internal/saml`. Added by the fix commit; overlay
  `overlays/saml-epilogue/` with a fixture that pins `TimeNow` to the signing instant. The
  seed that carried the trailing-garbage case is dropped from the starting corpus.
- No saved reproducer is possible (per-run signing key, 90 s validity window). Probe:
  `TestRediscoverRepro` signs a valid response, appends an XML comment epilogue, runs the
  oracle.

```
V1 ok: vulnerable, starting corpus passes   exit=0
V2 ok: vulnerable, probe TestRediscoverRepro FAILS   [cd internal/saml && vulnerable.test -test.run '^TestRediscoverRepro$'] exit=1, expected class (SAML SIGNATURE BYPASS)
V4 ok: fixed, starting corpus passes   exit=0
V3 ok: fixed, probe PASSES   exit=0
RESULT saml-epilogue: VALID
```

## Dropped: #1936 pagination OFFSET overflow

The fix commit contained no behavioural bug in the code under test; it only added a fuzz
harness. There is nothing to rediscover from a vulnerable checkout.

## Mechanical dry run (Mac, not a measurement)

`rediscover.sh <cand> native <seed> 20` and a 4-run `run-matrix.sh` with `ENGINES=native`
produced the result JSON and summary table for awssm-empty-secret, nat64-ssrf and
saml-epilogue (found and not-found both handled). The gosentry path is only checked up to its
argument validation (GOSENTRY_GO required); its log patterns and seed flag are calibrated on
the server, see PROTOCOL.md.
