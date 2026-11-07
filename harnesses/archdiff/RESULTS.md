# archdiff results (2026-11-07)

Rules: [PREREG.md](PREREG.md) (committed before any run; amendments A1-A3 below).
Everything here is from one afternoon on a MacBook (darwin/arm64) and pve01 (i7-6700,
linux/amd64, cores 0-1 only because wave4 was still running). Security-relevant
details are NOT in this file; see the private notes.

## 1. Validation (PREREG section 8)

Planted defects, 15 variants (full profile), 80 inputs per planted target.

| defect | expected class | got | detected in 10 independent Mac sweeps | note |
|---|---|---|---|---|
| P1 FMA `a*b+c` | C7 float/FMA | C7 | 10/10 | needs an arm64 or GOAMD64=v3 variant next to amd64 v1 |
| P2 map order (join, float sum) | C4 | C4 | 10/10 | minimised to 2 bytes (two distinct keys) |
| P3 unsynchronised counter | C2 data-race | C2 | 10/10 | `-race` report; also unstable at GOMAXPROCS=8, stable at 1 |
| P4 uninitialised tail (`strings.Builder.Grow` read via unsafe) | C3 state-leak | C3 | 10/10 | only the GOGC=1 variant sees it; alone in a fresh process the bytes are always zero |
| P5 asm-vs-generic (`purego` tag) | C6 | C6 | 10/10 | minimised to 5 bytes (length 5 mod 8) |

Controls (8: integer math, explicit `math.FMA`/`float64(a*b)+c`, sorted map, mutex
counter, sha1/256/512/md5/crc32/hmac/pbkdf2-like/AES-GCM/CTR, json round trip, zeroed
pool buffer, math/bits): 0 flagged inputs over 3 full-matrix runs (V3 pass).
Verdict V1 pass, V2 pass (5/5), V3 pass.

Honest caveats: P4 is only caught by the GOGC=1 variant and by input-order changes;
a leak that needs heap history this tool does not create would be missed. Two of the
three amendments came from the first planted run (below); V3 held only after A1/A2.

Amendments (details in PREREG.md): A1 float fields are never "harness artifact"
(P1 was mislabelled C0); A2 the "stable at GOMAXPROCS=1" clause needs >= 20 replays
(P2 was mislabelled C2 on some inputs); A3 faster per-field hash (FNV-1a to a word-wise
multiplicative hash; semantics unchanged).

## 2. Digest overhead (PREREG V4)

`go test -bench Overhead` in `rt/`. Body alone vs body + recording into the digest +
`Digest()`; "runner" adds the input copy, recover, timing and in-place-mutation check
done around every call. ns/op.

| workload | Mac arm64 body | digest | ratio | pve01 amd64 body | digest | ratio |
|---|---|---|---|---|---|---|
| small parse result (json -> struct, 150 B) | 2125 | 5548 | 2.6x | 6812 | 13253 | 1.9x |
| 4 KiB bytes (base64 of 3 KiB) | 2736 | 5153 | 1.9x | 5890 | 11673 | 2.0x |
| nested map/struct (40 keys, mixed) | 16596 | 101492 | 6.1x | 39105 | 261458 | 6.7x |

Before A3 (FNV-1a byte loop) the 4 KiB case was 3.2x. The reflect walk (`Any`) is the
expensive part: on parser-class workloads this is above the 2x "heavy" line of the
pre-registration. Fine for corpus replay; not something to leave on in a fuzzing hot
loop. Digest only the fields you need.

## 3. Application

`pass` ad-apply = first corpus pass (seeds + 4..8 mutants per seed, cap 1500-3000 inputs), ad-deep = larger pass on the targets where depth allowed it. `depth` as defined below.

| adapter | target | pass | inputs | depth | variants | flagged inputs | classes | not run |
|---|---|---|---|---|---|---|---|---|
| crypto-std | std-aes | ad-apply | 71 | 0.73 | 15 | 0 | - | - |
| crypto-std | std-ecdh | ad-apply | 100 | 0.04 | 15 | 0 | - | - |
| crypto-std | std-ecdsa | ad-apply | 70 | 1.00 | 15 | 0 | - | - |
| crypto-std | std-ed25519 | ad-apply | 67 | 0.04 | 15 | 0 | - | - |
| crypto-std | std-hash | ad-apply | 64 | 1.00 | 15 | 0 | - | - |
| crypto-std | std-rsa | ad-apply | 71 | 0.00 | 15 | 0 | - | - |
| crypto-std | std-x509 | ad-apply | 100 | 0.04 | 15 | 0 | - | - |
| dd-darwin | dd-darwin-all | ad-apply | 800 | 0.01 | 9 | 0 | - | - |
| dd-linux | dd-linux-all | ad-apply | 800 | 0.00 | 6 | 0 | - | - |
| dd-portable | dd-portable-all | ad-apply | 2000 | 0.01 | 15 | 0 | - | - |
| kx-aead | aead-decrypt | ad-apply | 75 | 0.65 | 15 | 0 | - | - |
| kx-libconformance | etree-roundtrip | ad-apply | 1500 | 0.18 | 15 | 0 | - | - |
| kx-libconformance | pkcs7-parse | ad-apply | 1500 | 0.00 | 15 | 0 | - | - |
| libs-jwt-asn1 | jwt-rs256 | ad-apply | 3000 | 0.01 | 15 | 0 | - | - |
| libs-jwt-asn1 | webauthn-xasn1 | ad-apply | 2092 | 0.01 | 15 | 0 | - | - |
| libs-jwt-asn1 | xrv-validate | ad-apply | 3000 | 0.28 | 15 | 0 | - | - |
| uw1-cbor | cbor-any | ad-apply | 193 | 0.26 | 15 | 0 | - | - |
| uw1-gomail | gomail-smtp | ad-apply | 123 | 1.00 | 15 | 1 | C2 | - |
| uw1-goxmldsig | c14n | ad-apply | 73 | 0.15 | 15 | 2 | C5 | - |
| uw1-jsonschema | jsonschema-v6 | ad-apply | 495 | 0.06 | 15 | 0 | - | - |
| uw1-mongoscram | saslprep | ad-apply | 179 | 0.30 | 15 | 0 | - | - |
| uw1-mongoscram | scram-hostile | ad-apply | 92 | 1.00 | 15 | 0 | - | - |
| uw1-pkcs8 | pkcs8 | ad-apply | 303 | 0.10 | 15 | 0 | - | - |
| uw1-redis | redis-resp3 | ad-apply | 734 | 1.00 | 15 | 0 | - | - |
| uw1-uritemplate | uritemplate | ad-apply | 380 | 0.48 | 15 | 0 | - | - |
| uw1-yaml | yaml-v3 | ad-apply | 343 | 0.25 | 15 | 0 | - | - |
| crypto-std | std-aes | ad-deep | 114 | 0.71 | 15 | 0 | - | - |
| crypto-std | std-ecdh | ad-deep | 163 | 0.03 | 15 | 0 | - | - |
| crypto-std | std-ecdsa | ad-deep | 115 | 1.00 | 15 | 0 | - | - |
| crypto-std | std-ed25519 | ad-deep | 109 | 0.03 | 15 | 0 | - | - |
| crypto-std | std-hash | ad-deep | 98 | 1.00 | 15 | 0 | - | - |
| crypto-std | std-rsa | ad-deep | 117 | 0.00 | 15 | 0 | - | - |
| crypto-std | std-x509 | ad-deep | 164 | 0.02 | 15 | 0 | - | - |
| dd-darwin | dd-darwin-all | ad-deep | 3000 | 0.01 | 9 | 0 | - | - |
| dd-linux | dd-linux-all | ad-deep | 3000 | 0.00 | 6 | 0 | - | - |
| kx-aead | aead-decrypt | ad-deep | 581 | 0.64 | 15 | 0 | - | - |
| kx-libconformance | etree-roundtrip | ad-deep | 12000 | 0.15 | 15 | 0 | - | - |
| kx-libconformance | pkcs7-parse | ad-deep | 12000 | 0.01 | 15 | 0 | - | - |
| uw1-cbor | cbor-any | ad-deep | 1469 | 0.21 | 15 | 0 | - | - |
| uw1-goxmldsig | c14n | ad-deep | 595 | 0.11 | 15 | 9 | C5 | - |
| uw1-pkcs8 | pkcs8 | ad-deep | 2381 | 0.10 | 15 | 0 | - | - |
| uw1-uritemplate | uritemplate | ad-deep | 2962 | 0.48 | 15 | 0 | - | - |
| uw1-yaml | yaml-v3 | ad-deep | 2683 | 0.25 | 15 | 0 | - | - |

Pass `deep` = bigger mutated corpora (up to 12000 inputs, 200 mutants per seed). `depth`
is the share of inputs that got past the adapter's first-stage parse (adapters call
`Deep()`); where an adapter does not, it falls back to "no error was recorded", which
is not meaningful for the `-all` parser targets and for the stdlib crypto verifiers.
A clean line therefore means "no divergence on this corpus and these mutants", nothing
more.

Variants per pass: `full` = 15 variants (9 on the Mac: baseline, `-N -l`, `purego`,
`cpu.all=off`, GOMAXPROCS=1, GOMAXPROCS=8, GOGC=1, `-race`, Rosetta amd64; 6 on pve01:
amd64 v1, v3, `-N -l`, `purego`, `cpu.all=off`, GOMAXPROCS=1). `linux` = the 6 pve01
variants. `darwin` = the 9 Mac variants.

## 4. What diverged

Flagged inputs after triage (replayed 3x alone in fresh processes; 20x when unstable):

| target | tool class | manual verdict | action |
|---|---|---|---|
| gomail-smtp (first run, 25 inputs) | C2/C5 | harness artifact: go-mail embeds a random Message-ID in its error text; my normaliser did not strip it | adapter now maps `<id@host>` to `<MSGID>`; 24 of 25 vanish |
| gomail-smtp (1 input, 7 bytes, remains) | C2 data-race | harness artifact: the harness drives client and server over `net.Pipe`; when the scripted server closes first the client sees `EOF` in ~95% of runs and `io: read/write on closed pipe` in ~5%. Both are legitimate outcomes of `net.Pipe`; no `-race` report; stable at GOMAXPROCS=1 | not a target defect. Left flagged in the table on purpose. The tool's C2 label here is a mis-classification: "unstable only when parallel, no race report" is not enough to say data race |
| goxmldsig c14n (2 inputs in the first pass, 9 in the deep pass) | C5 nondet-single-thread-other | real nondeterminism in a third-party library, reproduced single-threaded in a fresh process | details only in the private notes (`~/proj/archdiff-private/FINDINGS.md`, entry AD-1); no upstream contact made by this work |

Everything else: no divergence between any pair of the 15 variants on any input.
That includes the cross-architecture comparisons (arm64 vs amd64 v1/v3 vs Rosetta) and the
`purego`/`cpu.all=off` pairs for cbor, yaml, jsonschema, uritemplate, pkcs8, mongoscram, redis RESP3,
jwt/webauthn/asn1 libs, libconformance (etree, pkcs7), AEAD wrappers, stdlib crypto verifiers, and
the DashDiag parsers (41 portable ones across all 15 variants; linux-only and darwin-only ones across their own 6 and 9 variants).

## 5. Did it pay off

Honest answer: for the question the tool was built for (does the same input give a different result on another architecture or build flag?) it did **not** pay off on this corpus: 0 cross-architecture, FMA, asm-vs-generic or optimisation-level divergences in about 25 targets and roughly 60k mutated inputs. Pure-Go parsers and the Go crypto stack are, as expected, platform-stable, and shallow byte-level mutation seldom reaches arithmetic that is float-heavy (the only float-heavy code in scope is in the planted validation targets).

What it did give:
- one real in-process nondeterminism (goxmldsig canonicalisation) that normal fuzzing could not see, because it needs the same input run repeatedly and compared, which is exactly the determinism mode;
- the validation shows the machinery is sound: 5/5 planted classes detected 10/10 and classified correctly, 0 false positives on controls;
- one false-positive source learned and fixed in an adapter (random Message-ID in error text), one mis-classification documented (gomail `net.Pipe`).

Cost: the digest is 2-6x the body time on parser-class workloads, so it belongs in corpus replay, not in the fuzz hot loop. The deep DashDiag linux pass (3000 inputs, 6 variants, 3 input orders) took about 25 minutes on a loaded pve01 (load 20-27, cores 0-1).

Where it is most likely to pay later: code with float math (scoring, statistics, DashDiag numeric parsers fed unusual values), `unsafe`/cgo, and anything with hand-written assembly. None of these were in this scope beyond the planted targets.

## 6. Not done / blockers

- linux/arm64: not run. No Docker daemon on the Mac, no qemu-user on pve01. The arm64
  side of every cross-architecture comparison is darwin/arm64 (C9 cannot separate
  architecture from OS).
- DashDiag's linux-only parsers could only be compared across linux/amd64 variants
  (default, v3, `-N -l`, `purego`, `cpu.all=off`, GOMAXPROCS=1); the cross-OS/arch
  comparison covers only the 41 parsers compiled on both linux and darwin (`dd-portable`).
- Not every wave-1/fuzzguard target has an adapter (cellbuf wrap, the other `libs`
  HTTP/SDK response decoders, saml-wrapping, sibling harnesses). Adapters are about 40
  lines each; the generator covers the DashDiag parser case automatically.
- The automatic minimiser's "unstable" predicate can shrink to a weaker instability
  than the one found (seen once); the hand-minimised reproducer is in the private notes.
- pve01 runs were capped at cores 0-1, niced; they competed with a load average of 15-20.
  Bigger campaigns (more mutants, more targets) should wait for the 4-core window after
  `/root/wave4/done`.
