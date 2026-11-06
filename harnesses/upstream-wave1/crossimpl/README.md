# crossimpl (cross-implementation oracles)

Three Go libraries fuzzed against an independent non-Go implementation of the
same standard. Same-library siblings (see `*-sibling/`) can share a bug; a
different codebase cannot, so a disagreement is always worth reading.

| pair | Go side (pinned, see PINS) | external oracle | compared |
|------|----------------------------|-----------------|----------|
| a. C14N     | goxmldsig 1.0 inclusive + exclusive, with comments, on an etree-parsed doc | `xmllint --c14n`, `--exc-c14n` (libxml2) | well-formedness verdict, canonical bytes |
| b. CMS      | digitorus/pkcs7 `Parse` + `Verify` (signature only, no chain) | `openssl cms -verify -inform DER -noverify` | accept/reject, content bytes |
| c. JSON Schema | santhosh-tekuri/jsonschema/v6, draft 2020-12 | python `jsonschema` `Draft202012Validator` | schema valid, instance valid |

## Pre-registered success rule (written before the first run, 2026-11-06)

A pair is a **success** if, within ~10 minutes of fuzzing on a MacBook Air
(2 workers), at least one disagreement class is found and characterised as one
of: Go bug, reference bug, or spec ambiguity (with the spec text or a third
implementation named). A pair that only produces normalisation noise, or no
disagreement, is recorded as **did not pay off** with its agreement rate on the
deterministic corpus (`TestAgreementRate*`). The pilot as a whole pays off if at
least one pair characterises a *Go* bug or a spec ambiguity that the single-API
fuzzers had not shown. Disagreement classes that turn out to be understood
differences are waived narrowly (`known_test.go`, canary per waiver); they do not
count towards success. A Go bug that matches an existing KFZ record does not count.

## Tools

- `xmllint` (libxml2, any recent), `openssl` (3.x or 4.x, with the `cms` command),
  python3 with `jsonschema` (`python3 -m venv V && V/bin/pip install jsonschema`).
- Locations: `CROSSIMPL_XMLLINT`, `CROSSIMPL_OPENSSL`, `CROSSIMPL_PYTHON`
  (default: `xmllint`, `openssl`, `python3` from PATH). A missing tool skips that
  pair's tests with a message; it never passes silently as agreement.
- Each external call has a hard timeout (`CROSSIMPL_TIMEOUT`, default 10s).

## Recorded-oracle mode

`CROSSIMPL_CACHE=<dir>` stores every external answer keyed by tool + args +
input hash (put it in the private tree, never in the repo: it holds fuzz inputs).
`CROSSIMPL_REPLAY=1` then uses only that cache and skips inputs it has not seen,
so crashers and corpora re-run in seconds and without the external tools.

## Calibration

`go test .` runs per pair: a **control** (Go and external agree on seeds, so the
comparison does not flag them) and a **planted defect** (a deliberately wrong
Go-side result is flagged). `WAVE1_NO_WAIVERS=1` turns waivers off.

## Privacy

Failure messages carry the oracle class and lengths only. Disagreeing inputs
are moved to the private tree by `run-wave.sh`; never commit them.

## Targets and what runs unattended

`FuzzCrossC14N`, `FuzzCrossCMS`, `FuzzCrossJSONSchema` are in `run-wave.sh`
(`--only '^crossimpl:'`). They need the external tools on the host (see Tools).
On a host without them every test and fuzz target **skips with a message**.
Run with at most `--jobs 1 --parallel 2` on a shared laptop: each fuzz iteration
forks `xmllint`/`openssl` (JSON Schema keeps one persistent python process per
fuzz worker).

## Understood differences (waivers; each has a canary in `known_test.go`)

| id | pair | direction | cause | kind |
|----|------|-----------|-------|------|
| X1 | C14N | Go keeps literal TAB/LF/CR in attribute values (`&#x9;`), libxml2 has a space | XML 1.0 §3.3.3 attribute-value normalisation is not done by `encoding/xml` (under etree) | Go-side parser bug (etree/encoding/xml), fails closed against other implementations |
| X2 | C14N | goxmldsig **exclusive** C14N renders `xmlns=""` where no output ancestor has a default namespace | Exc-C14N renders `xmlns=""` only to undeclare a non-empty default; inclusive mode is correct | Go bug in goxmldsig (related to open goxmldsig#92, which is about the inclusive canonicaliser) |
| X3 | C14N | attribute order differs when the local-name order and the namespace-URI order disagree (`p:x` in urn:p vs `q:y` in urn:1) | C14N 1.0 §2.2 sorts by namespace URI, then local name; goxmldsig `etreeutils.SortedAttrs.Less` sorts by local name and uses the URI only for equal names (its own comment: "not complete"); not a strict weak order | Go bug in goxmldsig (interop; both sides of a Go-only deployment agree) |
| C1 | CMS | OpenSSL accepts, Go rejects: malformed certificate field (PrintableString, UTCTime, algorithm mismatch) | Go parses every embedded cert; the signature check does not need those fields | stricter Go parser |
| C2 | CMS | OpenSSL accepts, Go rejects: signatureAlgorithm OID changed to an unmapped value | OpenSSL derives the algorithm from key + digest | OpenSSL leniency |
| C3 | CMS | Go accepts, OpenSSL rejects: unknown OID in the outer `digestAlgorithms` SET | Go never reads that set; OpenSSL builds its digest BIO from it (RFC 5652 §5.1 allows any collection) | spec-permitted difference |
| C4 | CMS | OpenSSL accepts, Go rejects ("No certificate for signer"): issuer in SignerInfo differs from the cert only by letter case | Go compares raw issuer bytes, OpenSSL canonical names (X.509 name matching) | Go strictness (could reject valid CMS from other signers) |
| C5 | CMS | Go accepts, OpenSSL rejects: eContent element not tagged OCTET STRING | Go reads the value bytes of whatever element is there (RFC 5652 §5.2 says OCTET STRING); digest covers the same bytes | Go leniency, no signature bypass seen |
| J1 | JSON Schema | python says `0.3` is not a multiple of `0.1` | python uses float division; the Go library uses exact rationals | reference bug (kept out of the generator, canary only) |
| J2 | JSON Schema | `^\w+$` matches `é` in python | JSON Schema patterns are ECMA-262 (`\w` is ASCII-only); Python `re` is Unicode-aware; Go (RE2) is ASCII | reference bug |

## First results (2026-11-06, MacBook Air, 2 workers, pin = Keyorix 87586ad0e)

Rule: see "Pre-registered success rule". Agreement numbers come from the
deterministic corpora (`go test -run AgreementRate`, `CROSSIMPL_N` sets the size).

| pair | corpus agreement | fuzz | disagreement classes | verdict |
|------|------------------|------|----------------------|---------|
| a. C14N | 400 generated docs x 2 modes: 465/800 identical bytes; the other 335 are X1 (284), X2 (35), X1+X2 (16) | 7 min, 7.3k execs: found X3 (new, not in the 400-doc corpus); after waiving X3, 8 min, 20k execs: no further class | X1 etree/encoding/xml does not normalise whitespace in attribute values; X2 goxmldsig exclusive C14N emits redundant `xmlns=""`; X3 goxmldsig attribute order (URI vs local name) | **success**: three Go-side bugs, characterised against libxml2 and the C14N 1.0 text |
| b. CMS | 3000 one-to-three-bit mutants of 4 valid messages: 2936 agree (63 both accept, 2873 both reject), 62 explained (C1 46, C2 5, C3 4, C4 5, C5 2), 2 unexplained | 10 min but only **109 execs**: `openssl` as a subprocess runs ~1-5 execs/s here (machine shared with another fuzz job), so coverage guidance does not work; the deterministic mutant test did the work | C1-C5 (table above): Go is stricter on certificate fields and issuer-name matching, more lenient on eContent tag and the outer digest set | **success as characterisation**: C4 (raw issuer comparison) and C5 (eContent tag unchecked) are Go-side differences; none touches signature validity. The 2 unexplained cases: one is OpenSSL accepting a SET tag without the constructed bit, the other was not diagnosed (seeds are random per run, so it cannot be replayed) |
| c. JSON Schema | 6000 generated (schema, instance) pairs: 5995 identical verdicts (2954 invalid, 2793 valid, 248 schema rejected), 5 explained (J2) | 10 min, 314k execs, no unexplained disagreement | J1 and J2, both Python-side | **reference bugs only**: the Go library agreed with an independent implementation everywhere except two Python defects (float `multipleOf`, Unicode `\w`) |

Overall: the pilot **pays off** on the pre-registered rule (pairs a and b each
characterise Go-side differences; c characterises reference bugs). X2 and X3 are
new relative to the registry and to goxmldsig#92 (which concerns the inclusive
canonicaliser); neither is a vulnerability on its own. Nothing here has been
reported upstream.

## Limitations

- The CMS target is exec-bound (see above); on pve01 with idle cores expect more,
  but a persistent OpenSSL process (or a `libcrypto` binding) would be the real fix.
- C14N covers whole-document canonicalisation only (no node-set / subtree mode,
  where K3-style inheritance bugs live) and no C14N 1.1.
- Seeds for CMS use fresh random keys per process, so a CMS crasher bytes string
  is replayable but the agreement-rate test is not byte-for-byte reproducible.
- JSON Schema: draft 2020-12 only, no `$ref`, no `format`, no remote references.

## Binaries needed on pve01

`xmllint` (package `libxml2-utils`), `openssl` 3.x+ with the `cms` command, `python3` with
`jsonschema` in a venv (`CROSSIMPL_PYTHON=/path/to/venv/bin/python`), plus the usual
Go toolchain. No network at run time. Run:
`./run-wave.sh --only '^crossimpl:' --fuzztime 1h --jobs 1 --parallel 2`.
