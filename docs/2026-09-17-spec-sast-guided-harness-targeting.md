# Spec — SAST-guided harness targeting (autofuzzgen upgrade)

Date: 2026-09-17. Frontier's top overall bet. This is a GENERATOR/TOOLING upgrade, not a single
fuzz target: teach the harness generator to place invariant harnesses where static data-flow says
untrusted input reaches a dangerous sink, with the invariant class chosen by the sink type. It
directly attacks the residual blind spot the honest-limits analysis admits (semantically-wrong-
but-doesn't-crash on a path we DID exercise) by letting taint analysis, not a human's memory,
decide where to pour.

## Where we are (the tool to extend)
`.scratch/autofuzzgen.go` — a pure syntactic AST walk (stdlib only, no build needed). Current
selector: an EXPORTED func whose every parameter is a Go-native-fuzzing-allowed type with ≥1
`string`/`[]byte`, not already harnessed → emits a baseline **never-panic** `FuzzAuto_<name>`.
Limitation (stated in the frontier doc): "signature is fuzzable" is a WEAK selector — it fuzzes
exported leaves regardless of whether untrusted input reaches them, and only ever asserts
never-panic (misses semantic/security invariants).

## Available SAST engines (already in CI — reuse, don't add)
- **CodeQL** (`Analyze (go)` check) — Go taint-tracking libraries (`DataFlow`, `TaintTracking`),
  custom queries with `isSource`/`isSink`.
- **Semgrep OSS** (`Semgrep OSS` check) — pattern + limited dataflow (`mode: taint`,
  `pattern-sources`/`pattern-sinks`).
Both run per-PR today, so the security team already maintains rulepacks — this upgrade adds a
query whose OUTPUT is a target list, not just alerts.

## The upgrade — three parts

### 1. Selector: signature-fuzzable → sits on a tainted source→sink path
Define, as a CodeQL (preferred; richer Go dataflow) or Semgrep-taint query:
- **Sources** (untrusted entry points): HTTP/gRPC handler request bodies & params, SSO/SAML/OIDC
  callback inputs, uploaded bundle/cert/token bytes, stored values that re-enter as input
  (audit/config read back), machine-token/PAT claims.
- **Sinks** (dangerous operations), each tagged with a SINK KIND:
  - `parser` — `encoding/json`,`xml`,`asn1`,`pem`,`x509`,`csv`,`gzip`,`tar`,`url.Parse`
  - `alloc/size-multiply` — `make([]T, n)`, slice grows, multiplications feeding an allocation
  - `authz` — `AuthorizePrincipal`/scoped-permission/`Allows` calls
  - `crypto` — wrap/unwrap, AEAD open/seal, MAC/compare
  - `format/template/log` — audit `Description`, template exec, log lines, CSV cells
The query emits, for each reached sink, the (function to fuzz, sink kind, entry param) tuple. That
tuple set REPLACES autofuzzgen's "every fuzzable exported func" candidate list.

### 2. Emission: invariant class chosen by sink kind
Extend autofuzzgen's emitter from one template (never-panic) to a template PER sink kind:
- `parser` → **bounded-work** harness (assert decode time/depth/alloc bounded vs input size) +
  never-panic.
- `alloc/size-multiply` → **bounded-work** (the allocated size must be bounded by, and validated
  against, the input; an unmarshaled value used as a bound must survive its own validation).
  Note (2026-11-18): for length-prefixed protocols the bound is the product's own cap, not an input-size slope; see the pgx/mysql root-cause doc.
- `authz` → **fail-closed** differential (an unauthorized principal must be denied; reuse the
  allow/deny/OTHER classifier from the parity harnesses).
- `crypto` → **tamper / round-trip / key-commitment** (reuse the `FuzzAEADTamperRoundTrip` shape).
- `format/template/log` → **injection** (no field lifted from input can smuggle a control char,
  a formula prefix `= + - @`, or a forged audit/log line — the sanitizeAuditText property).
Each emitted harness is a STARTING POINT a human refines — the generator picks the place + the
invariant family; the engineer supplies the oracle specifics and red-proofs it.

### 3. Keep the model non-gating
The taint query is a LEAD GENERATOR. A generated harness is proposed, reviewed, red-proofed, and
only then committed + added to `targets.conf`. Never auto-merge generated harnesses; never let an
LLM's "looks wrong" gate a finding. Same discipline as the current harnesses.

## Deliverables / phasing
1. **Phase 1 — the query.** A CodeQL query (`.github/codeql/` custom pack) that lists source→sink
   tuples with sink-kind tags for the keyorix module. Output: a JSON/CSV target list. Validate by
   hand against known targets (it should rediscover the SSO redirect, the bundle ingest, the authz
   calls the parity fuzzers already cover).
2. **Phase 2 — emitter templates.** Extend `.scratch/autofuzzgen.go` (or a sibling) to consume the
   tuple list and emit the per-sink-kind skeletons. Keep it a scratch/dev tool; generated files are
   reviewed like any harness.
3. **Phase 3 — triage loop.** Run the query, rank sinks by (untrusted-reachability × sink
   severity), emit the top-N, red-proof, land the real ones. Feed anything the query surfaces that
   ISN'T yet covered back into the ranked backlog.

## Honest expectation
This won't itself find bugs — it decides WHERE to point sound oracles, systematically, instead of
by a human's memory. Its value is (a) closing the "we only fuzzed what we thought of" gap with
static data-flow coverage, and (b) making new-target creation cheap enough to keep pace with the
codebase. Biggest leverage of the four, but also the biggest effort and the least immediate
bug-yield — schedule it as the infrastructure bet behind the three concrete targets (URL/SSRF,
multi-tenant isolation, dashdiag bundle-replay).

## Discipline
Query lives in-repo and is versioned; generated harnesses are reviewed + red-proofed before trust;
every landed target gets a `targets.conf` row; scope each to keyorix's actual call path. The
generator's selection must be auditable (emit WHY each target was chosen: the source→sink path).
