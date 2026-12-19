# kin-openapi: existing targets, oracles, gaps

Sources searched: keyorix (`fuzz/thirdparty/kinopenapi`, `internal/libconformance`, `server/http`), corobix-private
(`harnesses/libs`, `harnesses/upstream-wave1/kinopenapi-sibling`, `experiments/ai-harness-3|4|5`, `experiments/recall`,
`experiments/mutation-2026-09`, `bench/recall`), fuzz-corpus (`recall-benchmark`, `registry`, `crashers`, `retired/`).
Machine-readable: `targets.tsv` (inventory), `gaps.tsv` (one row per exported symbol: reach, targets, class, priority; script `tools/gaps.sh`).

## Existing targets

| id | symbols covered | harness | oracle kind | last known kill rate |
|---|---|---|---|---|
| K1 | `Loader.LoadFromData`, `T.Validate`, `T.MarshalJSON` | keyorix `fuzz/thirdparty/kinopenapi/loader_boundedwork_fuzz_test.go` (`FuzzOpenAPIDocumentLoader`) | crash + bounded work + differential (resolved marshal vs plain-json round trip) | not measured |
| K2 | `Loader.LoadFromData` | keyorix `fuzz/thirdparty/kinopenapi/loader_noexternalread_fuzz_test.go` (`FuzzOpenAPILoaderNoExternalRead`) | property (no external read) + crash + bounded work | not measured |
| K3 | `Schema.UnmarshalJSON`, `MarshalJSON`, `VisitJSON` | keyorix `fuzz/thirdparty/kinopenapi/schema_boundedwork_fuzz_test.go` (`FuzzOpenAPISchemaBoundedWork`) | crash + bounded work + round-trip idempotence | not measured |
| K4 | `Schema.UnmarshalJSON`, `Validate`, `VisitJSON` | keyorix `internal/libconformance/openapi_vs_jsonschema_fuzz_test.go` (`FuzzOpenAPIVsJSONSchema`) | differential (verdict vs santhosh-tekuri/jsonschema/v6) | not measured |
| K5 | `Schema.UnmarshalJSON` | keyorix `internal/libconformance/jsonschema_validator_differential_fuzz_test.go` (`FuzzJSONSchemaValidatorDifferential`) | differential (verdict, fixed schemas) | not measured |
| K6 | `Loader.LoadFromData`, `T.Validate` | keyorix `internal/libconformance/jsonschema_ref_differential_fuzz_test.go` (`FuzzJSONSchemaRefDifferential`) | differential (`$ref`/`$defs` verdict) | not measured |
| K7 | `openapi3filter.ValidateResponse`, `gorillamux.NewRouter`, `gorillamux.Router.FindRoute` | keyorix `server/http/openapi_stateful_fuzz_test.go` (`FuzzOpenAPIStateful`) | property on the Keyorix server; kin-openapi is the oracle, not the system under test | not measured |
| C1 | `Loader.LoadFromData`, `LoadFromFile`, `T.Validate` | corobix-private `harnesses/libs/kinopenapi_fuzz_test.go` (`FuzzKinOpenAPILoadAndValidate`) | crash only (panic, hang) | not measured |
| C2 | `Schema.VisitJSON` | corobix-private `harnesses/libs/kinopenapi_fuzz_test.go` (`FuzzKinOpenAPIVisitJSON`) | crash only (panic, hang) | not measured |
| C3 | `Loader.LoadFromData/File/IoReader`, `T.Validate`, `Schema.Validate`, `VisitJSON` | corobix-private `harnesses/upstream-wave1/kinopenapi-sibling/sibling_test.go` (`FuzzKinSiblingLoad`, `FuzzKinSiblingVisit`, `FuzzKinLegacyVs2020`) | differential (sibling entry points; legacy vs 2020 validator) + bounded allocation | not measured |
| C4 | `Schema.VisitJSON` | corobix-private `harnesses/upstream-wave1/kinopenapi-sibling/cost_test.go` (`FuzzKinVisitCost`) | property (CPU growth) | not measured |

Kill rates: no document found in keyorix `docs/`, fuzz-corpus `docs/`, corobix-private `experiments/` or the reports directory
records a mutation kill rate for any kin-openapi target (the files that mention kill rates, `vm-mutation-study-2026-09.md`,
`hard-mutant-benchmark.md`, `finding-regate.md`, `authzdiff-REPORT.md`, do not mention kin-openapi). Nothing was run to obtain one.

Not found for kin-openapi: any harness in `experiments/ai-harness-3|4|5` (those cover go-toml-v2, jwt-v5, pkcs7), any entry
in fuzz-corpus `retired/` (only pkcs7). Other fuzz-corpus records that mention kin-openapi are findings or surveys, not targets:
`crashers/libs-extra/df1-parser-differentials/REPORT.md` (lists K4), `pf1-complexity-oracle/REPORT.md` (classifies kin-openapi v0.152.0
as test-only, via `contracttest/spec.go`, which agrees with `reachability.md`), `c2-jsonschema-v6-huge-exponent-panic`
(kin-openapi is the comparison side), and `registry/index/reachability.json` (records `FuzzKinLegacyVs2020`, C3, reaching
`openapi3.Schema.Validate`).

## Gaps and priority

`gaps.tsv` priority classes (reach counts only exact/inferred uses in Keyorix, i.e. test-only here):

| priority | meaning | symbols |
|---|---|---|
| 1 | reachable, plausible fuzz target, no target | 2 |
| 2 | reachable, plausible, crash-only target | 0 |
| 3 | reachable, plausible, stronger oracle already | 8 |
| 4 | reachable, not a plausible target (constructors, flags, accessors) | 10 |
| 5 | not reached by Keyorix, plausible | 414 |
| 6 | not reached by Keyorix, not plausible | 538 |

"Plausible" is a heuristic (parameter classes bytes/string/stream/URL/HTTP request/map/any, or a name starting with
Load, Parse, Unmarshal, Decode, Validate, Visit, Find, Resolve, Convert, Serve, ...); it over-includes (every `Validate` and
`UnmarshalJSON` of the 40 node types counts). The curated list that follows is what the harness-repair loop should start from.

### Start list (reachable from Keyorix tests first)

1. `openapi3filter.ResponseValidationInput.SetBodyBytes` (priority 1): only used to hand a body to `ValidateResponse`; fuzz it
   through `ValidateResponse` (K7 reaches `ValidateResponse` only with bodies produced by the Keyorix handlers, never with
   arbitrary content types, bodies and headers). Crash + bounded-work oracle first; then differential between declared schema
   and decoded body.
2. `openapi3.Schema.WithProperty` (priority 1): a builder, not a fuzz target. Skip.
3. `openapi3filter.ValidateResponse` (priority 3, K7 only, whose input space is what Keyorix handlers emit). Gap: no target feeds
   arbitrary status, headers, content-type and body with a fuzz-generated spec. Needs a document+response generator.
4. Priority 3 symbols with a stronger oracle but whose recorded oracles do not cover defect classes seen in the advisories
   (nil pointers on schemas without `items`, content parameters without schema, header with `content`, circular schemas
   and YAML NaN/Inf values; see `advisories.md`): `Loader.LoadFromData`, `LoadFromFile`, `Schema.UnmarshalJSON`, `Schema.Validate`,
   `Schema.VisitJSON`, `T.Validate`. K1/K3/K4 exist, so this is a coverage-of-input-shape gap (YAML input, OpenAPI 3.1 keywords,
   `content` parameters), not a missing target. Which shapes the current generators reach has not been measured.
5. `gorillamux.Router.FindRoute` (priority 3 via K7): only exercised with methods and paths the Keyorix tests build. An advisory
   (GO-2026-6783) concerns non-canonical methods; a fuzz target on `FindRoute` with arbitrary method strings and paths is cheap.

### Plausible targets not reached by Keyorix (priority 5), by value

Parsers, validators and decoders in `openapi3filter` (22 symbols: `ValidateRequest`, `ValidateParameter`, `ValidateRequestBody`,
`ValidationHandler.ServeHTTP`, `UrlencodedBodyDecoder`, `MultipartBodyDecoder`, the parameter decoders) are where 9 of the 13
kept advisories live (their vulnerable symbols are all in `openapi3filter`, see `pins.tsv`) and where Keyorix has no reach and no target. `openapi3` loader entry points other than `LoadFromData`
and `LoadFromFile` (`LoadFromURI`, `LoadFromIoReader`, `LoadFromStdin`, `ResolveRefsIn`), `openapi3.Types`, `Paths`/`Callback`
`Validate`, `openapi2.T` unmarshal, `openapi2conv` (26 symbols, converts 2.0 documents) and `openapi3conv` complete the list.

### Not plausible fuzz targets

Constructors (`NewXSchema`), `With*` builders, accessors (`Get*`, `Len`, `Map`, `Value`), `String`, `Error`, `Is`, `Clone`,
`Set`, `Add` and the like: no input parsing, no validation.
