# upstream-wave1/jsonschema

**Libraries under test:**
- `github.com/santhosh-tekuri/jsonschema/v6` v6.0.3 (Keyorix pin). **Not in a
  shipped binary:** Keyorix links it only from `internal/cryptoinventory` tests.
  Upstream findings still count.
- `github.com/google/jsonschema-go` v0.4.3 (DashDiag pin), reached from `dsd mcp`
  through `modelcontextprotocol/go-sdk`.

`PINS` lists both references; `../check-pins.sh` enforces them.

| Target | Input | Oracle |
|---|---|---|
| `FuzzJSONSchemaV6CompileValidate` | raw schema + raw instance | FuzzGuard, bounded allocation, same verdict twice |
| `FuzzGoogleJSONSchemaResolveValidate` | raw schema + raw instance; `Resolve(ValidateDefaults)`, `ApplyDefaults`, `Validate` (the MCP SDK path) | same as above |
| `FuzzJSONSchemaDifferential` | a grammar-generated schema over keywords both libraries implement with the same 2020-12 meaning, plus an instance written as JSON text | both libraries agree on accept/reject (plus the guards) |

The differential excludes, on purpose: `format`, `content*`, `unevaluated*`,
`$dynamicRef`, remote `$ref`, non-integer `multipleOf`, integers above 2^53
(see observation O5), and duplicate `type` entries (santhosh meta-validates
schemas, google does not: a design difference).

## Known-finding skip: jsonschema-go-1

The google targets skip schemas with a `$ref` loop that does not consume
instance data. That loop makes google/jsonschema-go v0.4.3 recurse until the
process aborts. **It is a known, separately recorded finding (jsonschema-go-1)**,
and the skip exists only so these targets stop rediscovering it.

- **`loopcheck_test.go`:** an independent, narrow pre-check. It flags only a
  cycle made entirely of same-instance edges (`$ref`, `allOf`/`anyOf`/`oneOf`,
  `not`, `if`/`then`/`else`, `dependentSchemas`) among subschemas reachable from
  the root. It does not analyse anchors, nested `$id`, dynamic refs or non-local
  refs, and those schemas are **not** skipped.
- **`TestLoopCheckNarrow`** (always runs) shows that recursion through consuming
  keywords, plain ref chains, unreachable cycles and booleans all still reach
  jsonschema-go, and that unanalysable schemas run unskipped.
- **`TestLoopCheckFlagsKnownLoops`** and **`TestKnownFindingJSONSchemaGo1Canary`**
  read the recorded loop schemas from the **private** crashers path
  (`crashers/upstream-wave1/google-jsonschema-go-v0.4.3/loop-schemas.json`, or
  `WAVE1_KNOWN_FINDINGS_DIR`). They are crash inputs, so they are not in this
  harness. Without that file, both tests skip and say why.
  - The canary validates one loop against the **pinned** version in a child
    process and requires the crash. Green means the skip still hides a real,
    current finding.
  - When a fixed version is pinned the canary turns red. Then delete the skip,
    the canary and `googleAllowed`. (The red direction cannot be exercised until
    a fix exists.)
- **Skip accounting:** with `WAVE1_REACH=<file>`, each google execution appends
  `L` (skipped), `U` (not analysable, ran) or `G` (ran). Mac 45 s runs:
  - raw google target: L = 11 of 1.05M (≈0.001%), U = 0.52%;
  - differential: L = 4.4%, from its own generator's `$defs` self-references.

## Calibration and diagnostics

- **Differential, two harness artifacts already removed:**
  - duplicate `type` entries (metaschema validity);
  - 2^53+1 (float64 rounding; O5).
- **`TestDiagDifferentialInput`** (`WAVE1_DIFF_INPUT=<corpus file>`) explains a
  saved disagreement: compile and validate errors, with values redacted, plus a
  precision check.

## Throughput (Mac, 2 workers, 45 s)

| Target | Execs/s |
|---|---|
| google | ~12–24k |
| santhosh | ~12–22k |
| differential | ~9–11k |

All three clean after the fixes above.
