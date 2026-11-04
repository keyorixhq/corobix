# upstream-wave1/yaml

**Libraries under test** (Keyorix origin/main 87586ad0e pins; `PINS` also lists
DashDiag, which pins go.yaml.in at v3.0.4):

| Library | Version | Notes |
|---|---|---|
| `gopkg.in/yaml.v3` | v3.0.1 | Keyorix and DashDiag; upstream archived |
| `go.yaml.in/yaml/v3` | v3.0.5 | the maintained fork |
| `github.com/oasdiff/yaml3` | v0.0.14 | **not in a shipped binary** (Keyorix test-only, via kin-openapi) |
| `github.com/oasdiff/yaml` | v0.1.1 | **not in a shipped binary**; JSON-normalising wrapper over yaml3, called with kin-openapi's `DecodeOpts{DisableTimestamps: true}` |

**Target:** `FuzzYAMLv3FamilyDifferential` takes arbitrary bytes (up to 4 KiB)
and runs every parser. All of them descend from the same code base, so a
disagreement means one fork changed behaviour. That is a lead to adjudicate,
not a finding by itself.

| Oracle | Fires when |
|---|---|
| DIFF(v3-family) | gopkg.in/yaml.v3, go.yaml.in/yaml/v3 and oasdiff/yaml3 disagree on error-vs-success or on the decoded value (NaN normalised) |
| DIFF(oasdiff/yaml) | oasdiff/yaml's JSON-normalised value differs from go.yaml.in's after JSON normalisation. Skipped when the reference value has no JSON form or contains `time.Time` (`DisableTimestamps` is an intended option difference) |
| guard | FuzzGuard and bounded allocation on every parser. Envelope: 64 MiB + 16 KiB per input byte, because yaml.v3's alias limit lets a few-KB document legitimately reach about 400k nodes; alias amplification is what this guard is for |

**Excluded:** `sigs.k8s.io/yaml`, which is built on yaml v2 (YAML 1.1:
`yes`/`no` booleans, `0777` octal). Comparing it against the v3 family would flag
spec-version differences on almost every input.

**Calibration:** `TestOracleCalibration` covers two things:
- the JSON comparison sees the real timestamp-representation difference;
- `agree()` reports int-versus-float and error-versus-success differences, and
  stays quiet on NaN.

**Throughput (Mac, 2 workers, 45 s):** ~3–7k execs/s, 333 new interesting inputs,
clean.

**Not duplicated:** `harnesses/libs` `yaml_fuzz_test.go` and
`yaml_tier3_internals_fuzz_test.go` (single-library gopkg.in/yaml.v3
merge/duplicate/coercion rules), and `dashdiag-libs` viper config targets.
