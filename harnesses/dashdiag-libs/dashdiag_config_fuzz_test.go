// Structural fuzzing of dashdiag's config-loading path (mirrorLoad, see
// configmirror.go) against viper v1.21.0 (dashdiag's exact pin) — which, for
// a file named ".dsd.yaml", delegates parsing entirely to its internal YAML
// codec (viper's internal/encoding/yaml, github.com/spf13/viper@v1.21.0).
// That codec imports "go.yaml.in/yaml/v3" (resolved here to v3.0.4), NOT
// gopkg.in/yaml.v3 — go.yaml.in/yaml/v3 is the new canonical home the
// original go-yaml/yaml maintainer transferred the project to; despite the
// different import path it's the direct continuation of the same codebase
// gopkg.in/yaml.v3 is. dashdiag's own go.mod separately pins gopkg.in/
// yaml.v3 v3.0.1 for its own `yaml:"..."` struct tags elsewhere in the
// binary, but that copy is NOT what viper's ReadInConfig uses — this harness
// pins viper's real dependency, go.yaml.in/yaml/v3 v3.0.4, as resolved by
// `go mod tidy` against viper v1.21.0 exactly.
// dashdiag never sets an explicit viper config type and its only config file
// name is hardcoded to end in ".yaml" (config.go:167), so YAML is the only
// format in scope; TOML/JSON/INI/env/flags are pulled in transitively by
// viper's go.mod but are never reachable through dashdiag's actual code path
// and are out of scope here.
//
// Two fuzz targets:
//   - FuzzDashDiagConfigLoad: raw-byte fuzzing of arbitrary file content
//     through mirrorLoad, seeded with valid and edge-case configs. Catches
//     "malformed input panics/hangs the parser" broadly.
//   - FuzzDashDiagConfigDeepNesting: a STRUCTURAL generator (not raw bytes)
//     that builds syntactically-valid deeply-nested YAML (flow sequences,
//     flow mappings, compact block sequences, and anchor/alias fan-out
//     "billion laughs" chains) from a small typed seed, so coverage-guided
//     mutation can push nesting depth/fan-out up directly instead of relying
//     on random bytes to stumble into valid deep-nesting syntax. This is the
//     target that actually exercises the DoS classes named in the task:
//     unbounded recursion in the parser, and amplification via alias
//     expansion.
package dashdiaglibsfuzz

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeCandidate writes data to a fresh temp file named .dsd.yaml (matching
// the real implicit-lookup filename) with mode 0600 — deliberately not
// group/world-writable and not a symlink, so implicitConfigSafe's ownership/
// symlink gate (a separate, already-reviewed security property, not what
// this harness is testing) never itself gates the content under test.
func writeCandidate(tb testing.TB, data []byte) string {
	tb.Helper()
	dir := tb.TempDir()
	path := filepath.Join(dir, ".dsd.yaml")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		tb.Fatalf("writing candidate config: %v", err)
	}
	return path
}

func FuzzDashDiagConfigLoad(f *testing.F) {
	seeds := []string{
		// Empty / absent-equivalent.
		"",
		// A realistic, fully valid config.
		`thresholds:
  disk_warn_pct: 75.5
  disk_crit_pct: 92
  ram_warn_pct: 80
  ram_crit_pct: 95
logs:
  since_minutes: 120
security:
  allowed_ports: [22, 443, 8080]
  ssh_failed_login_warn: 10
  ssh_failed_login_crit: 30
services:
  - name: web
    host: 10.0.0.5
    port: 443
    protocol: https
`,
		// YAML 1.1 special floats — must be rejected by Validate, not panic.
		"thresholds:\n  disk_warn_pct: .nan\n",
		"thresholds:\n  disk_crit_pct: .inf\n",
		"thresholds:\n  ram_warn_pct: -.inf\n",
		// Negative / out-of-range values.
		"security:\n  ssh_failed_login_warn: -5\n",
		"security:\n  allowed_ports: [0, 70000, -1]\n",
		"services:\n  - name: x\n    host: h\n    port: 999999\n    protocol: udp\n",
		// Malformed YAML syntax (unbalanced flow collection).
		"thresholds: [1, 2, \n",
		"services: {name: x, \n",
		// Tabs in indentation (illegal in block YAML).
		"thresholds:\n\tdisk_warn_pct: 1\n",
		// Duplicate keys.
		"logs:\n  since_minutes: 1\n  since_minutes: 2\n",
		// Small anchor/alias chain (valid, cheap — a seed for the mutator to
		// grow, not itself an attack).
		"a: &a [1,2,3]\nb: [*a, *a]\n",
		// Small flow nesting (valid, cheap).
		"services: [[[[1]]]]\n",
		// Non-UTF8 / binary garbage.
		"\x00\x01\xff\xfe\xfd config: true",
		// A bare huge scalar.
		strings.Repeat("x", 4096),
		// Null document.
		"null\n",
		// Top-level scalar instead of a mapping.
		"42\n",
		// Deeply-but-not-absurdly nested block sequence via compact dashes.
		strings.Repeat("- ", 64) + "1\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		// Cap our OWN harness's disk/IO cost per iteration; this bounds
		// self-inflicted slowness, not anything about the target's own
		// defenses (implicitConfigSafe's real 1 MiB content cap is exercised
		// separately, further below data still well within it in practice).
		if len(data) > 200_000 {
			data = data[:200_000]
		}
		path := writeCandidate(t, data)

		FuzzGuard(t.Fatalf, "dashdiag.config.mirrorLoad(raw)", func() {
			cfg, err := mirrorLoad(path)
			if err == nil {
				// Self-check: mirrorLoad already calls Validate() internally
				// on the success path, so this should never fire — a typed
				// oracle that the returned Config is never "successful but
				// invalid".
				if verr := cfg.Validate(); verr != nil {
					t.Fatalf("mirrorLoad returned nil error but an invalid Config: %v", verr)
				}
			}
		})
	})
}

// nestingShape selects which recursive YAML construct FuzzDashDiagConfigDeepNesting
// builds for a given seed.
type nestingShape byte

const (
	shapeFlowSeq nestingShape = iota
	shapeFlowMap
	shapeBlockSeqCompact
	shapeAliasFanout
	nestingShapeCount
)

// buildNestedYAML constructs syntactically-valid YAML of the requested shape
// and depth. For shapeAliasFanout, fanout is also used (clamped so the
// arithmetic fan**depth product stays bounded — see the clamp below); the
// TEXT size stays linear in depth*fanout regardless, which is exactly the
// "small input, huge decoded structure" shape under test.
func buildNestedYAML(shape nestingShape, depth int, fanout int) string {
	switch shape {
	case shapeFlowSeq:
		var b strings.Builder
		b.WriteString(strings.Repeat("[", depth))
		b.WriteString("1")
		b.WriteString(strings.Repeat("]", depth))
		b.WriteString("\n")
		return b.String()
	case shapeFlowMap:
		var b strings.Builder
		for i := 0; i < depth; i++ {
			b.WriteString("{a:")
		}
		b.WriteString("1")
		b.WriteString(strings.Repeat("}", depth))
		b.WriteString("\n")
		return b.String()
	case shapeBlockSeqCompact:
		return strings.Repeat("- ", depth) + "1\n"
	case shapeAliasFanout:
		// Classic YAML "billion laughs": level 0 is a small literal list;
		// each subsequent level repeats the previous level's alias `fanout`
		// times. Text length is O(depth*fanout); decoded element count is
		// O(fanout^depth) if an implementation naively materializes every
		// reference.
		var b strings.Builder
		b.WriteString("l0: &l0 [0,1,2]\n")
		for lvl := 1; lvl <= depth; lvl++ {
			fmt.Fprintf(&b, "l%d: &l%d [", lvl, lvl)
			for i := 0; i < fanout; i++ {
				if i > 0 {
					b.WriteString(",")
				}
				fmt.Fprintf(&b, "*l%d", lvl-1)
			}
			b.WriteString("]\n")
		}
		fmt.Fprintf(&b, "top: *l%d\n", depth)
		return b.String()
	default:
		return "1\n"
	}
}

func FuzzDashDiagConfigDeepNesting(f *testing.F) {
	f.Add(byte(shapeFlowSeq), uint16(50), uint8(2))
	f.Add(byte(shapeFlowMap), uint16(50), uint8(2))
	f.Add(byte(shapeBlockSeqCompact), uint16(200), uint8(2))
	f.Add(byte(shapeAliasFanout), uint16(8), uint8(4))
	f.Add(byte(shapeAliasFanout), uint16(20), uint8(10))

	f.Fuzz(func(t *testing.T, shapeByte byte, depthSeed uint16, fanoutSeed uint8) {
		shape := nestingShape(shapeByte % byte(nestingShapeCount))

		var depth int
		var fanout int
		switch shape {
		case shapeAliasFanout:
			// Clamp so fanout**depth stays within a deliberately generous
			// but bounded envelope (2e6 logical elements) — enough to
			// distinguish "handles fan-out safely" from "blows up
			// disproportionately" without gratuitously self-DoS-ing the
			// machine running the fuzzer on an unprotected implementation.
			fanout = 2 + int(fanoutSeed%9)     // 2..10
			requested := 1 + int(depthSeed%40) // 1..40
			maxDepth := 1
			total := float64(fanout)
			for total < 2_000_000 {
				maxDepth++
				total *= float64(fanout)
			}
			depth = requested
			if depth > maxDepth {
				depth = maxDepth
			}
			if depth < 1 {
				depth = 1
			}
		default:
			// Bound raw syntactic nesting depth generously — deep enough to
			// find a real recursion-depth crash (default goroutine stacks
			// grow to GBs before Go's runtime gives up), cheap enough that
			// building/writing the text is itself fast.
			depth = 1 + int(depthSeed%20_000)
			fanout = 1
		}

		yamlText := buildNestedYAML(shape, depth, fanout)
		path := writeCandidate(t, []byte(yamlText))
		label := fmt.Sprintf("dashdiag.config.mirrorLoad(nested shape=%d depth=%d fanout=%d)", shape, depth, fanout)

		if shape == shapeAliasFanout {
			// Pair the time bound with a memory-amplification bound: this is
			// exactly the "small input drives disproportionate allocation"
			// shape FuzzAssertBoundedAllocation exists for. Envelope is
			// deliberately generous (64 MiB baseline + 64 KiB per input
			// byte) — inputs here are a few hundred bytes, so the allowed
			// ceiling is on the order of tens of MB; a real billion-laughs
			// blowup would blow past that by orders of magnitude, matching
			// the digitorus/pkcs7 precedent this helper was built from.
			FuzzGuard(t.Fatalf, label, func() {
				FuzzAssertBoundedAllocation(t.Fatalf, label, len(yamlText), 64<<20, 64<<10, func() {
					_, _ = mirrorLoad(path)
				})
			})
			return
		}

		FuzzGuard(t.Fatalf, label, func() {
			_, _ = mirrorLoad(path)
		})
	})
}

// TestPositiveControl_ValidConfigRoundTrips proves the mirror is faithful to
// dashdiag's real semantics before trusting any negative fuzzing result: a
// realistic config with explicit overrides must load with exactly those
// values, and fields left unset must fall back to the same defaults
// config.go declares.
func TestPositiveControl_ValidConfigRoundTrips(t *testing.T) {
	yamlText := `thresholds:
  disk_warn_pct: 70
security:
  ssh_failed_login_warn: 5
services:
  - name: db
    host: 10.0.0.9
    port: 5432
    protocol: tcp
`
	path := writeCandidate(t, []byte(yamlText))
	cfg, err := mirrorLoad(path)
	if err != nil {
		t.Fatalf("mirrorLoad: %v", err)
	}
	if cfg.Thresholds.DiskWarnPct != 70 {
		t.Errorf("DiskWarnPct = %v, want 70 (explicit override)", cfg.Thresholds.DiskWarnPct)
	}
	if cfg.Thresholds.DiskCritPct != defaults.Thresholds.DiskCritPct {
		t.Errorf("DiskCritPct = %v, want default %v (unset field)", cfg.Thresholds.DiskCritPct, defaults.Thresholds.DiskCritPct)
	}
	if len(cfg.Services) != 1 || cfg.Services[0].Name != "db" {
		t.Errorf("Services = %+v, want one service named db", cfg.Services)
	}
}

// TestPositiveControl_MalformedYAMLErrorsNotPanics establishes the harness's
// basic wiring works: syntactically broken YAML must surface as an error
// return, never a panic, through the exact call mirrorLoad makes.
func TestPositiveControl_MalformedYAMLErrorsNotPanics(t *testing.T) {
	path := writeCandidate(t, []byte("thresholds: [1, 2, \n"))
	_, err := mirrorLoad(path)
	if err == nil {
		t.Fatalf("expected an error for malformed YAML, got nil")
	}
}

// TestPositiveControl_NaNRejectedByValidate confirms the specific safety
// property this fuzz target cares about most (a non-finite threshold must
// never reach a caller as "successfully loaded") actually holds in the
// mirror, matching config.go's own ThresholdConfig.validate.
func TestPositiveControl_NaNRejectedByValidate(t *testing.T) {
	path := writeCandidate(t, []byte("thresholds:\n  disk_warn_pct: .nan\n"))
	_, err := mirrorLoad(path)
	if err == nil {
		t.Fatalf("expected .nan threshold to be rejected, got nil error")
	}
}

// TestFuzzGuardSelfCheck is the adversarial self-review of the harness's own
// oracle plumbing (methodology step 3): before trusting a clean fuzz run as
// "no hang found" rather than "our detector doesn't work", confirm FuzzGuard
// actually fires on a function that genuinely exceeds its budget. Uses a
// fake fatalf so this test doesn't itself fail — it asserts the fake WAS
// called.
func TestFuzzGuardSelfCheck(t *testing.T) {
	var fired bool
	var msg string
	fakeFatalf := func(format string, args ...any) {
		fired = true
		msg = fmt.Sprintf(format, args...)
	}
	FuzzGuard(fakeFatalf, "self-check", func() {
		time.Sleep(FuzzGuardTimeout + 500*time.Millisecond)
	})
	if !fired {
		t.Fatalf("FuzzGuard did not fire on a function that slept past its own timeout — the detector itself is broken")
	}
	if !strings.Contains(msg, "self-check") {
		t.Fatalf("FuzzGuard fired but the message %q doesn't name the label", msg)
	}
}
