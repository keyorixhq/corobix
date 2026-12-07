// yaml_tier3_internals_fuzz_test.go — a deeper pass on gopkg.in/yaml.v3 v3.0.1
// (keyorix's exact pinned version, go.mod), building on
// harnesses/libs/yaml_fuzz_test.go (branch libs-yaml-vault-export-fuzz, PR
// #10, commit 583ba333). That prior pass fuzzed parseVault's exact input
// shape (internal/cli/secret/import_parsers.go) via structural generation
// (typed knobs: alias depth, duplicate top-level key, tag override, doc
// count) over 1,072,822 executions and found:
//   - alias-ratio amplification ("billion laughs"): CONFIRMED CLEAN, guard
//     engages at depth 10 via a sequence-of-aliases construction.
//   - tag-based type confusion (incl. two PyYAML-RCE-styled tags):
//     CONFIRMED CLEAN, unresolvable tags fall through to a plain string.
//   - top-level duplicate keys: CONFIRMED CLEAN, yaml.v3's default
//     uniqueKeys=true rejects them rather than picking a winner.
//   - ONE real, documented, non-crash finding: plain yaml.Unmarshal on a
//     `---`-separated multi-document stream only ever sees the FIRST
//     document, while a yaml.NewDecoder loop over the IDENTICAL bytes
//     recovers all of them. No concrete keyorix exploit path was found:
//     parseVault (the one plausible semi-trusted call site among the four
//     named there) calls plain yaml.Unmarshal exactly once per file and
//     never re-parses the same bytes a second way.
//
// This file re-examines that finding (see the verdict below) and then goes
// one level deeper into yaml.v3's own resolve.go/decode.go mechanisms that
// the prior pass's generator did not specifically target: scalar type
// resolution (resolve.go's core-schema table) as consumed by parseVault's
// actual `fmt.Sprintf("%v", fval)` extraction logic, a duplicate key
// introduced via a merge key (`<<:`) rather than written literally, and
// merge-key cost amplification as a code path distinct from a plain alias
// sequence. Every claim below is demonstrated against real yaml.Unmarshal
// calls on this exact pinned version (empirically probed first, then
// encoded as a self-checking assertion), not asserted from reading the
// source alone.
//
// Verdict on the prior "documented, non-crash" finding (multi-document
// smuggling): STAYS NON-CRASH / NOT ESCALATED. Re-examined against every
// current yaml.v3 call site this campaign has named in keyorix
// (parseVault, internal/config/config.go, internal/secrettemplate/
// render.go, internal/k8ssync/config.go) — none of them re-parses the same
// byte slice a second way (a second Unmarshal call, a Decoder loop, or a
// hand-off to a different process/file). The finding remains "true and
// documented" as a library property worth remembering, not "true and
// exploitable" in keyorix today. This pass's own new findings (below) are
// independent of that one and do not change its verdict either way.
//
// Socket safety: every test and fuzz target in this file is pure in-memory
// YAML decoding (yaml.Unmarshal over []byte/string). Zero network sockets.
package libsfuzz

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// tier3GuardTimeout bounds wall-clock per adversarial input in this file.
// Named distinctly from yaml_fuzz_test.go's own guard()/guardTimeout so the
// two files can coexist in the same package (and eventually the same PR)
// without a symbol collision.
const tier3GuardTimeout = 5 * time.Second

// tier3Guard runs fn with a wall-clock deadline, failing via t.Fatalf (so a
// fuzzer records and keeps the reproducer) if fn does not return in time. On
// timeout the goroutine running fn is abandoned — it cannot be cancelled
// mid-call — which is the same documented tradeoff yaml_fuzz_test.go's own
// guard() makes and this campaign's fuzzutil.Guard makes elsewhere.
func tier3Guard(t *testing.T, label string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	select {
	case <-done:
	case <-time.After(tier3GuardTimeout):
		t.Fatalf("%s exceeded %s — possible amplification or hang", label, tier3GuardTimeout)
	}
}

// ===========================================================================
// AREA 1: duplicate map keys — headline new finding.
//
// extractFormat1Value mirrors parseVault's EXACT Format-1 extraction logic
// (internal/cli/secret/import_parsers.go's parseVault, not importable from
// this standalone module — see yaml_fuzz_test.go's own positive control for
// the same constraint): given the decoded "fields" map for one vault-export
// path, return the string parseVault would compute for fields["value"], and
// whether parseVault's own `if val != ""` guard would treat it as present
// (true, i.e. actually imported) or silently skip it (false).
// ===========================================================================

func extractFormat1Value(fields map[string]interface{}) (val string, wouldImport bool) {
	fval := fields["value"]
	val = fmt.Sprintf("%v", fval)
	return val, val != ""
}

// TestYAMLNullValueImportsAsLiteralNilString is this pass's headline finding.
// A blank, `~`, or `null` "value:" field in a parseVault Format-1 block does
// NOT get treated as an absent/empty value the way an operator would expect
// (and the way parseDotenv/parseJSON treat an empty value: both skip it) —
// it decodes to a Go nil, and parseVault's own `fmt.Sprintf("%v", fval)`
// turns that nil into the four-rune string "<nil>", which is NON-empty, so
// parseVault's `if val != ""` guard does not skip it. The secret gets
// imported with the literal value "<nil>", silently, no error, no warning.
// Only an EXPLICIT quoted empty string (`value: ""`) is correctly skipped —
// exactly backwards from what a human skimming the YAML would expect: the
// visually-blank line is the one that plants a bogus secret value.
func TestYAMLNullValueImportsAsLiteralNilString(t *testing.T) {
	cases := []struct {
		name         string
		doc          string
		wantVal      string
		wantWouldImp bool
	}{
		{"blank-value-field", "secret/x:\n  value:\n", "<nil>", true},
		{"tilde-null", "secret/x:\n  value: ~\n", "<nil>", true},
		{"explicit-null-keyword", "secret/x:\n  value: null\n", "<nil>", true},
		{"explicit-empty-string-quoted-correctly-skipped", "secret/x:\n  value: \"\"\n", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var raw map[string]interface{}
			if err := yaml.Unmarshal([]byte(c.doc), &raw); err != nil {
				t.Fatalf("unexpected decode error for %q: %v", c.doc, err)
			}
			fields, ok := raw["secret/x"].(map[string]interface{})
			if !ok {
				t.Fatalf("secret/x did not decode to a map: %#v", raw["secret/x"])
			}
			val, wouldImport := extractFormat1Value(fields)
			if val != c.wantVal {
				t.Fatalf("doc %q: got val=%q, want %q", c.doc, val, c.wantVal)
			}
			if wouldImport != c.wantWouldImp {
				t.Fatalf("doc %q: got wouldImport=%v, want %v", c.doc, wouldImport, c.wantWouldImp)
			}
		})
	}
	t.Logf("%s", "CONFIRMED: a vault-export block whose \"value:\" field is blank, `~`, or `null` "+
		"decodes to Go nil; parseVault's fmt.Sprintf with the %v verb on fval renders that as the "+
		"NON-empty string \"<nil>\", which slips past the `if val != \"\"` skip-check and "+
		"gets imported as a real secret whose value is the literal text \"<nil>\". Only an "+
		"explicit `value: \"\"` is correctly skipped.")
}

// extractFormat2Value mirrors parseVault's Format-2 multi-key extraction loop
// (import_parsers.go:234-238: `val := fmt.Sprintf("%v", fval); if key == "" ||
// val == "" { continue }`) for exactly one (key, fval) pair — the sibling of
// extractFormat1Value's single "value:" field extraction above. Same
// fmt.Sprintf("%v", nil) == "<nil>" defect class, never checked by the prior
// pass (which only examined the Format-1 branch).
func extractFormat2Value(key string, fval interface{}) (val string, wouldImport bool) {
	val = fmt.Sprintf("%v", fval)
	return val, key != "" && val != ""
}

// TestYAMLNullValueImportsAsLiteralNilString_Format2Sibling proves the
// headline finding above is not confined to the single-"value:"-field
// Format-1 branch: parseVault's OTHER extraction path (a block with more
// than one key, each becoming its own "<segment>-<key>" secret) has the
// byte-for-byte identical fmt.Sprintf("%v", fval) pattern and the identical
// gap. A multi-key vault-export block with one field blank/~/null imports
// that field as a secret literally valued "<nil>" exactly like Format 1.
func TestYAMLNullValueImportsAsLiteralNilString_Format2Sibling(t *testing.T) {
	cases := []struct {
		name         string
		doc          string
		wantVal      string
		wantWouldImp bool
	}{
		{"blank-field-in-multikey-block", "secret/x:\n  user: admin\n  password:\n", "<nil>", true},
		{"tilde-null-in-multikey-block", "secret/x:\n  user: admin\n  password: ~\n", "<nil>", true},
		{"explicit-null-keyword-in-multikey-block", "secret/x:\n  user: admin\n  password: null\n", "<nil>", true},
		{"explicit-empty-string-quoted-correctly-skipped", "secret/x:\n  user: admin\n  password: \"\"\n", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var raw map[string]interface{}
			if err := yaml.Unmarshal([]byte(c.doc), &raw); err != nil {
				t.Fatalf("unexpected decode error for %q: %v", c.doc, err)
			}
			fields, ok := raw["secret/x"].(map[string]interface{})
			if !ok {
				t.Fatalf("secret/x did not decode to a map: %#v", raw["secret/x"])
			}
			val, wouldImport := extractFormat2Value("password", fields["password"])
			if val != c.wantVal {
				t.Fatalf("doc %q: got val=%q, want %q", c.doc, val, c.wantVal)
			}
			if wouldImport != c.wantWouldImp {
				t.Fatalf("doc %q: got wouldImport=%v, want %v", c.doc, wouldImport, c.wantWouldImp)
			}
		})
	}
	t.Logf("%s", "CONFIRMED: the Format-2 multi-key extraction loop (import_parsers.go:234-238) "+
		"has the byte-for-byte identical fmt.Sprintf(\"%v\", fval) == \"<nil>\" defect as Format 1 "+
		"(import_parsers.go:222-224) — a blank/~/null field in a multi-key vault-export block is "+
		"imported as \"<segment>-<key>\" with the literal value \"<nil>\", not skipped.")
}

// TestYAMLDuplicateKeyRecursesIntoNestedMappings extends the prior pass's
// top-level-only duplicate-key check: yaml.v3's uniqueKeys=true default is
// NOT limited to the top level of a document — it recurses into every
// nested mapping node, including a Format-2 vault-export path's own field
// map. Confirmed empirically here rather than assumed from decode.go's
// recursive call structure.
func TestYAMLDuplicateKeyRecursesIntoNestedMappings(t *testing.T) {
	doc := "secret/x:\n  password: A\n  password: B\n"
	var raw map[string]interface{}
	err := yaml.Unmarshal([]byte(doc), &raw)
	if err == nil {
		t.Fatalf("expected a duplicate-key error for a NESTED duplicate (fields map inside secret/x), got none; raw=%#v", raw)
	}
	if !strings.Contains(err.Error(), "already defined") {
		t.Fatalf("expected an \"already defined\" duplicate-key error, got: %v", err)
	}
	t.Logf("CONFIRMED: nested duplicate key correctly rejected: %v", err)
}

// TestYAMLMergeKeyBypassesUniqueKeysCheck: a duplicate introduced via a merge
// key (`<<:`) is a completely different — and silent — code path from a
// literal duplicate key. Where a literal duplicate is a hard decode error
// (see above), an overlapping key coming from a merge source is resolved
// with NO error: an explicit key always wins over any merged value, and
// among multiple conflicting merge sources the FIRST-LISTED source wins.
// This is standard YAML merge-key spec behavior (not a yaml.v3 bug) — but it
// means "does this document contain a duplicate key" cannot be answered by
// scanning for literal repetition: a document can silently override a value
// through indirection that a human skimming for `password:` appearing twice
// would never notice, since only one `password:` line may be visible at the
// point of use, with the effective value actually determined by a `<<:`
// several lines away. This directly answers the task's duplicate-key
// question for the merge-key case: YES, a document whose naive/visual
// reading shows one value can resolve to a DIFFERENT value than that
// reading suggests, with no error to flag the ambiguity.
func TestYAMLMergeKeyBypassesUniqueKeysCheck(t *testing.T) {
	t.Run("literal-duplicate-still-errors-even-with-unrelated-merge-present", func(t *testing.T) {
		doc := "base1: &base1\n  shared: from-base\nsecret/x:\n  <<: *base1\n  password: A\n  password: B\n"
		var raw map[string]interface{}
		err := yaml.Unmarshal([]byte(doc), &raw)
		if err == nil {
			t.Fatalf("expected duplicate-key error, got none: raw=%#v", raw)
		}
		t.Logf("CONFIRMED: literal duplicate still errors even in a document that also merges: %v", err)
	})

	t.Run("merge-introduced-overlap-has-no-error-first-source-wins", func(t *testing.T) {
		doc := "" +
			"base1: &base1\n" +
			"  password: base1val\n" +
			"  shared: from-base1\n" +
			"base2: &base2\n" +
			"  password: base2val\n" +
			"  shared: from-base2\n" +
			"secret/x:\n" +
			"  <<: [*base1, *base2]\n" +
			"  username: app_user\n"
		var raw map[string]interface{}
		if err := yaml.Unmarshal([]byte(doc), &raw); err != nil {
			t.Fatalf("unexpected error merging two sources with an overlapping key: %v", err)
		}
		fields, ok := raw["secret/x"].(map[string]interface{})
		if !ok {
			t.Fatalf("secret/x did not decode to a map: %#v", raw["secret/x"])
		}
		if fields["password"] != "base1val" {
			t.Fatalf("expected first-listed merge source to win for the conflicting key, got %#v (spec/implementation change?)", fields["password"])
		}
		if fields["shared"] != "from-base1" {
			t.Fatalf("expected first-listed merge source to win, got %#v", fields["shared"])
		}
		t.Logf("CONFIRMED: two merge sources with an overlapping key merged with NO error; first-listed source (base1) won silently: %#v", fields)
	})

	t.Run("explicit-key-overrides-merge-no-error", func(t *testing.T) {
		doc := "" +
			"base1: &base1\n" +
			"  password: base1val\n" +
			"secret/x:\n" +
			"  <<: *base1\n" +
			"  password: EXPLICIT_WINS\n" +
			"  username: app_user\n"
		var raw map[string]interface{}
		if err := yaml.Unmarshal([]byte(doc), &raw); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		fields, ok := raw["secret/x"].(map[string]interface{})
		if !ok {
			t.Fatalf("secret/x did not decode to a map: %#v", raw["secret/x"])
		}
		if fields["password"] != "EXPLICIT_WINS" {
			t.Fatalf("expected explicit key to override merged value with no error, got %#v", fields["password"])
		}
		t.Logf("CONFIRMED: explicit key silently overrides a conflicting merged key, no error: %#v", fields)
	})
}

// FuzzYAMLMergeDuplicateInteractions fuzzes the interaction between merge
// key width (number of merge sources) and conflict shape (none / literal
// duplicate / merge-sourced conflict with an explicit override), asserting
// the exact invariants demonstrated deterministically above hold across a
// range of merge widths, not just the one width hand-picked for the
// deterministic tests. Typed structural knobs, not raw bytes, per this
// campaign's established generator technique — every generated document is
// syntactically valid YAML by construction.
func FuzzYAMLMergeDuplicateInteractions(f *testing.F) {
	f.Add(2, 0)
	f.Add(2, 1)
	f.Add(2, 2)
	f.Add(6, 2)
	f.Add(0, 1)
	f.Add(0, 2)

	f.Fuzz(func(t *testing.T, rawSourceCount int, rawMode int) {
		sourceCount := ((rawSourceCount % 7) + 7) % 7 // 0..6
		mode := ((rawMode % 3) + 3) % 3               // 0=no-conflict 1=literal-dup 2=merge-conflict+override

		var b strings.Builder
		for i := 0; i < sourceCount; i++ {
			fmt.Fprintf(&b, "base%d: &base%d\n  password: val%d\n  tag%d: t\n", i, i, i, i)
		}
		b.WriteString("secret/x:\n")
		if sourceCount > 0 {
			b.WriteString("  <<: [")
			for i := 0; i < sourceCount; i++ {
				if i > 0 {
					b.WriteString(", ")
				}
				fmt.Fprintf(&b, "*base%d", i)
			}
			b.WriteString("]\n")
		}
		b.WriteString("  username: app_user\n")
		switch {
		case mode == 1:
			// Literal duplicate: MUST error, regardless of any merge present.
			b.WriteString("  username: DUPLICATE\n")
		case mode == 2 && sourceCount > 0:
			// Explicit key re-declares a key that's ALSO present in every merge
			// source ("password") — must NOT error; explicit wins.
			b.WriteString("  password: explicit_override\n")
		}
		data := []byte(b.String())

		var raw map[string]interface{}
		var err error
		tier3Guard(t, "yaml.Unmarshal(merge-dup-fuzz)", func() {
			err = yaml.Unmarshal(data, &raw)
		})

		if err != nil {
			if mode == 1 {
				return // expected: literal duplicate correctly rejected
			}
			t.Fatalf("unexpected decode error (sourceCount=%d mode=%d): %v\ndoc:\n%s", sourceCount, mode, err, data)
		}
		if mode == 1 {
			t.Fatalf("MERGE-DUP: literal duplicate present but yaml.Unmarshal returned no error (sourceCount=%d) — uniqueKeys default may have regressed\ndoc:\n%s", sourceCount, data)
		}
		if sourceCount == 0 {
			return
		}
		fields, ok := raw["secret/x"].(map[string]interface{})
		if !ok {
			t.Fatalf("secret/x did not decode to a map: %#v", raw["secret/x"])
		}
		wantPassword := "val0" // first-listed merge source wins absent an explicit override
		if mode == 2 {
			wantPassword = "explicit_override"
		}
		if fields["password"] != wantPassword {
			t.Fatalf("MERGE-DUP: password=%#v, want %q (sourceCount=%d mode=%d)\ndoc:\n%s", fields["password"], wantPassword, sourceCount, mode, data)
		}
	})
}

// ===========================================================================
// AREA 2: tag-based type coercion / implicit scalar resolution
// (resolve.go's core-schema table), as consumed by parseVault's actual
// `fmt.Sprintf("%v", fval)` extraction logic.
// ===========================================================================

// TestYAMLScalarCoercionSilentlyMutatesUnquotedValues: unquoted scalars that
// look like numbers/hex/octal/binary/underscore-grouped digits resolve to Go
// numeric types per yaml.v3's core-schema resolver, and parseVault's
// fmt.Sprintf("%v", fval) re-stringifies them in DECIMAL — not in the
// original literal form — so the value keyorix actually imports can differ
// from the literal text an operator reads in the source file. This is
// standard, spec-correct YAML typing (not a yaml.v3 bug); the risk is
// specific to a SECRETS-import tool consuming it via %v-stringification with
// no round-trip or quoting check. Every row was verified empirically against
// yaml.v3 v3.0.1 before being encoded here (not assumed from the spec).
func TestYAMLScalarCoercionSilentlyMutatesUnquotedValues(t *testing.T) {
	cases := []struct {
		name    string
		literal string // exact unquoted text as written in the YAML file
		wantVal string // value parseVault would actually store
	}{
		{"plain-decimal-int-unaffected", "123456", "123456"},
		{"plain-alnum-password-unaffected", "hunter2", "hunter2"},
		{"hex-lowercase-prefix", "0x1a2b3c", "1715004"},
		{"hex-uppercase-prefix", "0X1A2B3C", "1715004"},
		{"leading-zero-legacy-octal", "007", "7"},
		{"leading-zero-legacy-octal-2", "0007", "7"},
		{"underscore-grouped-thousands", "1_000", "1000"},
		{"underscore-grouped-millions", "1_000_000", "1000000"},
		{"binary-prefix", "0b101010", "42"},
		{"signed-negative-binary", "-0b101", "-5"},
		{"signed-positive-int-loses-plus", "+123", "123"},
		{"octal-1_2-prefix", "0o17", "15"},
		{"leading-dot-float", ".5", "0.5"},
		{"trailing-zero-float-dropped", "1.50", "1.5"},
		{"scientific-lowercase-e", "1e5", "100000"},
		{"scientific-reformatted", "1.0e+10", "1e+10"},
		{"signed-zero-negative", "-0", "0"},
		{"capitalized-true-case-normalized", "True", "true"},
		{"blank-becomes-nil-string", "", "<nil>"},
		{"tilde-becomes-nil-string", "~", "<nil>"},
		// Directly answers the task's "y/n/on/off boolean-like strings"
		// question: yaml.v3's core-schema bool table (resolve.go) is ONLY
		// true/True/TRUE/false/False/FALSE — the historically-risky YAML
		// 1.1/PyYAML bool set (y/n/yes/no/on/off) is NOT in it. CONFIRMED
		// CLEAN for this specific concern on this pinned version.
		{"y-not-a-bool", "y", "y"},
		{"yes-not-a-bool", "yes", "yes"},
		{"on-not-a-bool", "on", "on"},
		{"off-not-a-bool", "off", "off"},
		{"no-not-a-bool", "no", "no"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := "secret/x:\n  password: " + c.literal + "\n"
			var raw map[string]interface{}
			if err := yaml.Unmarshal([]byte(doc), &raw); err != nil {
				t.Fatalf("unexpected decode error for literal %q: %v", c.literal, err)
			}
			fields, ok := raw["secret/x"].(map[string]interface{})
			if !ok {
				t.Fatalf("secret/x did not decode to a map: %#v", raw["secret/x"])
			}
			got := fmt.Sprintf("%v", fields["password"]) // parseVault's exact logic
			if got != c.wantVal {
				t.Fatalf("literal %q: parseVault would store %q, want %q (yaml.v3 resolution changed?)", c.literal, got, c.wantVal)
			}
			if got != c.literal {
				t.Logf("literal %-16q -> stored %-16q  (DIFFERS — silent value mutation on import)", c.literal, got)
			} else {
				t.Logf("literal %-16q -> stored %-16q  (unchanged)", c.literal, got)
			}
		})
	}
}

// TestYAMLIntUintFloatEscalationBoundary documents the exact int64 ->
// uint64 -> float64 escalation ladder in resolve.go, confirmed empirically
// at each boundary, so a future dependency bump changing it doesn't go
// unnoticed. Not independently exploitable against parseVault (a legitimate
// secret value is never expected to be a 20-digit unsigned decimal), but it
// documents where numeric PRECISION, not just formatting, is lost: beyond
// uint64 range yaml.v3 falls through to float64, which drops digits.
func TestYAMLIntUintFloatEscalationBoundary(t *testing.T) {
	cases := []struct {
		name    string
		literal string
		wantVal string
	}{
		{"max-int64-stays-exact", "9223372036854775807", "9223372036854775807"},
		{"max-int64-plus-1-escalates-to-uint64-exact", "9223372036854775808", "9223372036854775808"},
		{"max-uint64-stays-exact", "18446744073709551615", "18446744073709551615"},
		{"max-uint64-plus-1-escalates-to-float-LOSSY", "18446744073709551616", "1.8446744073709552e+19"},
		{"far-beyond-uint64-float-lossy", "99999999999999999999999999999", "1e+29"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := "v: " + c.literal + "\n"
			var m map[string]interface{}
			if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			got := fmt.Sprintf("%v", m["v"])
			if got != c.wantVal {
				t.Fatalf("literal %q -> got %q, want %q (int/uint/float escalation ladder changed?)", c.literal, got, c.wantVal)
			}
		})
	}
}

// coercionStyle enumerates the numeric literal shapes fuzzed below.
type coercionStyle int

const (
	styleHex coercionStyle = iota
	styleOctalLegacy
	styleOctal1_2
	styleBinary
	styleUnderscoreGrouped
	styleDecimalPlain
	numCoercionStyles
)

// buildCoercionLiteral renders magnitude (masked well under 1<<61, so every
// style's formatted form fits an int64 unambiguously) as an unquoted YAML
// scalar in the given style, and returns the DECIMAL text yaml.v3 is
// expected to store for it (magnitude's plain decimal form, optionally
// negated) — derived directly from resolve.go's own documented algorithm
// (strip underscores, strconv.ParseInt(plain, 0, 64) which recognizes
// 0x/0o/0b/legacy-leading-zero prefixes), not hardcoded per input.
func buildCoercionLiteral(style coercionStyle, magnitude uint64, negative bool) (literal, expected string) {
	magnitude &= (1 << 61) - 1
	sign := ""
	if negative && magnitude != 0 {
		sign = "-"
	}
	expected = sign + strconv.FormatUint(magnitude, 10)
	switch style {
	case styleHex:
		literal = sign + "0x" + strconv.FormatUint(magnitude, 16)
	case styleOctalLegacy:
		literal = sign + "0" + strconv.FormatUint(magnitude, 8)
	case styleOctal1_2:
		literal = sign + "0o" + strconv.FormatUint(magnitude, 8)
	case styleBinary:
		literal = sign + "0b" + strconv.FormatUint(magnitude, 2)
	case styleUnderscoreGrouped:
		plain := strconv.FormatUint(magnitude, 10)
		var grouped strings.Builder
		for i, r := range plain {
			if i > 0 && (len(plain)-i)%3 == 0 {
				grouped.WriteByte('_')
			}
			grouped.WriteRune(r)
		}
		literal = sign + grouped.String()
	default: // styleDecimalPlain
		literal = expected
	}
	return literal, expected
}

// FuzzYAMLScalarCoercionRule fuzzes the scalar-coercion RULE (not a fixed
// table) across a wide range of magnitudes and styles: it derives the
// expected stored decimal text directly from resolve.go's own documented
// algorithm, then asserts yaml.v3's actual decoded+re-stringified value
// (exactly as parseVault would produce it) matches. A genuine self-checking
// invariant that would catch a resolve.go regression across many
// magnitudes, not just the fixed cases in
// TestYAMLScalarCoercionSilentlyMutatesUnquotedValues above.
func FuzzYAMLScalarCoercionRule(f *testing.F) {
	f.Add(0, uint64(0), false)
	f.Add(0, uint64(0x1a2b3c), false)
	f.Add(1, uint64(7), false)
	f.Add(2, uint64(15), false)
	f.Add(3, uint64(42), false)
	f.Add(4, uint64(1000000), false)
	f.Add(3, uint64(5), true)
	f.Add(5, uint64(123456), false)

	f.Fuzz(func(t *testing.T, styleSel int, magnitude uint64, negative bool) {
		style := coercionStyle(((styleSel % int(numCoercionStyles)) + int(numCoercionStyles)) % int(numCoercionStyles))
		literal, expected := buildCoercionLiteral(style, magnitude, negative)

		doc := "secret/x:\n  password: " + literal + "\n"
		var raw map[string]interface{}
		var err error
		tier3Guard(t, "yaml.Unmarshal(coercion-fuzz)", func() {
			err = yaml.Unmarshal([]byte(doc), &raw)
		})
		if err != nil {
			t.Fatalf("unexpected decode error for literal %q (style=%d magnitude=%d negative=%v): %v", literal, style, magnitude, negative, err)
		}
		fields, ok := raw["secret/x"].(map[string]interface{})
		if !ok {
			t.Fatalf("secret/x did not decode to a map for literal %q: %#v", literal, raw["secret/x"])
		}
		got := fmt.Sprintf("%v", fields["password"])
		if got != expected {
			t.Fatalf("SCALAR-COERCION-RULE: literal %q (style=%d) -> parseVault would store %q, expected %q derived from resolve.go's documented algorithm — yaml.v3 resolution changed?", literal, style, got, expected)
		}
	})
}

// ===========================================================================
// AREA 3: alias/anchor expansion cost ("billion laughs"), specifically via
// the MERGE-KEY code path.
//
// The prior pass's TestYAMLBillionLaughsMeasured exercised yaml.v3's
// alias-ratio guard (decode.go) via a SEQUENCE-of-aliases construction
// ([*prev, *prev]). Merge keys reach the guard through a DIFFERENT code
// path — decode.go's merge() walks a SequenceNode of aliased mappings and
// calls d.unmarshal() on each, which increments the same aliasCount/
// aliasDepth counters the guard watches, but this had never been exercised
// specifically via `<<:` before. A resource-exhaustion property is not
// naturally a crash-oracle fuzz target, so this is a bounded, measured
// deterministic stress test (per this campaign's own convention), not a
// fuzz target.
// ===========================================================================

func TestYAMLMergeKeyAliasAmplificationMeasured(t *testing.T) {
	for _, depth := range []int{5, 10, 12, 15, 18, 20, 22} {
		depth := depth
		t.Run(fmt.Sprintf("depth=%d", depth), func(t *testing.T) {
			var b strings.Builder
			b.WriteString("m0: &m0\n  f0: leaf\n")
			for i := 1; i <= depth; i++ {
				fmt.Fprintf(&b, "m%d: &m%d\n  <<: [*m%d, *m%d]\n  f%d: leaf\n", i, i, i-1, i-1, i)
			}
			fmt.Fprintf(&b, "root:\n  <<: *m%d\n", depth)
			data := []byte(b.String())

			var m0, m1 runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&m0)
			start := time.Now()
			var v interface{}
			var err error
			tier3Guard(t, fmt.Sprintf("merge-amplification depth=%d", depth), func() {
				err = yaml.Unmarshal(data, &v)
			})
			elapsed := time.Since(start)
			runtime.ReadMemStats(&m1)
			alloc := m1.TotalAlloc - m0.TotalAlloc

			t.Logf("depth=%d inputBytes=%d elapsed=%s totalAllocBytes=%d err=%v", depth, len(data), elapsed, alloc, err)

			// Bounded-work invariant: regardless of whether yaml.v3 rejected the
			// document (expected once the guard engages: "document contains
			// excessive aliasing") or accepted it, allocation for an input this
			// small must never approach what an actual 2^depth expansion would
			// require. 4 MiB is a generous ceiling — depth=22 unguarded would be
			// on the order of gigabytes.
			const ceiling = 4 << 20
			if alloc > ceiling {
				t.Fatalf("MERGE-AMPLIFICATION: depth=%d allocated %d bytes (ceiling %d) — alias-ratio guard regression via the merge-key path", depth, alloc, ceiling)
			}
		})
	}
}
