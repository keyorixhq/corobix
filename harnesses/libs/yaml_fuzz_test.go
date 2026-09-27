// yaml_fuzz_test.go — first fuzz target for gopkg.in/yaml.v3 (pinned v3.0.1 in
// keyorix's own go.mod). Real keyorix call sites that Unmarshal semi-trusted
// bytes: internal/cli/secret/import_parsers.go's parseVault (a user-supplied
// "vault export" YAML file handed to `keyorix secret import --format vault`),
// internal/config/config.go, internal/secrettemplate/render.go,
// internal/k8ssync/config.go. parseVault is the most plausible
// externally-influenced input (an operator importing a file they didn't
// necessarily author themselves), so the generator below targets its exact
// shape: a top-level map[string]interface{} whose values are themselves
// map[string]interface{} ("path/like/key" -> {field: value, ...}).
//
// Structural generator technique: rather than hoping random mutation ever
// produces well-formed YAML (it essentially never does — see the campaign's
// pkcs7/timestamp/WebAuthn/JWT/SAML notes), buildVaultYAML constructs a
// genuinely valid document by string-templating YAML's own anchor/alias/tag/
// multi-document syntax directly. This is the "decompose/remarshal" flavor of
// generator (no yaml.v3 API constructs anchors/aliases for us — encode.go
// never re-introduces them on Marshal — so hand-built flow-YAML text is the
// only way to reach that code deterministically). The FUZZED surface is not
// raw bytes but four typed structural knobs: alias-chain depth (amplification
// vector), whether to inject a duplicate top-level key, which explicit YAML
// tag to prefix a leaf value with (type-confusion probe), and how many
// `---`-separated documents to emit (stream-smuggling probe). Every knob is
// clamped so the generator can only ever emit syntactically valid YAML — this
// is deliberate: the point is to reach yaml.v3's semantic logic (decode.go's
// alias-ratio guard, resolve.go's tag table, mapping()'s uniqueKeys check),
// not to re-discover the scanner/parser's own already-extensive grammar fuzz
// coverage upstream.
package libsfuzz

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// guardTimeout bounds wall-clock per fuzz input. yaml.v3 itself has an
// alias-ratio guard (decode.go) and a max-nesting-depth guard (scannerc.go,
// 10000) that are expected to make this timeout unreachable in practice for
// this pinned version — the guard exists to catch a REGRESSION (a future
// yaml.v3 bump silently weakening or removing one of those checks), mirroring
// this campaign's fuzzutil.Guard shape (internal/fuzzutil/guard.go) which
// can't be imported here directly: this harness lives in its own go.mod
// (module keyorix-libs-fuzz) and Go forbids importing another module's
// "internal/..." package from outside its own module tree.
const guardTimeout = 3 * time.Second

// guard runs fn with a wall-clock deadline, failing the fuzz input via t.Fatalf
// (so the fuzzer records and keeps the reproducer) if fn does not return in
// time. On timeout the goroutine running fn is abandoned (it cannot be
// cancelled mid-call); that mirrors fuzzutil.Guard's own documented tradeoff.
func guard(t *testing.T, label string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	select {
	case <-done:
	case <-time.After(guardTimeout):
		t.Fatalf("%s exceeded %s — possible amplification or hang", label, guardTimeout)
	}
}

// candidateTags is the fixed, finite set of explicit YAML tags the fuzzer
// picks from for the tag-override knob. It deliberately includes yaml.v3's
// own core-schema tags (!!str, !!int, !!float, !!bool, !!binary, !!timestamp,
// !!null) to probe ordinary type coercion, PLUS two tags styled after
// PyYAML's arbitrary-object-instantiation vector (!!python/object:os.system,
// !!python/name:subprocess.check_output) to confirm yaml.v3 treats an unknown
// tag as inert (resolve.go's resolvableTag() rejects anything not in its
// fixed table, returning the tag+string verbatim rather than instantiating
// anything) rather than as a constructor directive the way some other
// language's YAML library would.
var candidateTags = []string{
	"",
	"!!str",
	"!!int",
	"!!float",
	"!!bool",
	"!!binary",
	"!!timestamp",
	"!!null",
	"!!python/object:os.system",
	"!!python/name:subprocess.check_output",
	"!!custom/unknown-exploit-tag",
}

// buildVaultYAML constructs a syntactically valid "vault export" YAML
// document matching parseVault's expected shape (internal/cli/secret/
// import_parsers.go): a top-level map from "path/like/key" to a nested map of
// fields. Four typed, bounded knobs control structural mutation:
//
//   - aliasDepth (0..12): builds a chain of anchors a0..aliasDepth, each
//     referencing the PREVIOUS level TWICE (a classic doubling "billion
//     laughs" shape — depth 12 is 2^12=4096x expansion at the leaf, small
//     enough to stay within Go's own allocator limits if yaml.v3's guard were
//     absent, but the shape that WOULD be a problem at higher depth). The
//     final alias chain is attached as the value of one vault-export field so
//     it flows through the same Unmarshal path parseVault uses.
//   - dupTopKey: when true, emits the same top-level path key twice with
//     different nested field values, to probe yaml.v3's own duplicate-key
//     policy (default: reject, decode.go's uniqueKeys) — the boundary a
//     caller of parseVault might silently assume "last wins" against.
//   - tagIdx: selects (by index, wrapped) one of candidateTags to prefix a
//     leaf scalar with, probing type-coercion / type-confusion.
//   - docCount (1..4): emits that many `---`-separated documents; parseVault
//     uses plain yaml.Unmarshal, which (per yaml.go's unmarshal()) parses only
//     ONE node via a single p.parse() call — extra documents are silently
//     never seen by that call. This probes the "second document smuggled past
//     a caller who only reads the first" class.
func buildVaultYAML(aliasDepth int, dupTopKey bool, tagIdx int, docCount int) []byte {
	if aliasDepth < 0 {
		aliasDepth = 0
	}
	if aliasDepth > 12 {
		aliasDepth = 12
	}
	if docCount < 1 {
		docCount = 1
	}
	if docCount > 4 {
		docCount = 4
	}
	tag := candidateTags[((tagIdx%len(candidateTags))+len(candidateTags))%len(candidateTags)]

	var doc strings.Builder

	// Anchor/alias chain (only emitted when aliasDepth > 0): a0 is a leaf
	// scalar carrying the chosen tag; each subsequent level aliases the
	// previous level twice, doubling the effective reference count.
	aliasRef := ""
	if aliasDepth > 0 {
		if tag != "" {
			fmt.Fprintf(&doc, "chain0: &chain0 %s \"leaf-value\"\n", tag)
		} else {
			doc.WriteString("chain0: &chain0 \"leaf-value\"\n")
		}
		for i := 1; i <= aliasDepth; i++ {
			fmt.Fprintf(&doc, "chain%d: &chain%d [*chain%d, *chain%d]\n", i, i, i-1, i-1)
		}
		aliasRef = fmt.Sprintf("*chain%d", aliasDepth)
	}

	// Realistic vault-export body: one "single value" path and one
	// "multi-field" path, matching parseVault's Format 1 / Format 2.
	doc.WriteString("secret/production/database-password:\n")
	doc.WriteString("  value: supersecret123\n")
	doc.WriteString("secret/production/database:\n")
	doc.WriteString("  username: app_user\n")
	if aliasRef != "" {
		fmt.Fprintf(&doc, "  password: %s\n", aliasRef)
	} else if tag != "" {
		fmt.Fprintf(&doc, "  password: %s \"leaf-value\"\n", tag)
	} else {
		doc.WriteString("  password: hunter2\n")
	}

	if dupTopKey {
		// Same top-level key repeated with a different nested value — yaml.v3
		// defaults to rejecting this (decode.go's uniqueKeys), unlike yaml.v2's
		// last-wins.
		doc.WriteString("secret/production/database-password:\n")
		doc.WriteString("  value: DIFFERENT_VALUE_SHOULD_CONFLICT\n")
	}

	out := doc.String()
	if docCount > 1 {
		var multi strings.Builder
		for i := 0; i < docCount; i++ {
			if i > 0 {
				multi.WriteString("---\n")
			}
			if i == 0 {
				multi.WriteString(out)
			} else {
				fmt.Fprintf(&multi, "secret/decoy-doc-%d:\n  value: decoy\n", i)
			}
		}
		return []byte(multi.String())
	}
	return []byte(out)
}

// TestYAMLGeneratorPositiveControl is the positive control required before
// trusting buildVaultYAML's output as a fuzz seed: with every knob at its
// most conservative setting (no aliasing, no duplicate key, no tag override,
// a single document) the generator must produce a document that (a) parses
// without error and (b) decodes into the exact shape parseVault expects,
// with the exact values parseVault's own logic would extract. This is
// verified against parseVault's actual extraction logic, inlined here (the
// real function lives in keyorix's main module and is not importable from
// this standalone module).
func TestYAMLGeneratorPositiveControl(t *testing.T) {
	data := buildVaultYAML(0, false, 0, 1)
	t.Logf("generated document (%d bytes):\n%s", len(data), data)

	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatalf("positive control: expected valid YAML, got error: %v", err)
	}
	if len(raw) != 2 {
		t.Fatalf("positive control: expected 2 top-level keys, got %d: %#v", len(raw), raw)
	}
	pw, ok := raw["secret/production/database-password"].(map[string]interface{})
	if !ok {
		t.Fatalf("positive control: secret/production/database-password did not decode to a map: %#v", raw["secret/production/database-password"])
	}
	if pw["value"] != "supersecret123" {
		t.Fatalf("positive control: expected value=supersecret123, got %#v", pw["value"])
	}
	db, ok := raw["secret/production/database"].(map[string]interface{})
	if !ok {
		t.Fatalf("positive control: secret/production/database did not decode to a map: %#v", raw["secret/production/database"])
	}
	if db["username"] != "app_user" || db["password"] != "hunter2" {
		t.Fatalf("positive control: unexpected database fields: %#v", db)
	}
	t.Logf("positive control PASSED: generator output round-trips exactly as parseVault expects")
}

// FuzzYAMLVaultExport is the structured fuzz target. Parameters are typed
// structural knobs (not raw bytes) so every generated input reaches yaml.v3's
// semantic decoding logic instead of dying at the grammar stage. Two classes
// of self-checking invariant are asserted, not just "doesn't panic":
//
//  1. Bounded work: Unmarshal on a generated document (bounded to a few KB by
//     construction) must not take disproportionate wall time or allocate
//     disproportionate memory — the amplification-regression shape used
//     elsewhere in this campaign for the pkcs7 CVE-2026-45447 class
//     (internal/core/digitorus_boundedwork_fuzz_test.go). Since aliasDepth
//     tops out at 12 (2^12 = 4096x), a correct implementation of yaml.v3's
//     existing alias-ratio guard should keep this comfortably bounded; if a
//     future dependency bump regresses that guard, this target is what would
//     catch it.
//  2. Duplicate-key policy: whenever the generator injected a duplicate
//     top-level key, Unmarshal into a map MUST return an error (yaml.v3's
//     documented default, decode.go's uniqueKeys=true) — never silently
//     produce a "last wins" or "first wins" map missing an error. If yaml.v3
//     ever changed this default, a caller like parseVault that never checks
//     for it would start silently accepting conflicting secret imports.
func FuzzYAMLVaultExport(f *testing.F) {
	f.Add(0, false, 0, 1)
	f.Add(3, false, 0, 1)
	f.Add(12, false, 0, 1)
	f.Add(0, true, 0, 1)
	f.Add(0, false, 8, 1) // !!python/object:os.system probe
	f.Add(0, false, 9, 1) // !!python/name:subprocess.check_output probe
	f.Add(0, false, 0, 4) // 4-document stream

	f.Fuzz(func(t *testing.T, aliasDepth int, dupTopKey bool, tagIdx int, docCount int) {
		data := buildVaultYAML(aliasDepth, dupTopKey, tagIdx, docCount)

		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)

		var raw map[string]interface{}
		var err error
		guard(t, "yaml.Unmarshal(vault-export)", func() {
			err = yaml.Unmarshal(data, &raw)
		})

		runtime.ReadMemStats(&m1)
		alloc := m1.TotalAlloc - m0.TotalAlloc
		// Generous envelope: 8 MiB + 4 KiB per input byte. A ~200-byte
		// generated document legitimately allocating tens of KB is nowhere
		// close to this; the disclosed pkcs7 amplification (CVE-2026-45447)
		// turned ~130 bytes into ~1.8 GB — three-plus orders of magnitude
		// past this floor.
		limit := uint64(8<<20) + uint64(4096)*uint64(len(data))
		if alloc > limit {
			t.Fatalf("BOUNDED-WORK: yaml.Unmarshal allocated %d bytes for a %d-byte input (limit %d) — amplification regression (aliasDepth=%d)",
				alloc, len(data), limit, aliasDepth)
		}

		// Type-confusion invariant: whatever Unmarshal produced, every
		// decoded value reachable in a well-formed vault-export map must be
		// one of the handful of concrete Go types yaml.v3's core schema can
		// ever produce (resolve.go's fixed tag table) — never anything
		// exotic. This documents/enforces "no arbitrary type instantiation."
		if err == nil {
			for k, v := range raw {
				assertCoreSchemaType(t, k, v, 0)
			}
		}

		// Duplicate-key invariant: if we deliberately injected a duplicate
		// top-level key, yaml.v3 must have rejected it, not silently picked
		// a winner.
		if dupTopKey && err == nil {
			t.Fatalf("DUPLICATE-KEY: generator injected a duplicate top-level key but yaml.Unmarshal returned no error (raw=%#v) — yaml.v3's uniqueKeys default may have regressed", raw)
		}
	})
}

// assertCoreSchemaType recursively checks that a decoded value is one of the
// types yaml.v3's core schema (resolve.go) can produce when decoding into
// interface{}: string, bool, int, int64, uint64, float64, nil, time.Time,
// []byte (!!binary), or nested map[string]interface{}/[]interface{} built
// from the same set. depth is capped defensively (the generator's own
// aliasDepth is already capped at 12, so this should never actually recurse
// deep) purely so a future generator change can't turn this checker itself
// into an unbounded-recursion hazard.
func assertCoreSchemaType(t *testing.T, path string, v interface{}, depth int) {
	t.Helper()
	if depth > 64 {
		t.Fatalf("TYPE-CONFUSION: %s recursed past depth 64 while type-checking a decoded value — refusing to continue", path)
	}
	switch vv := v.(type) {
	case nil, string, bool, int, int64, uint64, float64, []byte:
		return
	case map[string]interface{}:
		for k, sub := range vv {
			assertCoreSchemaType(t, path+"."+k, sub, depth+1)
		}
	case []interface{}:
		for i, sub := range vv {
			assertCoreSchemaType(t, fmt.Sprintf("%s[%d]", path, i), sub, depth+1)
		}
	default:
		// time.Time is a concrete struct, not covered by the switch's
		// interface-comparable cases above; check it explicitly rather than
		// importing "time" into the switch (avoids an unused-type footgun if
		// the case list above is ever reordered).
		if _, ok := v.(interface{ UnixNano() int64 }); ok {
			return
		}
		t.Fatalf("TYPE-CONFUSION: %s decoded to unexpected Go type %T (value %#v) — yaml.v3 should only ever produce its fixed core-schema types", path, v, v)
	}
}

// TestYAMLBillionLaughsMeasured constructs a deliberately adversarial
// "billion laughs"-style YAML document — a chain of anchors where each level
// aliases the previous level TWICE, giving 2^depth expansion at the final
// leaf — and reports ACTUAL measured wall-clock time and heap allocation for
// several depths, including depths well beyond what buildVaultYAML's fuzz
// target ever generates (fuzz caps at 12; this test goes to 20 to
// characterize where yaml.v3's alias-ratio guard actually engages).
func TestYAMLBillionLaughsMeasured(t *testing.T) {
	for _, depth := range []int{5, 10, 12, 15, 18, 20} {
		depth := depth
		t.Run(fmt.Sprintf("depth=%d", depth), func(t *testing.T) {
			var b strings.Builder
			b.WriteString("a0: &a0 [\"lol\"]\n")
			for i := 1; i <= depth; i++ {
				fmt.Fprintf(&b, "a%d: &a%d [*a%d, *a%d]\n", i, i, i-1, i-1)
			}
			b.WriteString("root: *a" + fmt.Sprint(depth) + "\n")
			data := []byte(b.String())

			var m0, m1 runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&m0)
			start := time.Now()
			var v interface{}
			err := yaml.Unmarshal(data, &v)
			elapsed := time.Since(start)
			runtime.ReadMemStats(&m1)

			t.Logf("depth=%d inputBytes=%d elapsed=%s totalAllocBytes=%d heapAllocBytes=%d err=%v",
				depth, len(data), elapsed, m1.TotalAlloc-m0.TotalAlloc, m1.HeapAlloc, err)
		})
	}
}

// TestYAMLMultiDocumentSmuggling is a demonstration (not a self-checking
// invariant, since this is documented, intentional yaml.v3 behavior rather
// than a bug) that plain yaml.Unmarshal only ever sees the FIRST document in
// a `---`-separated multi-document stream — confirmed empirically here, not
// just by reading yaml.go's unmarshal() (a single p.parse() call). This is
// the "document smuggling" class: a caller who validates or logs a decoded
// value from Unmarshal, then separately re-reads or forwards the same raw
// bytes to something else (a second yaml.NewDecoder loop, a different
// process, a file written back to disk), can have that something-else act on
// a SECOND document the first caller never saw or validated. This is a real,
// demonstrated library behavior; it is NOT demonstrated as an exploitable bug
// in keyorix specifically — parseVault (internal/cli/secret/
// import_parsers.go) only ever calls plain yaml.Unmarshal once on the whole
// file and never re-parses the same bytes a second way, so no concrete
// smuggling path was found in the four keyorix call sites named in scope.
// Flagging it here as a documented library property worth remembering if a
// future call site ever pairs a validation step with a separate re-read.
func TestYAMLMultiDocumentSmuggling(t *testing.T) {
	data := []byte("secret/safe:\n  value: this-is-what-Unmarshal-returns\n---\nsecret/hidden-second-doc:\n  value: this-document-is-silently-dropped-by-Unmarshal\n")

	var viaUnmarshal map[string]interface{}
	if err := yaml.Unmarshal(data, &viaUnmarshal); err != nil {
		t.Fatalf("unexpected error from first-document Unmarshal: %v", err)
	}
	t.Logf("plain yaml.Unmarshal on a 2-document stream returned: %#v", viaUnmarshal)

	if _, sawHidden := viaUnmarshal["secret/hidden-second-doc"]; sawHidden {
		t.Fatalf("expected yaml.Unmarshal to see ONLY the first document; it saw the second one too — smuggling premise is now false, re-verify this finding")
	}
	if _, sawSafe := viaUnmarshal["secret/safe"]; !sawSafe {
		t.Fatalf("expected yaml.Unmarshal to see the first document's key")
	}

	// Demonstrate that the second document genuinely exists in the stream
	// and is reachable — just not through a single plain Unmarshal call — by
	// decoding again with a Decoder loop, which yaml.v3 explicitly supports
	// for multi-document streams (see yaml.go's Decoder.Decode doc comment).
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	var docs []map[string]interface{}
	for {
		var doc map[string]interface{}
		if err := dec.Decode(&doc); err != nil {
			break
		}
		docs = append(docs, doc)
	}
	t.Logf("yaml.NewDecoder loop over the SAME bytes recovered %d documents: %#v", len(docs), docs)
	if len(docs) != 2 {
		t.Fatalf("expected 2 documents via the Decoder loop, got %d", len(docs))
	}
	if _, ok := docs[1]["secret/hidden-second-doc"]; !ok {
		t.Fatalf("expected the second document (invisible to plain Unmarshal) to be recoverable via Decoder: %#v", docs[1])
	}
	t.Logf("CONFIRMED: yaml.Unmarshal saw only document 1; a Decoder loop over the identical bytes recovers document 2 as well — same input, different visible content depending on which yaml.v3 API a given code path uses")
}
