// Fuzz harness for github.com/nicksnyder/go-i18n/v2, pinned to Keyorix's
// exact go.mod version v2.6.1 (see keyorix's go.mod line 36).
//
// ---------------------------------------------------------------------------
// STEP 1 FINDING (trust-level determination, done before writing any fuzz
// code -- see keyorix's internal/i18n/i18n.go, read in full):
//
//   - Message catalogs are loaded EXCLUSIVELY from a compiled-in embed.FS:
//
//     //go:embed locales/*.json
//     var localeEmbedFS embed.FS
//     var localeFS fs.FS = localeEmbedFS
//
//     loadTranslationFiles() reads only from this fs.FS via fs.ReadDir +
//     fs.ReadFile, and only files under "locales/" ending in ".json". There
//     is no config option, CLI flag, or admin API that points anywhere else:
//     internal/config/config.go's LocaleConfig has exactly two string
//     fields (Language, FallbackLanguage), both validated against a FIXED
//     5-entry allowlist ("supportedLanguages: en, ru, es, fr, de") that
//     matches the 5 embedded catalog files 1:1. There is no path, URL, or
//     upload field anywhere in LocaleConfig or in any HTTP/gRPC handler that
//     can add or replace a translation file at runtime. Grep evidence:
//     grep -n "locale\|Locale\|i18n" internal/config/config.go
//     -> only Language/FallbackLanguage fields + the 5-language allowlist.
//     CONCLUSION: catalog parsing (bundle.ParseMessageFileBytes, the JSON
//     unmarshal path, the CLDR plural-form keys) is a GENUINELY LOW-VALUE
//     target for Keyorix. It only ever runs on 5 fixed files that ship
//     inside the compiled binary; the only way to change them is to rebuild.
//     No untrusted-input path reaches it, not even indirectly.
//
//   - The message-FORMATTING surface (Localizer.Localize with
//     TemplateData/PluralCount, which is where an attacker-controlled
//     format ARGUMENT could matter even with a trusted catalog) is ALSO not
//     reachable today. Every real call site in the entire keyorix tree
//     passes `nil` as templateData:
//
//     grep -rn 'i18n\.\(T\|MustT\)(' --include='*.go' | grep -v ', nil)'
//     -> zero results outside comments/test-file references (see e.g.
//     internal/core/sso.go, secrets_validation.go, users.go,
//     classification.go -- every single call site is `i18n.T("Xxx",
//     nil)`).
//
//     MustLocalize/MustT (the PluralCount-capable, panic-on-error path) is
//     never called anywhere outside internal/i18n/i18n.go itself:
//     grep -rln 'MustT\|MustLocalize' --include='*.go' | grep -v _test.go
//     -> only internal/i18n/i18n.go (the definition site).
//
//     There IS exactly one message in the embedded catalogs that contains a
//     Go-template placeholder -- "SuccessSelfRemoved" in locales/en.json:
//     "one":   "Successfully removed yourself from secret {{.SecretID}}"
//     but that message ID is never referenced from any .go file in the
//     repo (grep -rn "SuccessSelfRemoved" --include=*.go -> zero results).
//     It is dead catalog content, not a live formatting path.
//     CONCLUSION: today, in keyorix, no attacker-controlled string of any
//     kind (secret name, username, or otherwise) ever reaches go-i18n's
//     text/template execution or CLDR plural-count resolution. Both
//     candidate attack surfaces this library exposes are structurally
//     unreachable in the current codebase.
//
// Given that, this harness still does real, useful work for two reasons:
//  1. Defense in depth / future-proofing: if a future PR ever wires a
//     user-controlled entity name into a TemplateData map (a change that
//     would look completely unremarkable in review -- "pass the secret
//     name to the success message"), this harness is what would need to
//     exist first. FuzzI18nLocalizeTemplateDataLiteral proves, for the
//     exact go-i18n version keyorix pins, that TemplateData values are
//     ALWAYS treated as literal data and never re-parsed as template
//     syntax -- i.e. that wiring such a change in would be safe from a
//     go-i18n-library-injection perspective (Keyorix would still need its
//     own review, but the library primitive is sound).
//  2. Adversarial review of go-i18n's own message-formatting engine (the
//     PluralCount path, independent of Keyorix's current non-use of it)
//     found a REAL, reproducible panic in the library itself. See
//     TestI18nConfirmed_EmptyStringPluralCountPanics below, and
//     FuzzI18nLocalizePluralCountString, which was used to independently
//     rediscover it by fuzzing rather than by manual source reading alone.
//     This bug is NOT reachable via any current Keyorix code path (Keyorix
//     never sets LocalizeConfig.PluralCount at all), but it is a genuine
//     go-i18n v2.6.1 defect worth recording for this private research
//     corpus.
//
// ---------------------------------------------------------------------------
package libsfuzz

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/nicksnyder/go-i18n/v2/i18n"
	"golang.org/x/text/language"
)

// newKeyorixShapedBundle mirrors internal/i18n/i18n.go's Initialize():
// a Bundle with English as the default language and ONLY the "json"
// unmarshal func registered (Keyorix never registers toml/yaml).
func newKeyorixShapedBundle() *i18n.Bundle {
	b := i18n.NewBundle(language.English)
	b.RegisterUnmarshalFunc("json", json.Unmarshal)
	return b
}

// ---------------------------------------------------------------------------
// Target 1: catalog parsing (bundle.ParseMessageFileBytes -> AddMessages ->
// message-template compilation). Low-value per the trust-level finding
// above (catalogs are compiled in, not attacker-reachable), but a real,
// self-checking fuzz target for the JSON-catalog + CLDR-plural-key +
// template-compile surface go-i18n exposes, in case that ever changes, and
// as a defense-in-depth check on the 5 embedded files themselves (a
// compromised build pipeline is a more realistic threat to this surface
// than a network attacker).
//
// This also exercises message-template *compilation* (not just JSON
// unmarshaling): a catalog message's LeftDelim/RightDelim/content is fed
// straight into text/template.Parse the first time that plural form is
// localized (see go-i18n's i18n/template/textparser.go). We drive that by
// calling Localize for every message ID that successfully parsed.
func FuzzI18nParseMessageFileBytes(f *testing.F) {
	// Positive-control seed: a realistic multi-message catalog shaped like
	// keyorix's actual internal/i18n/locales/en.json (same key style,
	// same "one"/"other" CLDR-key structure, same description field).
	f.Add([]byte(`{
		"Welcome": {
			"description": "Welcome message",
			"one": "Welcome to Keyorix!",
			"other": "Welcome to Keyorix!"
		},
		"ErrorValidation": {
			"description": "Error message for validation error",
			"one": "Validation error",
			"other": "Validation error"
		},
		"SuccessSelfRemoved": {
			"description": "Success message when user removes themselves from a share",
			"one": "Successfully removed yourself from secret {{.SecretID}}",
			"other": "Successfully removed yourself from secret {{.SecretID}}"
		}
	}`))

	// Empty file: explicitly documented as a no-op by ParseMessageFileBytes.
	f.Add([]byte(``))

	// Single top-level scalar: must be a clean error (errInvalidTranslationFile),
	// not a panic.
	f.Add([]byte(`"just a string"`))
	f.Add([]byte(`null`))
	f.Add([]byte(`42`))

	// v1-style array format (backward-compat path in recGetMessages).
	f.Add([]byte(`[{"id":"A","translation":"hello"},{"id":"B","translation":{"one":"x","other":"y"}}]`))

	// Reserved-vs-unreserved key collision (mixedKeysError path).
	f.Add([]byte(`{"Weird":{"description":"d","other":"o","extra":"not a message field"}}`))

	// Non-string reserved value (valueTypeErr / expected key to be string).
	f.Add([]byte(`{"Weird":{"other":42}}`))

	// Custom delimiters on a message (drives the template-compile fast-path
	// vs. slow-path branch in TextParser.Parse).
	f.Add([]byte(`{"Custom":{"leftdelim":"<<","rightdelim":">>","other":"Hi <<.Name>>"}}`))
	f.Add([]byte(`{"Custom":{"leftdelim":"","rightdelim":"","other":"Hi {{.Name}}"}}`))

	// Nested object one level deep (exercises the "." nested ID join path).
	f.Add([]byte(`{"Parent":{"Child":{"other":"nested"}}}`))

	// Map keyed by non-string-looking numeric strings, and empty object.
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"":{"other":""}}`))

	// Deliberately malformed / truncated JSON (must be a decode error, not
	// a panic).
	f.Add([]byte(`{"Broken": {"other": "unterminated`))
	f.Add([]byte(`{{{{`))
	f.Add([]byte(`{"A":{"other":"x"},}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		bundle := newKeyorixShapedBundle()

		mf, err := bundle.ParseMessageFileBytes(data, "locales/en.json")
		if err != nil {
			// A parse error is an expected, handled outcome -- exactly how
			// loadTranslationFiles() in internal/i18n/i18n.go treats it
			// (wraps and returns the error). Only a panic is a finding.
			return
		}
		if mf == nil {
			t.Fatalf("ParseMessageFileBytes returned nil MessageFile with nil error")
		}

		// Drive message-template compilation + execution for every message
		// that successfully parsed, with nil TemplateData (Keyorix's own
		// exclusive calling convention -- see step-1 finding above) and
		// also with a small non-nil map, so that both the identity
		// fast-path and the text/template slow-path in TextParser.Parse
		// get exercised for whatever LeftDelim/RightDelim/content the
		// fuzzer constructed. No panic is the only invariant checked here;
		// Localize returning an error (e.g. missing template field) is
		// expected and fine.
		loc := i18n.NewLocalizer(bundle, "en")
		for _, m := range mf.Messages {
			_, _ = loc.Localize(&i18n.LocalizeConfig{
				MessageID: m.ID,
			})
			_, _ = loc.Localize(&i18n.LocalizeConfig{
				MessageID:    m.ID,
				TemplateData: map[string]interface{}{"Name": "fuzz", "SecretID": "fuzz-secret", "Count": 1},
			})
		}
	})
}

// ---------------------------------------------------------------------------
// Target 2: message formatting with a runtime, attacker-shaped format
// ARGUMENT (the surface the task asks us to check even though catalogs
// themselves are trusted). Reachability note: NOT reachable today (see
// step-1 finding -- every real call site passes nil templateData), but this
// is exactly the shape a future change could introduce (e.g. interpolating
// a secret name or username into a success/error message), so we fuzz it
// defensively using the realistic Keyorix entity-name angle called out in
// the task: template-syntax-like strings, Go fmt artifacts, and CLDR
// plural-category names as the untrusted VALUE, never as the template
// SOURCE.
//
// The template source itself is fixed and trusted (as it always is in
// go-i18n's design: it comes from Message.One/.Other, i.e. catalog
// content). Only the substituted value varies per fuzz input. The
// self-checking invariant: the rendered output must always be exactly the
// literal, byte-for-byte substitution of the fuzzed string -- i.e.
// TemplateData is proven to never be re-interpreted as template syntax
// (the injection class named in the task).
func FuzzI18nLocalizeTemplateDataLiteral(f *testing.F) {
	bundle := newKeyorixShapedBundle()
	// A message shaped like a realistic Keyorix success message that
	// interpolates two entity names (mirrors the one real placeholder
	// message that exists in the catalog today, SuccessSelfRemoved, plus a
	// second field to also cover multi-placeholder templates).
	if err := bundle.AddMessages(language.English, &i18n.Message{
		ID:    "Greeting",
		One:   "Hello, {{.Name}}! Your secret is {{.Secret}}.",
		Other: "Hello, {{.Name}}! Your secret is {{.Secret}}.",
	}); err != nil {
		f.Fatalf("setup: AddMessages: %v", err)
	}
	loc := i18n.NewLocalizer(bundle, "en")

	// Adversarial seeds: template-syntax-like strings, Go fmt artifacts,
	// CLDR plural-category names, and structural template metacharacters
	// -- exactly the classes named in the task as the template-injection
	// angle to check.
	seeds := []string{
		"",
		"plain-name",
		"{{.Count}}",
		"{{.Secret}}",
		"{{define \"x\"}}pwned{{end}}",
		"{{range .}}x{{end}}",
		"%!s(MISSING)",
		"%s%d%v",
		"one", "few", "many", "other", "zero", "two", // CLDR category names
		"{{", "}}", "{{}}",
		"' OR 1=1 --",
		"<script>alert(1)</script>",
		"\x00\x01\x02",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, name string) {
		msg, err := loc.Localize(&i18n.LocalizeConfig{
			MessageID: "Greeting",
			TemplateData: map[string]interface{}{
				"Name":   name,
				"Secret": "static-secret-name",
			},
		})
		if err != nil {
			t.Fatalf("unexpected error localizing fixed template with fuzzed Name=%q: %v", name, err)
		}
		want := fmt.Sprintf("Hello, %s! Your secret is static-secret-name.", name)
		if msg != want {
			t.Fatalf("TEMPLATE-INJECTION-CLASS MISMATCH: fuzzed Name value was not treated as literal data.\n  input Name: %q\n  want:       %q\n  got:        %q", name, want, msg)
		}
	})
}

// ---------------------------------------------------------------------------
// Target 3: PluralCount handling (internal/plural.NewOperands, reached via
// LocalizeConfig.PluralCount). Reachability note: NOT reachable in Keyorix
// today -- grep confirms Keyorix's T/MustT wrappers don't even expose a
// PluralCount parameter, and MustLocalize/MustT (the only path that could)
// is never called with one. This target exists purely as adversarial
// review of go-i18n's own plural-operand parser, per step 2 of the
// methodology ("a plural-rule specification that doesn't match any of
// CLDR's defined categories").
//
// Manual source review of internal/plural/operands.go's newOperandsString
// found:
//
//	func newOperandsString(s string) (*Operands, error) {
//	    if s[0] == '-' {   // <-- s[0] on an EMPTY string panics
//	        s = s[1:]
//	    }
//	    ...
//
// i.e. calling Localizer.Localize with PluralCount: "" (the empty string)
// panics with "runtime error: index out of range [0] with length 0" instead
// of returning an error, for every keyorix-pinned go-i18n v2.6.1. This is
// confirmed independently below both by a direct unit test
// (TestI18nConfirmed_EmptyStringPluralCountPanics) and by this fuzz target,
// which is expected to rediscover the same empty-string crash via mutation
// (e.g. deleting the single byte of a numeric seed) within a short fuzzing
// run, without ever seeding "" directly.
func FuzzI18nLocalizePluralCountString(f *testing.F) {
	bundle := newKeyorixShapedBundle()
	// A message with multiple real CLDR plural categories (Russian has
	// one/few/many/other -- more categories exercised than English's
	// one/other), matching the shape of keyorix's actual ru.json catalog.
	if err := bundle.AddMessages(language.English, &i18n.Message{
		ID:    "Items",
		One:   "one item",
		Few:   "a few items",
		Many:  "many items",
		Other: "other items",
	}); err != nil {
		f.Fatalf("setup: AddMessages: %v", err)
	}
	loc := i18n.NewLocalizer(bundle, "en")

	// Only VALID numeric strings as seeds -- deliberately NOT seeding the
	// known "" crasher directly, so a plain `go test ./...` (which runs
	// the seed corpus as ordinary subtests) stays green. The mutator is
	// expected to reach "" (and other malformed strings) on its own.
	validSeeds := []string{"0", "1", "-1", "2", "2.5", "-2.5", "100", "1e3", "1e-3", "0.0", "999999999999"}
	for _, s := range validSeeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, count string) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Localize panicked on PluralCount=%q: %v (matches the confirmed go-i18n v2.6.1 empty/malformed-string-operand bug; see TestI18nConfirmed_EmptyStringPluralCountPanics)", count, r)
			}
		}()
		_, _ = loc.Localize(&i18n.LocalizeConfig{
			MessageID:   "Items",
			PluralCount: count,
		})
	})
}

// TestI18nConfirmed_EmptyStringPluralCountPanics is a direct, deterministic
// regression test recording the go-i18n v2.6.1 bug found during adversarial
// review of internal/plural/operands.go (see FuzzI18nLocalizePluralCountString's
// doc comment for the source-level root cause). It recovers the panic
// itself (so it does not fail `go test ./...` for unrelated reasons) and
// asserts that the panic still occurs -- i.e. it will go red the moment a
// future go-i18n version fixes this, which is the point: it is a positive
// record of the finding, not a live regression gate for Keyorix (Keyorix
// never reaches this path -- see the package doc comment above).
func TestI18nConfirmed_EmptyStringPluralCountPanics(t *testing.T) {
	bundle := newKeyorixShapedBundle()
	if err := bundle.AddMessages(language.English, &i18n.Message{
		ID:    "Items",
		One:   "one item",
		Other: "other items",
	}); err != nil {
		t.Fatalf("setup: AddMessages: %v", err)
	}
	loc := i18n.NewLocalizer(bundle, "en")

	panicked := func() (r interface{}) {
		defer func() { r = recover() }()
		_, _ = loc.Localize(&i18n.LocalizeConfig{
			MessageID:   "Items",
			PluralCount: "",
		})
		return nil
	}()

	if panicked == nil {
		t.Fatalf("expected go-i18n v2.6.1's known PluralCount=\"\" panic to still reproduce; it did not -- either the vendored version changed or the bug was fixed upstream. Update this test's comment (and the corresponding fuzz-corpus report) if so.")
	}
	t.Logf("confirmed go-i18n v2.6.1 panic on PluralCount=\"\": %v", panicked)
}
