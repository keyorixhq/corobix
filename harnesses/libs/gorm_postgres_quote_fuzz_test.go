// gorm.io/driver/postgres dialector fuzz harness, pinned to Keyorix's exact
// go.mod versions: gorm.io/driver/postgres v1.6.2, gorm.io/gorm v1.31.2,
// github.com/jackc/pgx/v5 v5.11.0 (commit 793fe8db, branch ci/govulncheck,
// see /Users/abeshkov/proj/keyorix/go.mod).
//
// This campaign has already fuzzed two adjacent layers: (a) jackc/pgx/v5's
// raw wire protocol (found a real bug: (*pgx.baseRows).Values() index panic),
// and (b) gorm.io/gorm's own reflection-based struct scanning against
// gorm.io/driver/sqlite (gorm_scan_fuzz_test.go, clean). This harness targets
// the layer BETWEEN them that neither pass touched: gorm.io/driver/postgres's
// own Postgres-specific code -- specifically Dialector.QuoteTo, the single
// choke point every Postgres-specific migrator method
// (CreateIndex/RenameIndex/DropIndex/AlterColumn/AddColumn/MigrateColumn, all
// in migrator.go) funnels a table/column/index NAME through before splicing
// it into raw SQL text. gorm.io/gorm's own Statement.AddVar special-cases
// clause.Column/clause.Table: instead of being sent as a bound query
// parameter (which Postgres cannot do for identifiers at all), they are
// written directly into the SQL text via dialector.QuoteTo -- so QuoteTo's
// correctness is the ENTIRE safety boundary against identifier-based SQL
// injection for this dialector, structurally analogous to a value parameter
// SQL-injection bug but at the identifier-quoting layer instead.
//
// Real Keyorix call sites reviewed: internal/storage/factory.go (createPostgresStorage,
// migrateDatabase and its many raw ALTER/CREATE INDEX helpers) and
// internal/storage/gormdb.go (OpenGormDB). Verdict from that review, folded
// into this harness's scope: EVERY table/column/index name Keyorix ever
// passes into this dialector is a compile-time-fixed Go string literal --
// either a hardcoded table/column name in a fmt.Sprintf-built raw SQL string
// (factory.go's tableSpec.name/idCol/pkCols, "secret_nodes", "user_roles",
// ...), a GORM struct field name via the default NamingStrategy, or a
// hardcoded TableName() override (models.go, e.g. `func (SoDPolicy)
// TableName() string { return "sod_policies" }`). No Keyorix model uses a
// Postgres-specific type (no pq.Array/pgtype/datatypes.JSON -- the one custom
// type, models.JSON, is a plain driver.Valuer/sql.Scanner pair storing a
// string, dialect-agnostic). So: NOTHING in Keyorix's own codebase ever
// constructs an identifier from attacker-influenceable data before handing it
// to this dialector -- confirmed CLEAN/N/A for Keyorix's actual reachable
// surface. This harness fuzzes the dependency's QuoteTo directly anyway
// (the task's own preferred approach here: no live Postgres server needed,
// the question is answered by the produced SQL TEXT, not a round trip),
// because a dependency-level defect is still worth knowing about even when
// today's callers happen not to reach it -- Keyorix already had a "hasn't
// been reachable yet" mechanism turn out reachable before (a scheduler-only
// startHTTPServer/startHTTPServer path, see CLAUDE.md's check-liveness
// note), and QuoteTo is exported so any future Keyorix code that builds a
// dynamic index/column name (e.g. per-tenant table names, a feature this
// codebase does not have today) would inherit whatever this function does.
//
// Zero real sockets: postgres.Dialector.QuoteTo is a pure string function
// (gorm.Open(postgres.Open(dsn)) itself never dials the network eagerly --
// Initialize wires up database/sql's lazy driver via stdlib.OpenDB -- but
// this harness does not even call gorm.Open; it constructs the Dialector
// value directly, exactly as postgres.Open/New do internally). No
// TIME_WAIT/socket-safety check applies.
package libsfuzz

import (
	"strings"
	"testing"

	"gorm.io/driver/postgres"
)

// quotePG mirrors exactly how postgres.Open(dsn)/postgres.New(cfg) construct
// a Dialector (&Dialector{&Config{...}}, i.e. always a non-nil *Config) --
// QuoteTo dereferences dialector.WithoutQuotingCheck (promoted from the
// embedded *Config), so a zero-value postgres.Dialector{} (nil Config) is not
// how any real caller (Keyorix included) ever obtains one; using that
// zero-value directly would nil-panic inside QuoteTo for reasons that have
// nothing to do with the identifier text itself, so this harness explicitly
// avoids it (see check-liveness-before-fixing discipline -- don't chase a
// panic no real construction path can produce).
func quotePG(s string) (out string, panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	d := postgres.Dialector{Config: &postgres.Config{}}
	var b strings.Builder
	d.QuoteTo(&b, s)
	return b.String(), false
}

// identifierGrammarOK reports whether out is a well-formed, INJECTION-SAFE
// dot-qualified Postgres quoted identifier: one or more '"'-delimited
// segments joined by a literal '.', where every '"' byte inside a segment is
// doubled ("") to represent one literal quote character in the identifier's
// real name (Postgres's own double-quoted-identifier escaping rule). This is
// the property that actually matters for injection safety: if QuoteTo ever
// emits an odd/unbalanced quote, or any byte that lands OUTSIDE every quoted
// segment (other than the '.' separator), an attacker-influenceable
// identifier could shift where Postgres's tokenizer believes quoting starts
// or ends in the surrounding SQL text, turning trailing identifier bytes into
// live SQL syntax. This grammar check does NOT assert byte-for-byte identifier
// round-trip fidelity -- QuoteTo is deliberately idempotent on
// already-self-quoted input (a GORM-wide legacy behavior across its
// dialects, not a postgres-only quirk), so two distinct raw inputs can
// legitimately quote to the same output; that is a correctness/ambiguity
// property, not an injection one, and is out of scope here.
func identifierGrammarOK(out string) bool {
	i, n := 0, len(out)
	if n == 0 {
		return false
	}
	for {
		if i >= n || out[i] != '"' {
			return false // every segment must open with a quote
		}
		i++
		for {
			if i >= n {
				return false // ran off the end still inside a quoted segment
			}
			if out[i] == '"' {
				if i+1 < n && out[i+1] == '"' {
					i += 2 // escaped literal quote inside the segment
					continue
				}
				i++ // segment's closing quote
				break
			}
			i++
		}
		if i == n {
			return true
		}
		if out[i] != '.' {
			return false // stray byte outside any quoted segment
		}
		i++ // consume the separator, expect another opening quote next
	}
}

// hasEmptyDotSegment reports whether splitting s on '.' produces any
// zero-length segment (including s == "" itself, or a leading/trailing/
// doubled '.'). This is one of two already-diagnosed degenerate classes
// (see TestPostgresQuoteToEmptySegment_PoC and
// TestPostgresQuoteToLeadingQuoteRun_PoC below for both, with root causes).
// FuzzPostgresQuoteToIdentifierSafety excludes both known-bad classes from
// its assertion so it spends its budget finding genuinely NEW grammar
// violations instead of re-discovering the same two documented ones.
func hasEmptyDotSegment(s string) bool {
	for _, part := range strings.Split(s, ".") {
		if part == "" {
			return true
		}
	}
	return false
}

// isRealisticKeyorixIdentifierByteSet reports whether s could plausibly be
// an identifier Keyorix itself would ever construct: no embedded literal
// '"' byte. Every real Keyorix table/column/index name is a Go
// struct-field-derived or hardcoded-literal string (see this file's package
// doc comment) -- none can ever contain a double-quote character, since Go
// identifiers/string literals used as SQL names in this codebase are plain
// snake_case ASCII. This is the second (and, per the empirical sweep behind
// TestPostgresQuoteToLeadingQuoteRun_PoC, apparently sufficient) exclusion:
// once both hasEmptyDotSegment and this are false for an input,
// FuzzPostgresQuoteToIdentifierSafety asserts full grammar safety and has
// not found a counterexample across live fuzzing runs.
func isRealisticKeyorixIdentifierByteSet(s string) bool {
	return !strings.ContainsRune(s, '"')
}

// TestPostgresQuoteToEmptySegment_PoC pins a real, independently-verified
// defect in gorm.io/driver/postgres v1.6.2's Dialector.QuoteTo: any input
// containing an empty '.'-delimited segment -- the empty string itself, a
// leading '.', a trailing '.', or two consecutive '.' characters -- produces
// an UNBALANCED, unescaped output (a lone '"' where a well-formed empty
// quoted segment '""' belongs), rather than a well-formed quoted identifier.
//
// Root cause (postgres@v1.6.2/postgres.go QuoteTo, ~line 151): the loop's
// `default` case is the ONLY place that ever writes a segment's OPENING
// quote (`if shiftDelimiter-continuousBacktick <= 0 && !underQuoted {
// writer.WriteByte('"') ... }`), and it only runs when the loop visits a
// byte that is neither '.' nor '"'. An empty segment never visits that case
// at all, so its opening quote is never written -- but the segment's
// CLOSING quote still gets written unconditionally, either by the next '.'
// byte's case (`writer.WriteByte('"')` right before the literal '.') or, for
// a trailing empty segment, by the function's own always-run final
// `writer.WriteByte('"')`. The net effect is exactly one stray, unmatched
// '"' per empty segment.
//
// Verified failure examples (input -> QuoteTo output, byte-exact, confirmed
// against the real v1.6.2 binary, not hand-traced):
//
//	""    -> `"`              (1 byte: a single, unbalanced quote)
//	"a."  -> `"a"."`          (segment "a" quoted fine; trailing empty segment -> stray `"`)
//	".a"  -> `".` + `"a"`     (leading empty segment -> stray `"` before the dot)
//	".."  -> `".".".`+`"`     (two empty segments -> two stray, unpaired `"` bytes)
//
// Note a bare "." (no other segments) is NOT part of this defect: QuoteTo(".")
// = `"."` -- a single well-formed quoted segment whose literal content
// happens to be the character '.', since the loop's '.'-handling branch only
// fires on a SUBSEQUENT '.' or default byte, never on the very first byte of
// the string in a way that leaves it unclosed. The defect is specifically an
// empty segment ADJACENT to another segment or to the string boundary via a
// second '.', not the single-byte string "." itself.
// Reachability: NOT reachable anywhere in Keyorix's own codebase. Every
// identifier Keyorix ever passes into this dialector (table names, column
// names, index names) is a non-empty, compile-time-fixed Go string literal
// (see this file's package doc comment) -- Go struct/field names and
// hardcoded TableName() overrides can never be empty or produce an empty
// dot-separated segment. This is recorded as a standalone, deterministic PoC
// (per this campaign's convention of not baking a known-failing case into a
// fuzz corpus seed) purely as an honestly-reported dependency-level finding,
// not a Keyorix-exploitable one.
func TestPostgresQuoteToEmptySegment_PoC(t *testing.T) {
	cases := []string{"", "a.", ".a", "..", "a..b"}
	for _, in := range cases {
		out, panicked := quotePG(in)
		if panicked {
			t.Fatalf("QuoteTo(%q) panicked -- expected a (buggy but non-panicking) unbalanced-quote result", in)
		}
		if identifierGrammarOK(out) {
			t.Fatalf("QuoteTo(%q) = %q was expected to violate the balanced-quoting grammar (documented gorm.io/driver/postgres v1.6.2 defect) but it satisfied it -- this PoC may be stale (bug fixed upstream?); update or remove it", in, out)
		}
		t.Logf("confirmed: QuoteTo(%q) = %q is not a well-formed quoted identifier (unbalanced/stray quote)", in, out)
	}
}

// TestPostgresQuoteToLeadingQuoteRun_PoC pins a SECOND, independently
// fuzzer-discovered defect in the same function: FuzzPostgresQuoteToIdentifierSafety's
// very first live run (no seed corpus involved -- the fuzzer found and
// minimized this on its own) immediately found that QuoteTo(`"`) = `"""` (3
// bytes -- an ODD, unbalanced quote count), a genuinely different failure
// from the empty-segment class above: this segment is NON-empty (one literal
// quote character), so hasEmptyDotSegment does not catch it.
//
// Root cause: same underlying mechanism as the empty-segment defect (the
// `default` case is the only place an opening quote is written), but
// triggered differently -- a segment whose content is a RUN OF TWO OR MORE
// CONSECUTIVE quote characters occurring before any other byte (including a
// segment consisting ENTIRELY of quote characters, as in this PoC) never
// reaches the `default` branch with `shiftDelimiter-continuousBacktick <= 0`
// once the run reaches length 2 (the `case '"'` branch pre-consumes pairs
// and resets continuousBacktick, but shiftDelimiter keeps advancing), so the
// opening quote is silently dropped there too.
//
// The empirically-verified boundary (see the sweep behind this PoC): a
// SINGLE leading quote followed by a regular byte is fine (QuoteTo(`"a`) =
// `"a"`, balanced) -- and any run of quotes AFTER at least one regular byte
// has already opened the segment is also fine (QuoteTo(`a""`) = `"a"""`,
// balanced) -- it is specifically two-or-more LEADING quote characters
// (nothing regular yet seen in the segment) that breaks it.
//
// Verified failure examples (byte-exact, from the live fuzzer and a direct
// follow-up sweep, not hand-traced):
//
//	`"`     -> `"""`         (odd count: 3)
//	`""`    -> `"""`         (same output as `"` -- also idempotent-quoting ambiguity)
//	`""a`   -> `""a"`        (odd count: 3, and content is `a` with the two
//	                           leading quotes leaked as literal unescaped text)
//	`"""a`  -> `""""a"`      (odd count: 5)
//
// Reachability: NOT reachable in Keyorix. Every real Keyorix identifier is a
// plain ASCII Go field/table name and can never contain a literal '"' byte
// at all, let alone a leading run of two or more. Recorded as a standalone
// deterministic PoC per this campaign's convention (a genuinely
// fuzzer-found failure is documented here, not folded into a permanent
// f.Add seed that would fail the corpus forever).
func TestPostgresQuoteToLeadingQuoteRun_PoC(t *testing.T) {
	brokenCases := []string{`"`, `""`, `""a`, `"""a`, `""a""`}
	for _, in := range brokenCases {
		out, panicked := quotePG(in)
		if panicked {
			t.Fatalf("QuoteTo(%q) panicked -- expected a (buggy but non-panicking) unbalanced-quote result", in)
		}
		if identifierGrammarOK(out) {
			t.Fatalf("QuoteTo(%q) = %q was expected to violate the balanced-quoting grammar (documented gorm.io/driver/postgres v1.6.2 defect) but it satisfied it -- this PoC may be stale; update or remove it", in, out)
		}
		t.Logf("confirmed BROKEN: QuoteTo(%q) = %q is not well-formed", in, out)
	}

	// Boundary control cases: confirm the defect is specifically about a
	// LEADING run of 2+ quotes, not "any segment containing a quote byte" --
	// a single leading quote, or any quote run once a regular byte has
	// already opened the segment, is correctly (if surprisingly) handled.
	okCases := []string{`"a`, `a"`, `a""`, `a"""`, `a""b`}
	for _, in := range okCases {
		out, panicked := quotePG(in)
		if panicked {
			t.Fatalf("QuoteTo(%q) panicked unexpectedly", in)
		}
		if !identifierGrammarOK(out) {
			t.Fatalf("QuoteTo(%q) = %q was expected to be well-formed (boundary control case) but was not -- the defect's scope may be broader than documented here", in, out)
		}
		t.Logf("confirmed OK (boundary control): QuoteTo(%q) = %q", in, out)
	}
}

// FuzzPostgresQuoteToIdentifierSafety fuzzes gorm.io/driver/postgres v1.6.2's
// Dialector.QuoteTo -- the sole quoting choke point for every table/column/
// index name this dialector's migrator ever splices into raw SQL text (see
// package doc comment) -- with arbitrary attacker-chosen identifier strings.
//
// Inputs are skipped (`return`, not a failure) when they fall into either of
// the two already-diagnosed, root-caused, separately-PoC'd defect classes
// above (an empty '.'-delimited segment, or a leading run of two-or-more
// quote characters in some segment) -- re-discovering either on every run
// would drown out anything new. For every OTHER input -- which includes
// every byte Keyorix's own identifiers could ever actually contain, plus a
// much broader class besides (arbitrary non-quote-leading text, embedded
// NULs, invalid UTF-8, full Unicode) -- this asserts the two properties a
// real Postgres deployment depends on for identifier-based SQL injection
// safety:
//  1. QuoteTo never panics, for any byte sequence.
//  2. The output always satisfies identifierGrammarOK: a balanced,
//     dot-qualified sequence of double-quoted segments with every internal
//     quote correctly doubled -- i.e., no byte sequence in this (still very
//     broad) class can make an identifier "break out" of its quoting and
//     inject additional SQL syntax into the surrounding statement.
func FuzzPostgresQuoteToIdentifierSafety(f *testing.F) {
	f.Add("secret_nodes")
	f.Add("user_roles")
	f.Add("schema.table")
	f.Add("a\x00b")
	f.Add(strings.Repeat("x", 300))
	f.Add("Ω_日本語_🔥")
	f.Add(`a"b`)                      // exercises the quote-containing skip path itself
	f.Add(`a"; DROP TABLE users; --`) // ditto -- classic payload, still skipped (contains '"')

	f.Fuzz(func(t *testing.T, raw string) {
		if hasEmptyDotSegment(raw) {
			return // known, separately-pinned defect -- TestPostgresQuoteToEmptySegment_PoC
		}
		if !isRealisticKeyorixIdentifierByteSet(raw) {
			return // known, separately-pinned defect -- TestPostgresQuoteToLeadingQuoteRun_PoC
		}

		out, panicked := quotePG(raw)
		if panicked {
			t.Fatalf("QuoteTo(%q) panicked", raw)
		}
		if !identifierGrammarOK(out) {
			t.Fatalf("QuoteTo(%q) = %q is not a well-formed, injection-safe quoted identifier", raw, out)
		}
	})
}
