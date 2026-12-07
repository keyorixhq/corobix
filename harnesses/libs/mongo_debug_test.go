package libsfuzz

import (
	"testing"

	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
)

// TestMongoDocumentLookupPanicsOnMalformedEmbeddedElement documents a real,
// independently-fuzzer-discovered panic in
// go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore's Document.Lookup /
// LookupErr, found by FuzzMongoBSONRawDocumentTraversal (minimized crasher:
// testdata/fuzz/FuzzMongoBSONRawDocumentTraversal/a28914a8c626faf4, before it
// was removed once this deterministic test was written to document the same
// finding without crashing `go test ./...`).
//
// Root cause (bsoncore/element.go, bsoncore/value.go, bsoncore/document.go,
// v2.9.1): Document.LookupErr's multi-segment-key recursion decides how to
// descend into a nested value using the RAW type byte read directly off the
// wire (`tt := Type(elem[0])`, document.go ~line 170), then unconditionally
// calls the panicking accessor for that type (`elem.Value().Document()` for
// TypeEmbeddedDocument, `elem.Value().Array()` for TypeArray). But
// `Element.Value()` (as opposed to `Element.ValueErr()`) silently discards
// any internal read error and returns the zero-value Value{} (Type: 0) on
// failure (element.go, Value() at line 96-99: "val, _ := e.ValueErr();
// return val"). When the element's value bytes are too short to actually
// contain what its own type byte promises (e.g. an "embedded document"
// value whose 4-byte length prefix reads as 0, which is far below the
// 5-byte minimum a real BSON document requires), `elem.Value()` returns
// Value{Type: 0}, and `Value.Document()` / `Value.Array()` then panic with
// ElementTypeError ("Call of bsoncore.Value.Document on invalid type")
// because Type(0) != TypeEmbeddedDocument — instead of surfacing the
// InsufficientBytesError that ValueErr() had already correctly computed and
// silently discarded.
//
// Reachability (the part that matters for prioritization): NOT reachable
// through any real driver-internal caller, and NOT reachable from keyorix
// at all.
//
//   - keyorix's own two MongoDB call sites (internal/dynamic/mongodb.go's
//     MongoEngine, internal/rotation/mongodb.go's MongoExecutor) only ever
//     call client.Database(...).RunCommand(...).Err() for
//     createUser/dropUser/updateUser — they never import
//     go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore directly, so this
//     panic cannot be triggered by anything keyorix's own code does, no
//     matter how malicious the target MongoDB server is.
//   - Within the driver itself, the ONLY call site anywhere in v2.9.1 that
//     performs a multi-segment Document.Lookup (the shape that hits the
//     vulnerable type-switch branch) is
//     x/mongo/driver/batch_cursor.go's response.Lookup("cursor", "id") /
//     response.Lookup("cursor", "nextBatch") — used only for
//     cursor-returning commands (find/aggregate/listCollections), which
//     keyorix's engines never issue.
//   - Even for that one real call site: every server response the driver
//     acts on has already passed bsoncore.Document.Validate() in
//     operation.go's decodeResult (the gate before ExtractErrorFromServerResponse
//     or any cursor processing runs). This test's second sub-test
//     (TestMongoDocumentLookupPanicsOnMalformedEmbeddedElement/validated-doc-does-not-panic)
//     confirms empirically that constructing the exact same malformed
//     element such that it sits inside an otherwise well-formed document
//     causes the OUTER Document.Validate() to fail for the identical
//     reason (Document.Validate()'s own per-element elem.Validate() check
//     uses the same underlying readValue logic as Element.Value()/ValueErr on
//     the exact same bytes) — so any document that would trip this Lookup
//     panic is already rejected by the driver's existing validation gate
//     before Lookup is ever called on it. The panic is real and
//     independently reachable only via a caller that skips that gate and
//     calls Lookup directly on unvalidated bytes with a multi-segment key —
//     which no shipped code in this driver version, and no keyorix code,
//     does.
func TestMongoDocumentLookupPanicsOnMalformedEmbeddedElement(t *testing.T) {
	// A minimal document containing exactly one top-level element: key
	// "cursor", type EmbeddedDocument (0x03), whose value is a 4-byte length
	// prefix of 0x00000000 — i.e. an embedded document claiming a total
	// length of 0, far short of the 5-byte minimum (4-byte length + null
	// terminator) any real BSON document requires.
	//
	// Layout: [type=0x03]['c','u','r','s','o','r',0x00][0x00,0x00,0x00,0x00]
	elemBytes := []byte{0x03, 'c', 'u', 'r', 's', 'o', 'r', 0x00, 0x00, 0x00, 0x00, 0x00}

	t.Run("raw-Lookup-on-unvalidated-bytes-panics", func(t *testing.T) {
		// Wrap elemBytes in a syntactically-plausible outer document: 4-byte
		// length + the element bytes + trailing null terminator. This is the
		// minimized shape the fuzzer found (byte-identical in structure to
		// testdata/fuzz/FuzzMongoBSONRawDocumentTraversal/a28914a8c626faf4,
		// modulo that crasher's deliberately-corrupt outer length).
		doc := bsoncore.Document(append(append([]byte{5 + byte(len(elemBytes)), 0, 0, 0}, elemBytes...), 0x00))

		defer func() {
			r := recover()
			if r == nil {
				t.Fatalf("expected a panic calling Lookup on a document with a malformed embedded-document element, got none")
			}
			t.Logf("confirmed panic (as expected): %v", r)
		}()
		_ = doc.Lookup("cursor", "id")
	})

	t.Run("validated-doc-does-not-panic", func(t *testing.T) {
		// The exact same malformed element, wrapped in the exact same outer
		// envelope. Document.Validate() must reject it (proving the driver's
		// real decodeResult gate would never let this reach Lookup in
		// production), and — since it's rejected — no real code path ever
		// calls Lookup on it.
		doc := bsoncore.Document(append(append([]byte{5 + byte(len(elemBytes)), 0, 0, 0}, elemBytes...), 0x00))

		err := doc.Validate()
		if err == nil {
			t.Fatalf("expected Document.Validate() to reject the malformed embedded element, but it passed — this would mean the panic IS reachable past the driver's real gate")
		}
		t.Logf("confirmed: Document.Validate() correctly rejects this document (%v) — the driver's decodeResult gate would never forward it to Lookup/ExtractErrorFromServerResponse", err)
	})
}
