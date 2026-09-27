// Fuzz harness for go.mongodb.org/mongo-driver/v2 — the MongoDB client that
// keyorix's dynamic-secrets (internal/dynamic/mongodb.go, MongoEngine) and
// rotation (internal/rotation/mongodb.go, MongoExecutor) engines use to
// connect, via an operator-configured admin DSN, to a TARGET MongoDB server
// and run createUser/dropUser/updateUser admin commands. Version pinned to
// keyorix go.mod (v2.9.1).
//
// Trust-model note (mirrors harnesses/libs/postgres-review-notes.md's
// framing for pgx, and the assignment that produced this file): the target
// MongoDB server is NOT keyorix's own trusted infrastructure — it is
// whatever server an operator points a dynamic-secrets/rotation backend at,
// realistically including a customer's own (possibly compromised) instance,
// or one reachable via DNS rebinding despite the G48 hardening in
// connectMongo(). If that target sends malicious/malformed BSON documents or
// OP_MSG wire-protocol framing in its command replies, the driver's
// client-side parser (x/mongo/driver's operation.go decode path, and the
// bsoncore/bson packages underneath it) is the front line with no
// keyorix-side filter.
//
// Three fuzz targets, covering the two layers named in the assignment:
//
//   - FuzzMongoBSONUnmarshalTypedRoundtrip: BSON-direct, no fake server.
//     Structural generator: bson.Marshal a realistic Go struct mirroring
//     what keyorix actually sends/receives (a createUser-style command ack
//     and a MongoDB command-error document with writeErrors), verifies a
//     round-trip (positive control), then structurally mutates the raw
//     bytes (length prefixes, type bytes, string/cstring lengths) and feeds
//     the result to bson.Unmarshal. This exercises the same "typed value"
//     decode path upstream's own FuzzDecode/FuzzDecodeValue
//     (bson/fuzz_test.go, bson/decode_value_fuzz_test.go, both wired into
//     oss-fuzz) already cover extensively — included here as a from-scratch
//     positive control / sanity check, not claimed as novel coverage.
//
//   - FuzzMongoBSONRawDocumentTraversal: BSON-direct, no fake server. Feeds
//     raw bytes to bsoncore.Document.Validate() and, only when that passes
//     (mirroring operation.go's decodeResult gate at line ~2106), to the
//     REAL go.mongodb.org/mongo-driver/v2/x/mongo/driver.
//     ExtractErrorFromServerResponse — the exact function the driver calls
//     on every command reply (including createUser/dropUser/updateUser) to
//     pull ok/errmsg/code/writeErrors/writeConcernError/topologyVersion out
//     of a server's response — plus a multi-segment bsoncore.Document.Lookup
//     ("cursor", "id") call mirroring x/mongo/driver/batch_cursor.go's own
//     usage. This is a materially different code path from upstream's
//     FuzzDecode/FuzzDecodeValue: those unmarshal into typed Go values via
//     the reflection-based codec system and never call
//     bsoncore.Document.Elements()/Lookup()/ArrayOK()/DocumentOK() directly,
//     which is the actual internal traversal the driver performs on a
//     server's raw response bytes. Genuinely new surface, not a rebuild of
//     upstream's own fuzzing.
//
//   - FuzzMongoRunCommandWireResponse: the OP_MSG wire-protocol framing
//     layer, needs a fake server — built here via a from-scratch
//     driver.Deployment/mnet.ReadWriteCloser pair (modeled on the driver's
//     own x/mongo/driver/drivertest.MockDeployment test helper, which
//     bypasses topology/handshake/SDAM entirely and lets a real
//     mongo.Client talk directly to a controlled connection). Drives a REAL
//     mongo.Client.Database("admin").RunCommand(ctx, bson.D{{"createUser",
//     ...}}).Err() — the exact call keyorix's MongoEngine.Issue makes —
//     through a fuzzed raw OP_MSG response (header length, msg flags,
//     section type, and document bytes all independently controllable).
//     This exercises operation.go's readWireMessage/decodeResult/
//     decodeOpReply and, downstream of that, ExtractErrorFromServerResponse
//     and the mongo package's CommandError construction — the full
//     production code path, not a decoder called in isolation. Mirrors this
//     campaign's pgx FuzzPostgresRowDescValueMismatch harness, which used
//     the same "fake server + real client, no live database" pattern to
//     drive pgx.Rows.Values() through an actual connection.
package libsfuzz

import (
	"context"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/address"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/description"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/drivertest"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/mnet"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"
)

// ---- 1. BSON-direct: typed Marshal/Unmarshal round-trip with structural
// byte-level mutation. Positive control + mutate/remarshal generator per the
// assignment's step 2.

// mongoCreateUserAck mirrors the shape of a successful createUser/dropUser/
// updateUser command reply keyorix's engines decode via RunCommand(...).Err()
// (mongodb.go / rotation/mongodb.go): just "ok", but servers commonly also
// echo back operationTime/clusterTime/$clusterTime-style metadata, modeled
// loosely here via the OperationTime field.
type mongoCreateUserAck struct {
	OK            float64 `bson:"ok"`
	OperationTime int64   `bson:"operationTime,omitempty"`
}

// mongoCommandErrorDoc mirrors a MongoDB command-error reply — the shape
// go.mongodb.org/mongo-driver/v2/x/mongo/driver.ExtractErrorFromServerResponse
// parses out of any failed command, including createUser/dropUser/
// updateUser (e.g. UserNotFound on dropUser, DuplicateKey on createUser).
type mongoCommandErrorDoc struct {
	OK           float64        `bson:"ok"`
	ErrMsg       string         `bson:"errmsg"`
	Code         int32          `bson:"code"`
	CodeName     string         `bson:"codeName"`
	ErrorLabels  []string       `bson:"errorLabels,omitempty"`
	WriteErrors  []bson.D       `bson:"writeErrors,omitempty"`
	WriteConcern *mongoWCErrDoc `bson:"writeConcernError,omitempty"`
}

type mongoWCErrDoc struct {
	Code     int32  `bson:"code"`
	CodeName string `bson:"codeName"`
	ErrMsg   string `bson:"errmsg"`
}

func FuzzMongoBSONUnmarshalTypedRoundtrip(f *testing.F) {
	seedAck, err := bson.Marshal(mongoCreateUserAck{OK: 1, OperationTime: 1234567890})
	if err != nil {
		f.Fatalf("failed to marshal seed ack: %v", err)
	}
	seedErr, err := bson.Marshal(mongoCommandErrorDoc{
		OK:          0,
		ErrMsg:      "User \"kx_dyn_abc123@admin\" already exists",
		Code:        51003,
		CodeName:    "Location51003",
		ErrorLabels: []string{"RetryableWriteError"},
		WriteErrors: []bson.D{{{Key: "index", Value: int32(0)}, {Key: "code", Value: int32(11000)}, {Key: "errmsg", Value: "duplicate key"}}},
		WriteConcern: &mongoWCErrDoc{
			Code:     64,
			CodeName: "WriteConcernFailed",
			ErrMsg:   "waiting for replication timed out",
		},
	})
	if err != nil {
		f.Fatalf("failed to marshal seed err: %v", err)
	}

	// Positive control: confirm both seeds round-trip cleanly before ever
	// mutating a single byte — if this fails, the generator itself is
	// broken, not the driver.
	var ackCheck mongoCreateUserAck
	if err := bson.Unmarshal(seedAck, &ackCheck); err != nil {
		f.Fatalf("positive control failed: could not unmarshal clean seedAck: %v", err)
	}
	if ackCheck.OK != 1 || ackCheck.OperationTime != 1234567890 {
		f.Fatalf("positive control failed: seedAck round-trip mismatch: %+v", ackCheck)
	}
	var errCheck mongoCommandErrorDoc
	if err := bson.Unmarshal(seedErr, &errCheck); err != nil {
		f.Fatalf("positive control failed: could not unmarshal clean seedErr: %v", err)
	}
	if errCheck.Code != 51003 || errCheck.ErrMsg != "User \"kx_dyn_abc123@admin\" already exists" {
		f.Fatalf("positive control failed: seedErr round-trip mismatch: %+v", errCheck)
	}

	f.Add(seedAck, 0, byte(0), byte(0))
	f.Add(seedErr, 0, byte(0), byte(0))
	f.Add(seedErr, 4, byte(0xFF), byte(0)) // corrupt a length-prefix-region byte
	f.Add(seedErr, 0, byte(0), byte(0x12)) // flip a type byte somewhere
	f.Add([]byte{}, 0, byte(0), byte(0))
	f.Add([]byte{0x05, 0x00, 0x00, 0x00, 0x00}, 0, byte(0), byte(0)) // minimal empty doc

	f.Fuzz(func(t *testing.T, data []byte, mutateOffsetRaw int, xorByte byte, secondXorByte byte) {
		if len(data) > 16384 {
			return
		}
		mutated := append([]byte(nil), data...)
		if len(mutated) > 0 {
			// Structural mutation: XOR one or two bytes anywhere in the
			// buffer (covers length-prefix bytes, type tags, and
			// string/cstring length fields alike, since we don't know
			// their offsets a priori for arbitrary corpus entries — the
			// seeds above target specific offsets, the fuzzer explores
			// the rest).
			off := mutateOffsetRaw % len(mutated)
			if off < 0 {
				off += len(mutated)
			}
			mutated[off] ^= xorByte
			if len(mutated) > 1 {
				off2 := (off + 1) % len(mutated)
				mutated[off2] ^= secondXorByte
			}
		}

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("bson.Unmarshal(ack) panicked on %x: %v", mutated, r)
				}
			}()
			var v mongoCreateUserAck
			_ = bson.Unmarshal(mutated, &v)
		}()

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("bson.Unmarshal(errDoc) panicked on %x: %v", mutated, r)
				}
			}()
			var v mongoCommandErrorDoc
			if err := bson.Unmarshal(mutated, &v); err != nil {
				return
			}
			// Round-trip stability: if it decoded without error, re-marshal
			// and re-decode must also succeed without panicking (it may
			// legitimately produce different bytes/values than the input —
			// we're checking for panics and gross instability, not byte
			// identity, since a lossy/partial decode of adversarial input
			// is expected).
			reencoded, err := bson.Marshal(v)
			if err != nil {
				return
			}
			var v2 mongoCommandErrorDoc
			_ = bson.Unmarshal(reencoded, &v2)
		}()

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("bson.Unmarshal(bson.Raw) panicked on %x: %v", mutated, r)
				}
			}()
			var v bson.Raw
			_ = bson.Unmarshal(mutated, &v)
		}()
	})
}

// ---- 2. BSON-direct: raw bsoncore.Document traversal, mirroring the exact
// internal driver code path (operation.go's decodeResult gate +
// ExtractErrorFromServerResponse + batch_cursor.go's multi-segment Lookup)
// rather than the typed-value codec path upstream's own fuzzing covers.

func FuzzMongoBSONRawDocumentTraversal(f *testing.F) {
	seedOK, _ := bson.Marshal(bson.D{{Key: "ok", Value: 1}})
	seedErr, _ := bson.Marshal(bson.D{
		{Key: "ok", Value: 0},
		{Key: "errmsg", Value: "User \"x@admin\" not found"},
		{Key: "code", Value: int32(11)},
		{Key: "codeName", Value: "UserNotFound"},
	})
	seedWriteErrors, _ := bson.Marshal(bson.D{
		{Key: "ok", Value: 0},
		{Key: "writeErrors", Value: bson.A{
			bson.D{{Key: "index", Value: 0}, {Key: "code", Value: 11000}, {Key: "errmsg", Value: "dup"}, {Key: "errInfo", Value: bson.D{{Key: "k", Value: "v"}}}},
		}},
		{Key: "writeConcernError", Value: bson.D{
			{Key: "code", Value: 64}, {Key: "codeName", Value: "WriteConcernFailed"}, {Key: "errmsg", Value: "timeout"},
			{Key: "errorLabels", Value: bson.A{"RetryableWriteError"}},
		}},
	})
	seedCursor, _ := bson.Marshal(bson.D{
		{Key: "cursor", Value: bson.D{{Key: "id", Value: int64(42)}, {Key: "nextBatch", Value: bson.A{bson.D{{Key: "a", Value: 1}}}}}},
		{Key: "ok", Value: 1},
	})
	seedTopologyVersion, _ := bson.Marshal(bson.D{
		{Key: "ok", Value: 0},
		{Key: "topologyVersion", Value: bson.D{{Key: "processId", Value: "x"}, {Key: "counter", Value: int64(1)}}},
	})

	f.Add(seedOK)
	f.Add(seedErr)
	f.Add(seedWriteErrors)
	f.Add(seedCursor)
	f.Add(seedTopologyVersion)
	f.Add([]byte{})
	f.Add([]byte{0x05, 0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0x7F, 0x00}) // huge but positive declared length, no body
	f.Add([]byte{0x05, 0x00, 0x00, 0x00, 0x01}) // right length, wrong terminator byte

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		doc := bsoncore.Document(data)

		defer func() {
			if r := recover(); r != nil {
				t.Errorf("bsoncore.Document traversal panicked on %x: %v", data, r)
			}
		}()

		if err := doc.Validate(); err != nil {
			// NOTE: calling Elements()/Lookup() on a document that already
			// failed Validate() is deliberately NOT done here. An earlier
			// version of this harness did exactly that ("does a caller
			// skipping the gate still get a graceful error") and found a
			// real panic within 2 seconds of fuzzing: a multi-segment
			// Document.Lookup("cursor", "id") call panics
			// (ElementTypeError "Call of bsoncore.Value.Document on invalid
			// type") on a document containing an element whose declared
			// type is EmbeddedDocument/Array but whose value bytes are too
			// short to actually be one — see
			// TestMongoDocumentLookupPanicsOnMalformedEmbeddedElement in
			// mongo_debug_test.go for the deterministic reproducer and full
			// root-cause/reachability analysis (confirmed NOT reachable
			// through any real driver-internal caller or through keyorix,
			// because every such malformed element also fails
			// Document.Validate() for the identical underlying reason, and
			// every real caller validates first). Left out of this fuzz
			// loop specifically so re-running it doesn't immediately halt
			// on that already-understood, already-gated finding — this
			// branch now stays scoped to the realistic, actually-reachable
			// production gate below.
			return
		}

		// This exact call sequence mirrors operation.go's decodeResult:
		// only reached once Validate() has passed.
		_ = driver.ExtractErrorFromServerResponse(doc)

		// Mirrors x/mongo/driver/batch_cursor.go's own multi-segment Lookup
		// usage (response.Lookup("cursor", "id") /
		// response.Lookup("cursor", "nextBatch")) — not reachable from
		// keyorix's actual createUser/dropUser/updateUser call sites (which
		// never run a cursor-returning command), but a legitimate part of
		// the driver's own server-response-parsing surface and a
		// structurally different traversal (recursive multi-key Lookup)
		// than ExtractErrorFromServerResponse's single-key lookups.
		idVal := doc.Lookup("cursor", "id")
		_, _ = idVal.Int64OK()
		batchVal := doc.Lookup("cursor", "nextBatch")
		if arr, ok := batchVal.ArrayOK(); ok {
			_, _ = arr.Values()
		}
	})
}

// ---- 3. OP_MSG wire-protocol framing, driven through a real mongo.Client.

// fuzzConn is a minimal mnet.ReadWriteCloser + mnet.Describer that returns a
// single fuzzer-controlled raw wire message once, then EOF. Modeled on
// x/mongo/driver/drivertest's own (unexported) MockDeployment connection
// type, rewritten here so the response bytes can be arbitrary/malformed
// rather than always a cleanly bson.Marshal-ed bson.D (drivertest's
// AddResponses API only accepts bson.D, which always marshals to
// well-formed BSON — insufficient for fuzzing malformed wire bytes).
type fuzzConn struct {
	resp []byte
	sent bool
}

var (
	_ mnet.ReadWriteCloser = (*fuzzConn)(nil)
	_ mnet.Describer       = (*fuzzConn)(nil)
)

func (c *fuzzConn) Write(context.Context, []byte) error { return nil }

func (c *fuzzConn) Read(context.Context) ([]byte, error) {
	if c.sent {
		// A second read (e.g. a retry attempt) gets a network-style error
		// rather than blocking forever or replaying — bounds the harness
		// without masking a first-response bug.
		return nil, errFuzzConnExhausted
	}
	c.sent = true
	return c.resp, nil
}

var errFuzzConnExhausted = &fuzzConnError{}

type fuzzConnError struct{}

func (*fuzzConnError) Error() string { return "fuzzConn: no more responses" }

func (c *fuzzConn) Close() error                    { return nil }
func (c *fuzzConn) Description() description.Server { return drivertest.MockDescription }
func (c *fuzzConn) ID() string                      { return "fuzz-conn" }
func (c *fuzzConn) DriverConnectionID() int64       { return 0 }
func (c *fuzzConn) ServerConnectionID() *int64      { id := int64(1); return &id }
func (c *fuzzConn) Address() address.Address        { return address.Address("127.0.0.1:27017") }
func (c *fuzzConn) Stale() bool                     { return false }
func (c *fuzzConn) OIDCTokenGenID() uint64          { return 0 }
func (c *fuzzConn) SetOIDCTokenGenID(uint64)        {}

// zeroRTTMonitor is a trivial driver.RTTMonitor — the real implementation
// (internal/csot.ZeroRTTMonitor) lives under mongo-driver's internal/ and
// isn't importable from an external module.
type zeroRTTMonitor struct{}

func (zeroRTTMonitor) EWMA() time.Duration { return 0 }
func (zeroRTTMonitor) Min() time.Duration  { return 0 }
func (zeroRTTMonitor) Stats() string       { return "" }

// fuzzDeployment implements driver.Deployment/driver.Server/driver.Connector/
// driver.Disconnector/driver.Subscriber, bypassing topology selection,
// connection pooling, and the hello/SDAM handshake entirely — the same
// bypass x/mongo/driver/drivertest.MockDeployment uses (see its doc
// comment). A real mongo.Client driven this way still runs its full
// command-encoding/response-decoding logic (createCommand, createWireMessage,
// readWireMessage, decodeResult, ExtractErrorFromServerResponse,
// mongo.CommandError construction) against our connection — only the
// network/handshake plumbing is stubbed.
type fuzzDeployment struct {
	conn *fuzzConn
}

var (
	_ driver.Deployment   = (*fuzzDeployment)(nil)
	_ driver.Server       = (*fuzzDeployment)(nil)
	_ driver.Connector    = (*fuzzDeployment)(nil)
	_ driver.Disconnector = (*fuzzDeployment)(nil)
	_ driver.Subscriber   = (*fuzzDeployment)(nil)
)

func (d *fuzzDeployment) SelectServer(context.Context, description.ServerSelector) (driver.Server, error) {
	return d, nil
}
func (d *fuzzDeployment) Kind() description.TopologyKind           { return description.TopologyKindSingle }
func (d *fuzzDeployment) GetServerSelectionTimeout() time.Duration { return 2 * time.Second }
func (d *fuzzDeployment) Connection(context.Context) (*mnet.Connection, error) {
	return mnet.NewConnection(d.conn), nil
}
func (d *fuzzDeployment) RTTMonitor() driver.RTTMonitor    { return zeroRTTMonitor{} }
func (d *fuzzDeployment) Connect() error                   { return nil }
func (d *fuzzDeployment) Disconnect(context.Context) error { return nil }
func (d *fuzzDeployment) Subscribe() (*driver.Subscription, error) {
	ch := make(chan description.Topology, 1)
	ch <- description.Topology{}
	return &driver.Subscription{Updates: ch}, nil
}
func (d *fuzzDeployment) Unsubscribe(*driver.Subscription) error { return nil }

// buildOpMsgWireMessage assembles a raw wire message the same way
// x/mongo/driver/drivertest's connection.Read does (AppendHeaderStart +
// AppendMsgFlags + AppendMsgSectionType + document bytes + UpdateLength),
// except the document bytes and the final recorded length are both
// independently fuzzer-controlled rather than always self-consistent.
func buildOpMsgWireMessage(msgFlags uint32, sectionType byte, lengthDelta int32, applyDelta bool, doc []byte) []byte {
	var dst []byte
	idx, dst := wiremessage.AppendHeaderStart(dst, wiremessage.NextRequestID(), 0, wiremessage.OpMsg)
	dst = wiremessage.AppendMsgFlags(dst, wiremessage.MsgFlag(msgFlags))
	dst = append(dst, sectionType)
	dst = append(dst, doc...)
	trueLen := int32(len(dst[idx:]))
	if applyDelta {
		trueLen += lengthDelta
	}
	dst = bsoncore.UpdateLength(dst, idx, trueLen)
	return dst
}

func FuzzMongoRunCommandWireResponse(f *testing.F) {
	okDoc, _ := bson.Marshal(bson.D{{Key: "ok", Value: 1}})
	errDoc, _ := bson.Marshal(bson.D{
		{Key: "ok", Value: 0},
		{Key: "errmsg", Value: "User \"kx_dyn_abc@admin\" already exists"},
		{Key: "code", Value: int32(51003)},
		{Key: "codeName", Value: "Location51003"},
	})
	userNotFoundDoc, _ := bson.Marshal(bson.D{
		{Key: "ok", Value: 0},
		{Key: "errmsg", Value: "User 'x@admin' not found"},
		{Key: "code", Value: int32(11)},
		{Key: "codeName", Value: "UserNotFound"},
	})

	// sectionType 0 == wiremessage.SingleDocument, the only section type a
	// well-formed command reply uses.
	f.Add(uint32(0), uint8(0), int32(0), false, okDoc)
	f.Add(uint32(0), uint8(0), int32(0), false, errDoc)
	f.Add(uint32(0), uint8(0), int32(0), false, userNotFoundDoc)
	f.Add(uint32(0), uint8(1), int32(0), false, okDoc)                 // DocumentSequence section type
	f.Add(uint32(0), uint8(99), int32(0), false, okDoc)                // unknown section type
	f.Add(uint32(0xFFFFFFFF), uint8(0), int32(0), false, okDoc)        // garbage flags (moreToCome et al set)
	f.Add(uint32(0), uint8(0), int32(1000000), true, okDoc)            // declared length far exceeds actual bytes
	f.Add(uint32(0), uint8(0), int32(-1000000), true, okDoc)           // declared length far short of / negative vs actual
	f.Add(uint32(0), uint8(0), int32(0), false, []byte{})              // zero-length document body
	f.Add(uint32(0), uint8(0), int32(0), false, []byte{0, 0, 0, 0, 0}) // doc claims length 0 (invalid, <5)

	f.Fuzz(func(t *testing.T, msgFlags uint32, sectionTypeRaw uint8, lengthDelta int32, applyDelta bool, doc []byte) {
		if len(doc) > 32768 {
			return
		}

		wm := buildOpMsgWireMessage(msgFlags, sectionTypeRaw, lengthDelta, applyDelta, doc)

		conn := &fuzzConn{resp: wm}
		dep := &fuzzDeployment{conn: conn}
		opts := options.Client()
		opts.Deployment = dep

		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("mongo RunCommand path panicked (msgFlags=%d sectionType=%d lengthDelta=%d applyDelta=%v doc=%x): %v",
						msgFlags, sectionTypeRaw, lengthDelta, applyDelta, doc, r)
				}
			}()

			client, err := mongo.Connect(opts)
			if err != nil {
				return
			}
			defer func() { _ = client.Disconnect(context.Background()) }()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			// The exact call shape keyorix's MongoEngine.Issue makes.
			cmd := bson.D{
				{Key: "createUser", Value: "kx_dyn_fuzztest"},
				{Key: "pwd", Value: "fuzzpassword"},
				{Key: "roles", Value: bson.A{}},
			}
			_ = client.Database("admin").RunCommand(ctx, cmd).Err()
		}()

		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Fatalf("RunCommand did not return for msgFlags=%d sectionType=%d lengthDelta=%d applyDelta=%v len(doc)=%d",
				msgFlags, sectionTypeRaw, lengthDelta, applyDelta, len(doc))
		}
	})
}
