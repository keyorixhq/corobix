// Fuzz harness for github.com/jackc/pgx/v5 — the PostgreSQL wire-protocol
// client keyorix's dynamic-secrets (internal/dynamic/postgres.go) and
// rotation (internal/rotation/postgres.go) engines use to connect, via an
// operator-configured admin DSN, to a TARGET Postgres server and run DDL
// (CREATE ROLE / ALTER ROLE / DROP ROLE). Version pinned to keyorix go.mod
// (v5.11.0).
//
// Trust-model note (see harnesses/libs/postgres-review-notes.md for the
// full writeup): the target Postgres server is NOT keyorix's own trusted
// infrastructure — it is whatever database the operator points a dynamic
// secrets/rotation backend at, which realistically includes a customer's
// own database. If that target is ever compromised, or an attacker can
// interpose on the connection (the G48 DNS-rebinding hardening in
// dialPostgres exists precisely because keyorix does not assume the
// resolved target is benign), a malicious "Postgres server" can send
// pgx's client-side wire-protocol parser (pgproto3.Frontend / pgconn /
// pgx.Rows) arbitrary crafted responses. That parser is the front line
// with no keyorix-side filter, matching this campaign's standing
// "UNTRUSTED bytes" framing for every target in this file.
//
// Two fuzz targets:
//
//   - FuzzPostgresFrontendReceive: generic message-framing fuzzing directly
//     against pgproto3.Frontend.Receive() (mirrors pgx's own upstream
//     pgproto3.FuzzFrontend, included here for a from-scratch positive
//     control and because keyorix's own campaign convention is to build and
//     run its own harness rather than rely on a claim that upstream fuzzing
//     exists).
//   - FuzzPostgresRowDescValueMismatch: a structured, protocol-sequence-level
//     target that drives a REAL pgx.Conn (via net.Pipe, no live Postgres
//     needed) through a full connection handshake and a simple-protocol
//     query, from a minimal fake server built with pgproto3.Backend. The
//     fake server is fuzzed to send a RowDescription claiming N columns
//     followed by a DataRow carrying M != N values — vulnerability class
//     (c) from the assignment ("declared shape vs actual shape" mismatch).
//     This exercises the actual pgx.Rows.Next()/Values()/Scan() code path,
//     which the low-level per-message decoder fuzzing above cannot reach
//     (RowDescription and DataRow are decoded independently of each other).
package libsfuzz

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
)

// ---- pgx/pgproto3: generic backend-message framing (length-prefix fuzzing,
// vulnerability class (a)). Positive control / from-scratch analogue of
// pgproto3's own upstream FuzzFrontend.
func FuzzPostgresFrontendReceive(f *testing.F) {
	// Seeds: genuinely valid, length-correct messages of several types,
	// plus a couple of hand-crafted length-prefix lies.
	f.Add(byte('Z'), uint32(5), []byte{'I'})                                      // valid ReadyForQuery
	f.Add(byte('Z'), uint32(5), []byte{'I', 'X', 'X', 'X', 'X', 'X'})             // extra body, valid length
	f.Add(byte('E'), uint32(14), []byte("SERROR\x00Mtest\x00\x00"))               // valid ErrorResponse
	f.Add(byte('T'), uint32(6), []byte{0, 0})                                     // valid empty RowDescription
	f.Add(byte('D'), uint32(6), []byte{0, 0})                                     // valid empty DataRow
	f.Add(byte('D'), uint32(0xFFFFFFFF), []byte{0, 1, 0, 0, 0, 3, 'a', 'b', 'c'}) // huge claimed length
	f.Add(byte('T'), uint32(4), []byte{})                                         // length == 4 (zero-length body) but type expects data
	f.Add(byte('N'), uint32(1), []byte{})                                         // length < 4 (invalid per protocol)
	f.Fuzz(func(t *testing.T, msgType byte, msgLen uint32, body []byte) {
		// Bound the corpus so the harness can't hang forever waiting for
		// bytes a real io.Reader would never supply, and so a single
		// iteration can't allocate unbounded memory.
		if len(body) > 4096 {
			return
		}

		var encoded []byte
		encoded = append(encoded, msgType)
		encoded = append(encoded, byte(msgLen>>24), byte(msgLen>>16), byte(msgLen>>8), byte(msgLen))
		encoded = append(encoded, body...)

		r := &boundedReader{data: encoded}
		w := &discardWriter{}
		fe := pgproto3.NewFrontend(r, w)

		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() {
				if rec := recover(); rec != nil {
					t.Errorf("pgproto3.Frontend.Receive panicked on msgType=%q msgLen=%d body=%x: %v", msgType, msgLen, body, rec)
				}
			}()
			// Not checking anything other than no panic and no hang — Receive
			// itself is expected to error out on malformed input.
			_, _ = fe.Receive()
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("pgproto3.Frontend.Receive did not return for msgType=%q msgLen=%d len(body)=%d", msgType, msgLen, len(body))
		}
	})
}

// boundedReader serves a fixed byte slice and then returns io.EOF — unlike
// bytes.Buffer/bytes.Reader wired through Frontend's chunkReader this never
// blocks, so a msgLen that promises more bytes than are actually present
// surfaces as EOF instead of hanging.
type boundedReader struct {
	data []byte
	pos  int
}

func (r *boundedReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// ---- pgx: end-to-end RowDescription/DataRow field-count mismatch
// (vulnerability class (c)), driven through a real pgx.Conn talking to an
// in-process fake server over net.Pipe. No live Postgres required.
func FuzzPostgresRowDescValueMismatch(f *testing.F) {
	// NOTE: (3, 1) and (255, 0) are also confirmed triggers of the exact
	// same rows.go:322 bug (see postgres_debug_test.go and
	// postgres-review-notes.md) but are deliberately NOT added as f.Add
	// seeds here: go test -fuzz treats a failing seed as an immediate halt
	// during corpus replay, which would prevent `go test -fuzz` from ever
	// reaching its actual mutation phase. The fuzzer independently
	// rediscovers this bug class from the non-crashing seeds alone within
	// its first handful of executions (see the fuzzing run log in the final
	// report) — this comment intentionally records the omitted cases so
	// they aren't lost. A go vet/lint pass over this file should not
	// "helpfully" re-add them.
	f.Add(uint8(1), uint8(3)) // more values than declared columns (safe)
	f.Add(uint8(0), uint8(0)) // both empty (safe)
	f.Add(uint8(5), uint8(5)) // matching (must round-trip correctly)
	f.Add(uint8(0), uint8(1)) // zero columns, one value (safe)
	f.Fuzz(func(t *testing.T, fieldCountRaw, valueCountRaw uint8) {
		// Cap so a fuzzed run can't spend all its time building huge
		// messages; the shape (mismatch or not) is what's under test, not
		// the absolute size.
		fieldCount := int(fieldCountRaw % 64)
		valueCount := int(valueCountRaw % 64)

		clientConn, serverConn := net.Pipe()

		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			runFakePostgresServer(serverConn, fieldCount, valueCount)
		}()

		cfg, err := pgx.ParseConfig("postgres://user:pass@fakehost:5432/db?sslmode=disable&connect_timeout=2")
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		cfg.DialFunc = func(_ context.Context, _, _ string) (net.Conn, error) {
			return clientConn, nil
		}
		cfg.LookupFunc = func(_ context.Context, _ string) ([]string, error) {
			return []string{"127.0.0.1"}, nil
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		func() {
			defer func() {
				if rec := recover(); rec != nil {
					t.Errorf("panic with fieldCount=%d valueCount=%d: %v", fieldCount, valueCount, rec)
				}
			}()

			conn, err := pgx.ConnectConfig(ctx, cfg)
			if err != nil {
				return
			}
			defer conn.Close(ctx)

			rows, err := conn.Query(ctx, "SELECT fuzz")
			if err != nil {
				return
			}
			defer rows.Close()

			for rows.Next() {
				// This is the exact call under test: a malicious server's
				// RowDescription/DataRow field-count mismatch must not
				// panic here.
				_, _ = rows.Values()
			}
		}()

		clientConn.Close()
		<-serverDone
	})
}

// runFakePostgresServer plays just enough of the server side of the wire
// protocol for pgx.ConnectConfig + a SimpleProtocol Query to complete: it
// answers the startup handshake with AuthenticationOk (trust auth, no
// password required) and then responds to the client's Query with a
// RowDescription claiming fieldCount columns followed by a DataRow
// carrying valueCount values — independently controlled, so the two can
// (and, most of the corpus, do) disagree.
func runFakePostgresServer(conn net.Conn, fieldCount, valueCount int) {
	defer conn.Close()
	be := pgproto3.NewBackend(conn, conn)

	if _, err := be.ReceiveStartupMessage(); err != nil {
		return
	}

	be.Send(&pgproto3.AuthenticationOk{})
	be.Send(&pgproto3.ParameterStatus{Name: "server_version", Value: "16.0"})
	be.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"})
	// pgx's simple-protocol query path refuses to run at all unless the
	// server has reported standard_conforming_strings=on (it can't safely
	// escape string literals otherwise) — required for our fake handshake
	// to reach the RowDescription/DataRow exchange under test at all.
	be.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
	be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 1}})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if err := be.Flush(); err != nil {
		return
	}

	// Expect the client's simple-protocol Query message. We don't care what
	// it says — the fake server always answers with the fuzzed shape.
	if _, err := be.Receive(); err != nil {
		return
	}

	fields := make([]pgproto3.FieldDescription, fieldCount)
	for i := range fields {
		fields[i] = pgproto3.FieldDescription{
			Name:         []byte(fmt.Sprintf("col%d", i)),
			DataTypeOID:  25, // text
			DataTypeSize: -1,
			Format:       0,
		}
	}
	be.Send(&pgproto3.RowDescription{Fields: fields})

	values := make([][]byte, valueCount)
	for i := range values {
		values[i] = []byte("v")
	}
	be.Send(&pgproto3.DataRow{Values: values})
	be.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	_ = be.Flush()

	// Drain whatever the client sends next (e.g. Terminate) so it doesn't
	// block on a write the server never reads.
	for {
		if _, err := be.Receive(); err != nil {
			return
		}
	}
}
