// Fuzz harness for github.com/go-sql-driver/mysql — the MySQL wire-protocol
// client keyorix's dynamic-secrets (internal/dynamic/mysql.go) and rotation
// (internal/rotation/mysql.go) engines use to connect, via an
// operator-configured admin DSN, to a TARGET MySQL server and run DDL
// (CREATE USER / ALTER USER / DROP USER). Version pinned to keyorix go.mod
// (v1.10.1).
//
// Trust-model note (mirrors harnesses/libs/postgres-review-notes.md's
// framing for jackc/pgx/v5, applied to MySQL): the target MySQL server is
// NOT keyorix's own trusted infrastructure — it is whatever database the
// operator points a dynamic-secrets/rotation backend at, which realistically
// includes a customer's own (possibly compromised) database, or one
// reachable via DNS rebinding (see the G48 hardening in
// internal/dynamic/mysql.go's openMySQL / netutil.Dialer). If that target
// sends malicious/malformed wire-protocol responses, go-sql-driver/mysql's
// client-side parser is the front line with no keyorix-side filter.
//
// UNLIKE the pgx pass (whose two real call sites only ever call
// conn.Exec()), keyorix's MySQL engine genuinely calls Query(), not just
// Exec(): internal/dynamic/mysql.go's killUserConnections runs
//
//	db.QueryContext(ctx, "SELECT id FROM information_schema.processlist WHERE user = ?", user)
//
// against the SAME untrusted admin-DSN target, then Scans each row's `id`.
// Because this call passes an argument and keyorix never sets
// cfg.InterpolateParams (defaults to false), go-sql-driver/mysql does NOT
// send it as a plain text COM_QUERY — database/sql's driver.Queryer path
// returns driver.ErrSkip for a query with args when InterpolateParams is
// off (connection.go's query()), so database/sql falls back to the
// **prepared-statement / binary protocol**: COM_STMT_PREPARE, then
// COM_STMT_EXECUTE, then binaryRows.readRow decodes the result using the
// binary row format (a NULL-bitmap + per-column binary/length-encoded
// values), NOT the text row format. This was confirmed empirically while
// building this harness (see mysql-review-notes.md) — an earlier draft
// wrongly assumed the text protocol and got "malformed packet" until the
// fake server was rewritten to speak COM_STMT_PREPARE/COM_STMT_EXECUTE.
//
// Two DISTINCT source-level findings, both reachable from
// killUserConnections's real call shape (see mysql-review-notes.md for the
// full writeup):
//
// Finding A — readLengthEncodedInteger (utils.go) does not bounds-check its
// multi-byte prefixes before indexing:
//
//	case 0xfc: return uint64(binary.LittleEndian.Uint16(b[1:])), false, 3
//	case 0xfd: return uint64(getUint24(b[1:])), false, 4
//	case 0xfe: return uint64(binary.LittleEndian.Uint64(b[1:])), false, 9
//
// binary.LittleEndian.Uint16/Uint64 and getUint24 all index their argument
// directly with no length check of their own (that's the caller's job) — so
// if a length-encoding prefix byte (0xfc/0xfd/0xfe) is followed by FEWER
// bytes than the encoding requires (2, 3, or 8 respectively), this panics
// with "index out of range" instead of returning an error. Reachable from:
// readResultSetHeaderPacket (the column-count packet, shared by BOTH the
// text and binary/prepared-statement protocols — see statement.go:68,118
// which call the identical function), readColumns' variable-length-string
// fields, textRows.readRow's per-value decode, AND binaryRows.readRow's
// VARCHAR/BLOB/string-typed column decode (packets.go:1376, the same
// readLengthEncodedString helper). See FuzzMySQLResultSetHeaderPacket,
// FuzzMySQLRowValuePacket (text protocol), and FuzzMySQLBinaryRowPacket
// (binary protocol — the one matching killUserConnections exactly).
//
// Finding B — binaryRows.readRow (packets.go:1298-1300) computes the
// NULL-bitmap slice from the DECLARED column count alone, never checking it
// against the packet actually received:
//
//	pos := 1 + (len(dest)+7+2)>>3
//	nullMask := data[1:pos]
//
// `len(dest)` is the client's own cached column count from the prepared
// statement's metadata — entirely server-controlled at Prepare() time, but
// fixed for the lifetime of that statement. If a later COM_STMT_EXECUTE
// response's row packet is shorter than that column count requires for its
// NULL-bitmap (e.g. the target sends a genuinely tiny/truncated row), `data[1:pos]`
// panics with "slice bounds out of range" — a 1-byte row packet is enough
// to trigger it for a single-column statement. This is the closest MySQL
// analogue of the pgx RowDescription/DataRow field-count mismatch bug this
// campaign has been checking for on every wire-protocol client: a declared
// shape (column count, fixed at Prepare time) vs. the actual bytes present
// in one specific response, with no re-validation at decode time. See
// FuzzMySQLBinaryRowPacket.
//
// Two MORE distinct findings surfaced empirically while hand-picking seed
// bytes for the targets below (each seed was replayed via `go test -run
// FuzzMySQLXxx -v`, which runs every f.Add entry as a subtest, BEFORE any
// live fuzzing — see each Fuzz function's own seed-list comment for the
// exact sequences and where they were removed from the corpus):
//
// Finding C — several OK/ERR/EOF packet handlers assume a MINIMUM packet
// length for their type without checking `len(data)` first, and panic
// instead of returning an error on a genuinely short packet whose first
// byte nonetheless matches that type's indicator:
//   - C1: handleOkPacket (packets.go ~677-692) panics on a 1-byte OK packet
//     (just 0x00): `data[1+n:]` for the insert-id field slices past the end
//     once the affected-rows field's own read consumed the (nonexistent)
//     remaining byte.
//   - C2: handleErrorPacket (packets.go ~620) panics on an ERR packet
//     shorter than 4 bytes: `data[3] == 0x23` indexes past the end.
//   - C3: textRows.readRow's/binaryRows.readRow's classic-EOF branch
//     (packets.go ~829, ~1278) panics on an EOF-shaped row packet (first
//     byte 0xfe) shorter than 4 bytes: `readStatus(data[3:])` slices past
//     the end.
//
// Finding D — readResultSetHeaderPacket returns a fully attacker-controlled,
// UNVALIDATED column count (readLengthEncodedInteger can return any value up
// to 2^64-1 via the 0xfe 8-byte encoding) that flows straight into
// readColumns' `columns := make([]mysqlField, count)` with no upper-bound
// sanity check. A single crafted 9-byte header packet (0xfe followed by 8
// bytes decoding to a huge column count) crashes the client with
// "makeslice: len out of range" — no truncation or malformed sub-structure
// needed at all, just an internally-consistent, fully-valid-per-format but
// absurd declared value. This is arguably the simplest, highest-severity
// finding in this pass: ONE packet, valid by the length-encoding's own
// rules, crashes the client on the very first response after ANY query
// (including killUserConnections's), regardless of protocol variant.
//
// A sixth, distinct bounds-check gap was found by reading (not independently
// fuzzed here — out of scope for this pass's time budget, see
// mysql-review-notes.md section 4): readColumns (packets.go:704) reads a
// column-definition packet's fixed trailer (filler/charset/length/fieldType/
// flags/decimals, 10 bytes) via direct offsets (data[pos], data[pos:pos+4],
// ...) with no length check after the four variable-length strings it
// skips/reads — a column-definition packet whose variable-length fields
// consume the whole packet, leaving fewer than 10 trailer bytes, would
// panic the same way.
//
// Three fuzz targets, mirroring the pgx harness's two-tier design (generic
// framing vs. a structural, protocol-sequence-level target), extended here
// to cover both MySQL result-set protocol variants:
//
//   - FuzzMySQLResultSetHeaderPacket: real *sql.DB (mysql.Config.DialFunc
//     rewired to a net.Pipe(), no live MySQL needed) through a full v10
//     handshake and a real, non-parameterized Query() (text protocol), then
//     the fake server answers with a fuzzed column-count/header packet body
//     — Finding A via the code path shared by both protocols.
//   - FuzzMySQLRowValuePacket: same text-protocol setup, but sends a
//     KNOWN-VALID header + column-definition + EOF (1 text column), then
//     fuzzes the ROW packet's raw bytes — Finding A via textRows.readRow.
//   - FuzzMySQLBinaryRowPacket: drives the EXACT wire shape
//     killUserConnections uses — COM_STMT_PREPARE then COM_STMT_EXECUTE —
//     with a known-valid prepare exchange and a known-valid EXECUTE
//     header+column-definition+EOF, then fuzzes the EXECUTE response's row
//     packet bytes. Exercises both Finding A (VARCHAR value decode) and
//     Finding B (NULL-bitmap slice) via binaryRows.readRow — the actual
//     function killUserConnections's rows.Scan(&id) loop drives in
//     production.
//
// TestMySQLPositiveControlRoundTrip is the required positive control: a
// deterministic (non-fuzzed) test proving the fake server's valid baseline
// round-trips killUserConnections's EXACT query shape (with the `?`
// placeholder and one arg, i.e. the real prepared-statement/binary-protocol
// path) through a real *sql.DB before any malformed variant is fuzzed.
package libsfuzz

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// ---- Minimal raw MySQL packet framing (3-byte little-endian length + 1-byte
// sequence number + body), independent of the driver's own unexported
// packet helpers, since this harness lives outside the mysql package.

func readRawPacket(conn net.Conn) (seq byte, body []byte, err error) {
	hdr := make([]byte, 4)
	if _, err := readFull(conn, hdr); err != nil {
		return 0, nil, err
	}
	length := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	seq = hdr[3]
	body = make([]byte, length)
	if length > 0 {
		if _, err := readFull(conn, body); err != nil {
			return 0, nil, err
		}
	}
	return seq, body, nil
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func writeRawPacket(conn net.Conn, seq byte, body []byte) error {
	hdr := []byte{byte(len(body)), byte(len(body) >> 8), byte(len(body) >> 16), seq}
	if _, err := conn.Write(hdr); err != nil {
		return err
	}
	if len(body) > 0 {
		if _, err := conn.Write(body); err != nil {
			return err
		}
	}
	return nil
}

// buildHandshakeV10Body constructs a Protocol::HandshakeV10 packet body
// (see readHandshakePacket in the driver's packets.go) advertising
// CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH |
// CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA | CLIENT_MYSQL, but deliberately
// NOT CLIENT_DEPRECATE_EOF, so the driver uses the classic EOF-terminated
// result-set framing (matching readColumns'/readRow's skipEof() calls).
func buildHandshakeV10Body() []byte {
	const (
		capMySQL                  = 1 << 0
		capProtocol41             = 1 << 9
		capSecureConn             = 1 << 15
		capPluginAuth             = 1 << 19
		capPluginAuthLenEncClient = 1 << 21
	)
	caps := uint32(capMySQL | capProtocol41 | capSecureConn | capPluginAuth | capPluginAuthLenEncClient)

	var b []byte
	b = append(b, 10)                       // protocol version
	b = append(b, []byte("8.0.34-fake")...) // server version
	b = append(b, 0)                        // NUL terminator
	b = append(b, 1, 0, 0, 0)               // connection id (LE)
	scramble := make([]byte, 20)
	for i := range scramble {
		scramble[i] = byte('a' + i%26)
	}
	b = append(b, scramble[:8]...)                    // auth-plugin-data-part-1
	b = append(b, 0)                                  // filler
	b = append(b, byte(caps), byte(caps>>8))          // capability flags lower 2 bytes
	b = append(b, 0x21)                               // character set (utf8_general_ci)
	b = append(b, 0x02, 0x00)                         // status flags (SERVER_STATUS_AUTOCOMMIT)
	b = append(b, byte(caps>>16), byte(caps>>24))     // capability flags upper 2 bytes
	b = append(b, 21)                                 // length of auth-plugin-data (8+13)
	b = append(b, 0, 0, 0, 0, 0, 0)                   // reserved (6 bytes)
	b = append(b, 0, 0, 0, 0)                         // reserved (4 bytes; MariaDB extended caps slot)
	b = append(b, scramble[8:]...)                    // auth-plugin-data-part-2 (12 bytes)
	b = append(b, 0)                                  // NUL terminator of part-2 (13th byte)
	b = append(b, []byte("mysql_native_password")...) // auth plugin name
	b = append(b, 0)                                  // NUL terminator
	return b
}

// okPacketBody builds a minimal OK packet body: header byte, 0-valued
// length-encoded affected-rows and last-insert-id, 2-byte status flags,
// 2-byte warning count.
func okPacketBody() []byte {
	return []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}
}

// eofBody builds a classic (pre-CLIENT_DEPRECATE_EOF) EOF packet body.
func eofBody() []byte {
	return []byte{0xfe, 0x00, 0x00, 0x02, 0x00}
}

// runHandshakeAndAuth plays the server side of the connection phase: sends
// HandshakeV10 (seq 0), reads the client's HandshakeResponse41 (seq 1,
// contents ignored — this harness does not validate credentials), and
// replies OK (seq 2).
func runHandshakeAndAuth(conn net.Conn) error {
	if err := writeRawPacket(conn, 0, buildHandshakeV10Body()); err != nil {
		return err
	}
	if _, _, err := readRawPacket(conn); err != nil {
		return err
	}
	return writeRawPacket(conn, 2, okPacketBody())
}

// buildColumnDefBody builds a valid MySQL column-definition packet body for
// a single VAR_STRING-typed column named `name` (decoded via
// readLengthEncodedString in both the text and binary row-decode paths).
func buildColumnDefBody(name string) []byte {
	var b []byte
	b = appendLenEncStr(b, "def") // catalog
	b = appendLenEncStr(b, "")    // schema
	b = appendLenEncStr(b, "")    // table
	b = appendLenEncStr(b, "")    // original table
	b = appendLenEncStr(b, name)  // name
	b = appendLenEncStr(b, "")    // original name
	b = append(b, 0)              // filler
	b = append(b, 0x21, 0x00)     // charset (+ skipped byte)
	b = append(b, 20, 0, 0, 0)    // column length (uint32 LE)
	b = append(b, 0xfd)           // field type: MYSQL_TYPE_VAR_STRING
	b = append(b, 0, 0)           // flags
	b = append(b, 0)              // decimals
	return b
}

func appendLenEncStr(b []byte, s string) []byte {
	b = append(b, byte(len(s))) // safe: all strings used here are < 251 bytes
	return append(b, s...)
}

// buildPrepareOKBody builds a COM_STMT_PREPARE success response body: OK
// indicator, 4-byte statement id, 2-byte column count, 2-byte param count,
// 1 reserved byte, 2-byte warning count (packets.go's readPrepareResultPacket).
func buildPrepareOKBody(stmtID uint32, colCount, paramCount uint16) []byte {
	b := []byte{0x00}
	b = append(b, byte(stmtID), byte(stmtID>>8), byte(stmtID>>16), byte(stmtID>>24))
	b = append(b, byte(colCount), byte(colCount>>8))
	b = append(b, byte(paramCount), byte(paramCount>>8))
	b = append(b, 0x00)       // reserved
	b = append(b, 0x00, 0x00) // warning count
	return b
}

// runFakePreparedServer plays the server side of the EXACT wire shape
// killUserConnections's `db.QueryContext(ctx, "...WHERE user = ?", user)`
// drives: a handshake, then COM_STMT_PREPARE (1 column, 1 param — content of
// the param/column-definition packets sent during PREPARE is irrelevant,
// since Prepare() only *counts* them via skipColumns(), never parses them),
// then COM_STMT_EXECUTE answered with a real column-definition (this one IS
// parsed, by the EXECUTE-time readColumns() call) and `rowBody` as the raw
// bytes of the one row packet under test.
func runFakePreparedServer(conn net.Conn, colName string, rowBody []byte) error {
	defer conn.Close()
	// A fuzzed row that itself happens to look like a valid EOF/ERR packet
	// makes the client stop reading after it (a legitimate, non-buggy
	// outcome) — this server would otherwise block forever on its own
	// unread trailing write, and a truncated/malformed row that DOES panic
	// the client leaves database/sql's deferred rows.Close() blocked in
	// mc.skipRows() waiting for a terminator this script never sends. Both
	// are harness artifacts, not driver bugs, so bound every I/O on this
	// conn and let Close() (via the deadline firing) unblock the client's
	// cleanup read instead of hanging the whole fuzz iteration.
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if err := runHandshakeAndAuth(conn); err != nil {
		return err
	}

	// COM_STMT_PREPARE
	if _, _, err := readRawPacket(conn); err != nil {
		return err
	}
	if err := writeRawPacket(conn, 1, buildPrepareOKBody(1, 1, 1)); err != nil {
		return err
	}
	// Parameter definition (content irrelevant — skipColumns() only counts
	// packets during Prepare(), never parses them) + EOF.
	if err := writeRawPacket(conn, 2, []byte{0x00}); err != nil {
		return err
	}
	if err := writeRawPacket(conn, 3, eofBody()); err != nil {
		return err
	}
	// Column definition sent during PREPARE (also just skipped) + EOF.
	if err := writeRawPacket(conn, 4, []byte{0x00}); err != nil {
		return err
	}
	if err := writeRawPacket(conn, 5, eofBody()); err != nil {
		return err
	}

	// COM_STMT_EXECUTE
	if _, _, err := readRawPacket(conn); err != nil {
		return err
	}
	if err := writeRawPacket(conn, 1, []byte{0x01}); err != nil { // header: 1 column
		return err
	}
	if err := writeRawPacket(conn, 2, buildColumnDefBody(colName)); err != nil { // REAL column def, parsed this time
		return err
	}
	if err := writeRawPacket(conn, 3, eofBody()); err != nil {
		return err
	}
	if err := writeRawPacket(conn, 4, rowBody); err != nil { // the row under test
		return err
	}
	if err := writeRawPacket(conn, 5, eofBody()); err != nil {
		return err
	}

	for {
		if _, _, err := readRawPacket(conn); err != nil {
			return nil
		}
	}
}

// pipeDialFunc returns a mysql.Config.DialFunc that hands back the given
// net.Conn exactly once, mirroring how the pgx harness rewires DialFunc to a
// net.Pipe() pair instead of dialing a real network.
func pipeDialFunc(conn net.Conn) func(ctx context.Context, network, addr string) (net.Conn, error) {
	used := false
	return func(_ context.Context, _, _ string) (net.Conn, error) {
		if used {
			return nil, fmt.Errorf("fake dial: pipe already consumed")
		}
		used = true
		return conn, nil
	}
}

func baseFakeConfig(t testing.TB, clientConn net.Conn) *mysql.Config {
	t.Helper()
	cfg, err := mysql.ParseDSN("fuzzuser:fuzzpass@tcp(127.0.0.1:3306)/")
	if err != nil {
		t.Fatalf("ParseDSN: %v", err)
	}
	cfg.DialFunc = pipeDialFunc(clientConn)
	cfg.AllowNativePasswords = true
	// Set explicitly so Connect() skips its internal
	// `SELECT @@max_allowed_packet` round trip (getSystemVar in
	// connection.go) — that hidden query would otherwise consume this
	// harness's single scripted result-set response before the query under
	// test ever gets sent, and would shrink mc.maxWriteSize to whatever
	// value the fake server's row happens to contain, corrupting framing
	// for every later packet. Discovered empirically while building this
	// harness (see mysql-review-notes.md).
	cfg.MaxAllowedPacket = 64 << 20
	return cfg
}

// runQueryRecoveringPanics drives db.QueryContext(query, args...) +
// rows.Next()/Scan() to completion, recovering (and reporting via
// t.Errorf, not a crash) any panic from the driver — the exact defect class
// under test. Bounded by an outer timeout so a protocol desync that causes
// a genuine hang (rather than a panic) fails loudly instead of hanging the
// fuzzer forever.
func runQueryRecoveringPanics(t *testing.T, db *sql.DB, label, query string, args ...any) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("panic driving query (%s): %v", label, r)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		rows, err := db.QueryContext(ctx, query, args...)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var v any
			_ = rows.Scan(&v)
		}
		_ = rows.Err()
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("query did not return (%s) — possible hang, not just panic", label)
	}
}

// killUserConnectionsQuery is the exact query text
// internal/dynamic/mysql.go's killUserConnections uses.
const killUserConnectionsQuery = "SELECT id FROM information_schema.processlist WHERE user = ?"

// ---- Target 1: fuzz the column-count/header packet — the very first packet
// the driver reads after issuing a query (readResultSetHeaderPacket). Uses
// the TEXT protocol (no query args) since this function is shared,
// byte-for-byte, with the binary/prepared-statement protocol
// (statement.go:68,118) — Finding A reproduces identically either way, and
// the text protocol is simpler to script for this specific packet.
// NOTE on omitted seeds: go test -fuzz replays the seed corpus before
// mutating, and treats a failing seed as an immediate halt — so this list
// deliberately contains only BYTE SEQUENCES CONFIRMED SAFE (verified via
// `go test -run FuzzMySQLResultSetHeaderPacket -v`, which runs every f.Add
// entry as a subtest). Every crashing sequence found while building this
// harness is recorded here instead of added, mirroring
// harnesses/libs/postgres_fuzz_test.go's FuzzPostgresRowDescValueMismatch
// convention — the live fuzzer independently rediscovers all of them from
// the seeds below within its first handful of executions (see the fuzzing
// run log in the final report):
//
//	{0x00}                          -> handleOkPacket panics: a 1-byte OK
//	                                    packet has no room for both the
//	                                    affected-rows AND insert-id
//	                                    length-encoded integers, so
//	                                    data[1+n:] slices past the end
//	                                    (Finding C1, packets.go ~677-692).
//	{0xff, 0x01, 0x00}              -> handleErrorPacket panics:
//	                                    `data[3] == 0x23` indexes past the
//	                                    end of a <4-byte ERR packet
//	                                    (Finding C2, packets.go ~620).
//	{0xfc}, {0xfc, 0x05}            -> Finding A: truncated 2-byte length
//	                                    prefix.
//	{0xfd}, {0xfd, 0x01, 0x02}      -> Finding A: truncated 3-byte length
//	                                    prefix.
//	{0xfe}                          -> Finding A: truncated 8-byte length
//	                                    prefix (0 of 8 bytes present).
//	{0xfe, 1,2,3,4,5,6,7}           -> Finding A: truncated 8-byte length
//	                                    prefix (7 of 8 bytes present).
//	{0xfe, 1,2,3,4,5,6,7,8}         -> Finding D: a FULLY VALID 8-byte
//	                                    length encoding is itself a bug —
//	                                    it decodes to an attacker-chosen
//	                                    uint64 column count with NO upper
//	                                    bound, which readColumns then
//	                                    passes straight to
//	                                    make([]mysqlField, count) ->
//	                                    "makeslice: len out of range"
//	                                    panic for any huge value.
func FuzzMySQLResultSetHeaderPacket(f *testing.F) {
	f.Add([]byte{0x01})                   // valid: column count 1 (single-byte encoding)
	f.Add([]byte{0xfa})                   // valid: column count 250 (single-byte boundary)
	f.Add([]byte{0xfb})                   // iLocalInFile — safe (handleInFileRequest errors, doesn't panic)
	f.Add([]byte{0xfc, 0x05, 0x00})       // valid: 2-byte length present (5)
	f.Add([]byte{0xfd, 0x01, 0x02, 0x03}) // valid: 3-byte length present
	f.Add([]byte{})                       // empty packet body (readPacket's own pktLen==0 guard errors cleanly)

	f.Fuzz(func(t *testing.T, headerBody []byte) {
		if len(headerBody) > 32 {
			return
		}

		clientConn, serverConn := net.Pipe()
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			defer serverConn.Close()
			_ = serverConn.SetDeadline(time.Now().Add(4 * time.Second))
			if err := runHandshakeAndAuth(serverConn); err != nil {
				return
			}
			if _, _, err := readRawPacket(serverConn); err != nil { // COM_QUERY
				return
			}
			if err := writeRawPacket(serverConn, 1, headerBody); err != nil {
				return
			}
			// Drain whatever the client sends next so it never blocks on a
			// write we don't read (e.g. COM_QUIT on db.Close()).
			for {
				if _, _, err := readRawPacket(serverConn); err != nil {
					return
				}
			}
		}()

		cfg := baseFakeConfig(t, clientConn)
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatalf("NewConnector: %v", err)
		}
		db := sql.OpenDB(connector)
		defer db.Close()

		runQueryRecoveringPanics(t, db, fmt.Sprintf("header=%x", headerBody), "SELECT id FROM information_schema.processlist")

		clientConn.Close()
		<-serverDone
	})
}

// ---- Target 2: fuzz the ROW packet in the TEXT protocol — sent after a
// KNOWN-VALID header + column-definition + EOF (1 text column), exercising
// textRows.readRow (packets.go:809) via Finding A and Finding C3.
//
// NOTE on omitted seeds (see the identical rationale on
// FuzzMySQLResultSetHeaderPacket): confirmed CRASHING sequences, not added
// as seeds, rediscovered by the fuzzer itself instead:
//
//	{0xfc}, {0xfc, 0x05}       -> Finding A (truncated 2-byte length prefix).
//	{0xfd}, {0xfd, 0x01, 0x02} -> Finding A (truncated 3-byte length prefix).
//	{0xfe}                     -> Finding C3, NOT Finding A: a row packet
//	                              starting with 0xfe and total length <=
//	                              0xffffff is special-cased as an EOF/status
//	                              marker (matching real MySQL's "0xFE can
//	                              mean a >16MB string OR end-of-rows"
//	                              ambiguity) BEFORE readLengthEncodedInteger
//	                              is ever reached; readStatus(data[3:])
//	                              then panics on this <4-byte packet
//	                              (packets.go ~829). {0xfe,1,2,3,4,5,6,7} is
//	                              the same EOF short-circuit but has enough
//	                              bytes for readStatus to succeed — kept
//	                              below as a SAFE seed, not a crash.
func FuzzMySQLRowValuePacket(f *testing.F) {
	f.Add([]byte{0x01, '1'})                 // valid: one length-encoded string value "1"
	f.Add([]byte{0xfb})                      // valid: one NULL value
	f.Add([]byte{})                          // valid: zero-length packet -> NULL (len(b)==0 path)
	f.Add([]byte{0xfe, 1, 2, 3, 4, 5, 6, 7}) // valid: EOF short-circuit with enough bytes for readStatus
	f.Add([]byte{0x03, 'a', 'b'})            // declared length 3 but only 2 bytes present (io.EOF path, not panic)

	f.Fuzz(func(t *testing.T, rowBody []byte) {
		if len(rowBody) > 32 {
			return
		}

		clientConn, serverConn := net.Pipe()
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			defer serverConn.Close()
			// See the identical comment on runFakePreparedServer: bounds
			// every I/O so a client-side panic's deferred rows.Close() (which
			// calls mc.skipRows(), expecting a terminator this script may
			// not send after a deliberately truncated row) cannot hang the
			// fuzz iteration forever.
			_ = serverConn.SetDeadline(time.Now().Add(4 * time.Second))
			if err := runHandshakeAndAuth(serverConn); err != nil {
				return
			}
			if _, _, err := readRawPacket(serverConn); err != nil { // COM_QUERY
				return
			}
			if err := writeRawPacket(serverConn, 1, []byte{0x01}); err != nil { // header: 1 column
				return
			}
			if err := writeRawPacket(serverConn, 2, buildColumnDefBody("id")); err != nil {
				return
			}
			if err := writeRawPacket(serverConn, 3, eofBody()); err != nil { // end of column defs
				return
			}
			if err := writeRawPacket(serverConn, 4, rowBody); err != nil { // the fuzzed row
				return
			}
			// Drain whatever the client sends next.
			for {
				if _, _, err := readRawPacket(serverConn); err != nil {
					return
				}
			}
		}()

		cfg := baseFakeConfig(t, clientConn)
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatalf("NewConnector: %v", err)
		}
		db := sql.OpenDB(connector)
		defer db.Close()

		runQueryRecoveringPanics(t, db, fmt.Sprintf("row=%x", rowBody), "SELECT id FROM information_schema.processlist")

		clientConn.Close()
		<-serverDone
	})
}

// ---- Target 3 (flagship): fuzz the ROW packet in the BINARY/prepared-
// statement protocol — the EXACT wire shape killUserConnections drives in
// production (COM_STMT_PREPARE then COM_STMT_EXECUTE, since the query
// carries a `?` placeholder and keyorix never sets InterpolateParams).
// Exercises binaryRows.readRow (packets.go:1266) via both Finding A (VARCHAR
// value decode) and Finding B (the NULL-bitmap slice bounds gap).
// NOTE on omitted seeds (see the identical rationale on
// FuzzMySQLResultSetHeaderPacket): confirmed CRASHING sequences, not added
// as seeds, rediscovered by the fuzzer itself instead:
//
//	{0x00}                   -> Finding B: data[1:pos] with pos=2, len(data)=1.
//	{0x00, 0x00}             -> Finding A2 (a variant of Finding A found via
//	                             seed replay, not originally predicted): once
//	                             the not-null NULL-bitmap byte is consumed,
//	                             pos==len(data) and data[pos:] is a valid
//	                             EMPTY slice — but readLengthEncodedString's
//	                             `num < 1` branch unconditionally returns
//	                             `b[n:n]` where n=1 (readLengthEncodedInteger's
//	                             len(b)==0 guard always reports n=1 bytes
//	                             "consumed" even though 0 were available), and
//	                             `b[1:1]` panics ("slice bounds out of range")
//	                             when b itself has zero capacity. Distinct
//	                             from Finding A's insufficient-multi-byte-
//	                             prefix case: this fires on an EXACTLY EMPTY
//	                             remaining buffer, no 0xfc/0xfd/0xfe involved
//	                             at all.
//	{0x00, 0x00, 0xfc}       -> Finding A: needs 2 more bytes, has 0.
//	{0x00, 0x00, 0xfc, 0x05} -> Finding A: needs 2, has 1.
//	{0x00, 0x00, 0xfd}       -> Finding A: needs 3, has 0.
//	{0x00, 0x00, 0xfe}       -> Finding A: needs 8, has 0.
func FuzzMySQLBinaryRowPacket(f *testing.F) {
	f.Add([]byte{0x00, 0x00, 0x01, '7'})        // valid: not-null, value "7" — must round-trip
	f.Add([]byte{0x00, 0x00, 0x01})             // safe: declared 1-byte string, 0 bytes present -> io.EOF, not a panic
	f.Add([]byte{0xfe, 0x00, 0x00, 0x02, 0x00}) // safe: a valid EOF-shaped packet (no more rows)

	f.Fuzz(func(t *testing.T, rowBody []byte) {
		if len(rowBody) > 32 {
			return
		}

		clientConn, serverConn := net.Pipe()
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			_ = runFakePreparedServer(serverConn, "id", rowBody)
		}()

		cfg := baseFakeConfig(t, clientConn)
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatalf("NewConnector: %v", err)
		}
		db := sql.OpenDB(connector)
		defer db.Close()

		runQueryRecoveringPanics(t, db, fmt.Sprintf("binaryRow=%x", rowBody), killUserConnectionsQuery, "fuzz")

		clientConn.Close()
		<-serverDone
	})
}

// ---- Positive control: a deterministic (non-fuzzed) full round trip
// through a REAL *sql.DB, proving the fake server's valid baseline actually
// works end-to-end for killUserConnections's EXACT query shape — handshake,
// auth, COM_STMT_PREPARE, COM_STMT_EXECUTE, a 1-column binary result set,
// one row, Scan — before any malformed variant is fuzzed.
func TestMySQLPositiveControlRoundTrip(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	serverDone := make(chan struct{})
	serverErr := make(chan error, 1)
	go func() {
		defer close(serverDone)
		serverErr <- runFakePreparedServer(serverConn, "id", []byte{0x00, 0x00, 0x01, '7'}) // value "7"
	}()

	cfg := baseFakeConfig(t, clientConn)
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatalf("NewConnector: %v", err)
	}
	db := sql.OpenDB(connector)
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	rows, err := db.QueryContext(ctx, killUserConnectionsQuery, "fuzz")
	if err != nil {
		t.Fatalf("QueryContext: %v", err)
	}
	defer rows.Close()

	var got []string
	for rows.Next() {
		var v sql.NullString
		if err := rows.Scan(&v); err != nil {
			t.Fatalf("Scan: %v", err)
		}
		got = append(got, v.String)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows.Err: %v", err)
	}
	if len(got) != 1 || got[0] != "7" {
		t.Fatalf("positive control round trip failed: got %#v, want [\"7\"]", got)
	}

	clientConn.Close()
	<-serverDone
	if err := <-serverErr; err != nil {
		t.Fatalf("fake server error: %v", err)
	}
}
