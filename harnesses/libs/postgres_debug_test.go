package libsfuzz

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestPostgresRowsValuesPanicsOnFieldCountMismatch is a deterministic,
// hand-driven positive control for FuzzPostgresRowDescValueMismatch (see
// postgres_fuzz_test.go and postgres-review-notes.md). It documents a real,
// reproduced finding in github.com/jackc/pgx/v5 v5.11.0:
//
// (*pgx.baseRows).Values() (rows.go:322, `buf := rows.values[i]`) iterates
// i over len(rows.FieldDescriptions()) — the column count the server's
// RowDescription claimed — and indexes rows.values (the []byte values
// straight off the server's DataRow) with it, WITHOUT checking the two
// slices are the same length first. (*baseRows).Scan() (rows.go:262) has
// exactly that length check; Values() does not.
//
// A server that sends a RowDescription claiming more columns than the
// DataRow that follows actually carries causes a client calling
// rows.Values() (but not rows.Scan()) to panic with "index out of range".
// Reproduced here with fieldCount=3, valueCount=1 via a fake server built
// from pgproto3.Backend — no live Postgres involved. The panic is caught
// with recover() so this test documents the finding without crashing the
// module's `go test ./...`.
//
// Reachability from keyorix: internal/dynamic/postgres.go and
// internal/rotation/postgres.go — the two real pgx call sites in keyorix —
// only ever call conn.Exec() (DDL: CREATE/ALTER/DROP ROLE), never
// conn.Query()/rows.Values(). Exec's own result draining never reaches
// (*baseRows).Values(). So this panic is NOT reachable from keyorix's
// current production code paths, even though the target Postgres server in
// those two features is genuinely operator-controlled/customer-owned
// infrastructure (see postgres-review-notes.md) and the bug itself is real
// and upstream. Flag as a "check before adding a Query()+Values() call
// against a target DB keyorix does not fully trust" note, not a keyorix
// defect to fix today.
func TestPostgresRowsValuesPanicsOnFieldCountMismatch(t *testing.T) {
	const fieldCount, valueCount = 3, 1 // RowDescription claims 3 cols, DataRow carries 1

	clientConn, serverConn := net.Pipe()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		runFakePostgresServer(serverConn, fieldCount, valueCount)
	}()
	defer func() { clientConn.Close(); <-serverDone }()

	cfg, err := pgx.ParseConfig("postgres://user:pass@fakehost:5432/db?sslmode=disable&connect_timeout=2")
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	cfg.DialFunc = func(_ context.Context, _, _ string) (net.Conn, error) { return clientConn, nil }
	cfg.LookupFunc = func(_ context.Context, _ string) ([]string, error) { return []string{"127.0.0.1"}, nil }

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("ConnectConfig failed: %v", err)
	}
	defer conn.Close(ctx)

	rows, err := conn.Query(ctx, "SELECT fuzz")
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	defer rows.Close()

	if !rows.Next() {
		t.Fatalf("expected one row, got none (rows.Err()=%v)", rows.Err())
	}

	panicked := func() (didPanic bool, recovered any) {
		defer func() {
			if r := recover(); r != nil {
				didPanic, recovered = true, r
			}
		}()
		_, _ = rows.Values()
		return false, nil
	}

	didPanic, recovered := panicked()
	if !didPanic {
		t.Fatalf("expected rows.Values() to panic on a RowDescription/DataRow field-count mismatch (fieldCount=%d, valueCount=%d) — pgx v5.11.0 behavior may have changed; re-verify before assuming this finding is stale", fieldCount, valueCount)
	}
	t.Logf("confirmed: rows.Values() panicked as expected: %v", recovered)
}
