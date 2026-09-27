// Fuzz harness for modernc.org/sqlite (v1.58.0, pinned to keyorix's go.mod),
// the pure-Go/CGo-free SQLite implementation keyorix uses as its embedded
// local storage backend (internal/storage/sqlitedialect, ADR-048). Unlike the
// other targets in this package, keyorix never hands an externally-supplied
// .sqlite/.db file to this driver -- confirmed by grepping keyorix's
// internal/ and server/ trees: the only two call sites that ever open a
// SQLite file (internal/storage/factory.go's createLocalStorage,
// internal/storage/gormdb.go) both build the DSN from cfg.Storage.Database.Path,
// an operator-configured deployment setting, never request/user input; the
// CLI's `secret import --file` only accepts dotenv/vault/json (see
// internal/cli/secret/import.go's importFormat flag), and `bundle import`
// consumes a signed update tar.gz (internal/cli/bundle/bundle.go), not a raw
// SQLite file. There is no restore-from-arbitrary-.db, migration-from-another-
// deployment, or similar path. This is therefore a genuine diversity/negative-
// control-style pass, not a confirmed attacker-reachable-file target: still
// worth fuzzing because modernc.org/sqlite re-implements SQLite's on-disk
// B-tree/varint file format from scratch in Go, and a corrupted local file
// (disk corruption, a bad backup, manual tampering by an operator with
// filesystem access) should still fail closed with a clean error rather than
// panicking the whole keyorix process.
package libsfuzz

import (
	"context"
	"database/sql"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// buildValidSQLiteDB creates a real, well-formed SQLite database file using
// modernc.org/sqlite's own CREATE TABLE/INSERT (never hand-crafted bytes),
// with a schema shaped like keyorix's actual local-storage tables
// (internal/storage/models.go: User has an integer ProjectID, a TEXT Email;
// audit rows have an actor, an action, and a JSON metadata blob). Row data
// includes unicode text, an empty string, and a >4KB string (forces at least
// one SQLite overflow-page chain), giving the mutators below real B-tree
// interior pages, leaf pages, an index, and an overflow chain to target --
// not just a single trivial page.
func buildValidSQLiteDB(t testing.TB) []byte {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "seed.db")

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open seed db: %v", err)
	}

	schema := []string{
		`CREATE TABLE users (
			id INTEGER PRIMARY KEY,
			project_id INTEGER,
			email TEXT,
			deleted_at DATETIME
		)`,
		`CREATE TABLE audit_logs (
			id INTEGER PRIMARY KEY,
			actor TEXT,
			action TEXT,
			metadata TEXT,
			created_at DATETIME
		)`,
		`CREATE INDEX idx_users_email ON users(email)`,
	}
	for _, stmt := range schema {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("schema exec %q: %v", stmt, err)
		}
	}

	longStr := make([]byte, 4000)
	for i := range longStr {
		longStr[i] = byte('a' + i%26)
	}

	emails := []string{
		"alice@example.com",
		"bño@exámple.com", // unicode, exercises TEXT encoding edge cases
		string(longStr),   // forces an overflow-page chain
		"",                // empty string, distinct from NULL
	}
	insertUser := `INSERT INTO users (project_id, email, deleted_at) VALUES (?, ?, ?)`
	for i, email := range emails {
		if _, err := db.Exec(insertUser, i+1, email, time.Now().UTC()); err != nil {
			t.Fatalf("insert user: %v", err)
		}
	}

	insertAudit := `INSERT INTO audit_logs (actor, action, metadata, created_at) VALUES (?, ?, ?, ?)`
	for i := 0; i < 50; i++ {
		meta := fmt.Sprintf(`{"n":%d,"tags":["a","b","日本語"]}`, i)
		if _, err := db.Exec(insertAudit, "actor@example.com", "secret.read", meta, time.Now().UTC()); err != nil {
			t.Fatalf("insert audit: %v", err)
		}
	}

	if err := db.Close(); err != nil {
		t.Fatalf("close seed db: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read seed db: %v", err)
	}
	return data
}

// sqlitePageSize reads the on-disk page size from the 100-byte database
// header (big-endian uint16 at offset 16; the value 1 means 65536).
// https://www.sqlite.org/fileformat2.html#the_database_header
func sqlitePageSize(data []byte) int {
	if len(data) < 18 {
		return 0
	}
	v := int(binary.BigEndian.Uint16(data[16:18]))
	if v == 1 {
		return 65536
	}
	return v
}

// corruptBytes returns a copy of data with the bytes starting at offset
// overwritten by patch (truncated if it would run past the end of data),
// leaving everything else untouched -- used to hit one specific on-disk
// structural field at a time (page-size header, a b-tree page-type byte, a
// cell count, a cell pointer array entry) instead of mutating at random.
func corruptBytes(data []byte, offset int, patch []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	if offset >= len(out) {
		return out
	}
	end := offset + len(patch)
	if end > len(out) {
		end = len(out)
	}
	copy(out[offset:end], patch)
	return out
}

// FuzzSQLiteOpenCorruptedFile is the positive/negative-control-style target:
// however corrupted the bytes are, opening them as a SQLite database via
// modernc.org/sqlite (the exact driver + version keyorix pins, ADR-048) must
// never panic or hang the process -- a clean error is the only acceptable
// failure mode. A panic here escapes to `go test -fuzz` and is reported as a
// crash automatically; a hang is bounded by the query context's deadline so
// one wedged input can't stall the whole 90s fuzz run.
func FuzzSQLiteOpenCorruptedFile(f *testing.F) {
	valid := buildValidSQLiteDB(f)
	pageSize := sqlitePageSize(valid)

	f.Add(valid) // positive control: the unmutated, genuinely valid file

	// Structural corruptions derived from the real SQLite file-format layout
	// (https://www.sqlite.org/fileformat2.html), each targeting one named
	// field rather than a random byte flip:
	f.Add(corruptBytes(valid, 0, []byte{0, 0, 0, 0}))              // header magic ("SQLite format 3\0")
	f.Add(corruptBytes(valid, 16, []byte{0x00, 0x03}))             // page size: not a power of 2
	f.Add(corruptBytes(valid, 16, []byte{0x00, 0x01}))             // page size == 1 (special-cased as 65536)
	f.Add(corruptBytes(valid, 28, []byte{0x7f, 0xff, 0xff, 0xff})) // in-header page count: absurdly large
	f.Add(corruptBytes(valid, 100, []byte{0xff}))                  // page 1 btree page-type byte -> invalid type
	f.Add(corruptBytes(valid, 103, []byte{0xff, 0xff}))            // page 1 cell count -> huge
	f.Add(corruptBytes(valid, 105, []byte{0xff, 0xff}))            // page 1 cell-content-area start -> bogus
	f.Add(corruptBytes(valid, 108, []byte{0xff, 0xff}))            // page 1 first cell-pointer-array entry -> OOB offset

	if pageSize > 0 && len(valid) > pageSize*2 {
		// A later data page (holds real users/audit_logs rows + varint-
		// encoded records), not just page 1's schema table.
		f.Add(corruptBytes(valid, pageSize, []byte{0xff}))         // page-type byte
		f.Add(corruptBytes(valid, pageSize+3, []byte{0xff, 0xff})) // cell count
		f.Add(valid[:pageSize+pageSize/2])                         // truncated mid-page (partial write)
	}

	f.Add([]byte{})                                                  // empty file
	f.Add(valid[:50])                                                // truncated header
	f.Add(append(append([]byte{}, valid...), make([]byte, 5000)...)) // valid file + trailing garbage

	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		path := filepath.Join(dir, "fuzz.db")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write fuzz db: %v", err)
		}

		db, err := sql.Open("sqlite", path)
		if err != nil {
			// sql.Open connects lazily; an error this early is rare but a
			// perfectly clean outcome, not a finding.
			return
		}
		defer db.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		rows, err := db.QueryContext(ctx, "SELECT * FROM sqlite_master")
		if err == nil {
			for rows.Next() {
				cols, cerr := rows.Columns()
				if cerr == nil {
					vals := make([]any, len(cols))
					ptrs := make([]any, len(cols))
					for i := range vals {
						ptrs[i] = &vals[i]
					}
					_ = rows.Scan(ptrs...)
				}
			}
			_ = rows.Err()
			_ = rows.Close()
		}

		// Also drive an actual data-table read when the corrupted file
		// happens to still expose one, to reach leaf-page record/varint
		// decoding beyond just the sqlite_master schema page.
		rows2, err := db.QueryContext(ctx, "SELECT * FROM users")
		if err == nil {
			for rows2.Next() {
				cols, cerr := rows2.Columns()
				if cerr == nil {
					vals := make([]any, len(cols))
					ptrs := make([]any, len(cols))
					for i := range vals {
						ptrs[i] = &vals[i]
					}
					_ = rows2.Scan(ptrs...)
				}
			}
			_ = rows2.Close()
		}
	})
}

// TestSQLiteBaselinePositiveControl confirms buildValidSQLiteDB's output is
// a genuinely well-formed, queryable database BEFORE any mutation is applied
// -- the fuzz target's whole premise (only the mutated variants are expected
// to ever fail) depends on this baseline passing.
func TestSQLiteBaselinePositiveControl(t *testing.T) {
	data := buildValidSQLiteDB(t)

	dir := t.TempDir()
	path := filepath.Join(dir, "positive_control.db")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()

	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		t.Fatalf("query users: %v", err)
	}
	if n != 4 {
		t.Fatalf("expected 4 users, got %d", n)
	}

	if err := db.QueryRow("SELECT COUNT(*) FROM audit_logs").Scan(&n); err != nil {
		t.Fatalf("query audit_logs: %v", err)
	}
	if n != 50 {
		t.Fatalf("expected 50 audit_logs, got %d", n)
	}

	var email string
	if err := db.QueryRow("SELECT email FROM users WHERE id = 2").Scan(&email); err != nil {
		t.Fatalf("query unicode email: %v", err)
	}
	if email != "bño@exámple.com" {
		t.Fatalf("unicode email round-trip mismatch: got %q", email)
	}
}
