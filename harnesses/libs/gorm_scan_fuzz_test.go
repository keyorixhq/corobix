// GORM struct-scanning fuzz harness (gorm.io/gorm, pinned to keyorix's exact
// go.mod version: gorm.io/gorm v1.31.2, gorm.io/driver/sqlite v1.6.0,
// modernc.org/sqlite v1.58.0 — see /Users/abeshkov/proj/keyorix/go.mod).
//
// This campaign has already fuzzed the wire-protocol/file-format drivers
// underneath GORM (jackc/pgx/v5 found a real bug; modernc.org/sqlite itself
// came back clean). This harness targets a DIFFERENT layer: GORM's OWN
// reflection-based row->struct scanning (gorm.io/gorm/scan.go,
// gorm.io/gorm/schema/field.go's per-Kind Set functions) and a real Keyorix
// custom sql.Scanner/driver.Valuer type, not the bytes on the wire underneath.
//
// Real Keyorix model targeted: SecretNode
// (/Users/abeshkov/proj/keyorix/internal/storage/models/models.go:907-988)
// and its Metadata field's custom JSON type
// (/Users/abeshkov/proj/keyorix/internal/storage/models/json.go). SecretNode
// was chosen because it is the model GORM scans on every secret read/list
// path, has the richest mix of scan shapes in one struct (nullable uint/int/
// time.Time pointers, a non-nullable time.Time, a custom-Scanner JSON blob,
// GORM's own soft-delete scanner), and its Metadata field is the only
// Keyorix-defined sql.Scanner/driver.Valuer pair reachable from a model GORM
// actually queries in the secrets read path.
//
// internal/storage/models is unimportable from this standalone fuzz module
// (Go's internal/ visibility rule: this module's path does not share the
// github.com/keyorixhq/keyorix/... prefix required to import anything under
// .../internal/...), so MirrorSecretNode below is a faithful field-for-field
// mirror (same Go types, same GORM tags that affect column type/affinity),
// and mirrorJSON is a byte-for-byte copy of models.JSON's Scan/Value methods
// (MarshalJSON/UnmarshalJSON are irrelevant to DB scanning and omitted).
//
// Dialector: gorm.io/driver/sqlite's own Dialector, pointed at the
// modernc.org/sqlite driver instead of its default mattn/go-sqlite3 — this is
// *exactly* what Keyorix's real dialector
// (/Users/abeshkov/proj/keyorix/internal/storage/sqlitedialect/sqlite.go,
// ADR-048) does: its own doc comment says it is "a fork of
// gorm.io/driver/sqlite ... the only change from the upstream source is the
// driver import (mattn/go-sqlite3 -> modernc.org/sqlite) and the resulting
// default driver name". Since gorm.io/driver/sqlite.Config already exposes a
// DriverName override, setting it to modernc's self-registered "sqlite" name
// reproduces Keyorix's real production dialector without needing to import
// the internal package or fork anything ourselves.
package libsfuzz

import (
	"database/sql/driver"
	"fmt"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	_ "modernc.org/sqlite"
)

// mirrorJSON is a byte-for-byte copy of the Scan/Value logic in
// internal/storage/models/json.go:11-39 (models.JSON).
type mirrorJSON []byte

// Value mirrors models.JSON.Value (internal/storage/models/json.go:15-20).
func (j mirrorJSON) Value() (driver.Value, error) {
	if j == nil {
		return nil, nil
	}
	return string(j), nil
}

// Scan mirrors models.JSON.Scan (internal/storage/models/json.go:23-39).
func (j *mirrorJSON) Scan(value interface{}) error {
	if value == nil {
		*j = nil
		return nil
	}
	switch v := value.(type) {
	case string:
		*j = mirrorJSON(v)
	case []byte:
		tmp := make([]byte, len(v))
		copy(tmp, v)
		*j = mirrorJSON(tmp)
	default:
		return fmt.Errorf("mirrorJSON: unsupported scan type %T", value)
	}
	return nil
}

// MirrorSecretNode mirrors internal/storage/models.SecretNode
// (internal/storage/models/models.go:907-988) field-for-field, restricted to
// the fields relevant to GORM scan-shape fuzzing: nullable pointers
// (ParentID, MaxReads, Expiration), the custom JSON scanner (Metadata), plain
// scalars (OwnerID, Classification, IsSecret), a non-nullable time.Time
// (CreatedAt), and GORM's own soft-delete scanner (DeletedAt gorm.DeletedAt).
type MirrorSecretNode struct {
	ID             uint `gorm:"primaryKey"`
	ParentID       *uint
	ProjectID      uint
	EnvironmentID  uint
	Name           string `gorm:"not null"`
	IsSecret       bool   `gorm:"default:false"`
	Type           string
	Description    string
	MaxReads       *int
	ReadCount      int
	Expiration     *time.Time
	Metadata       mirrorJSON
	Classification string `gorm:"index"`
	Status         string `gorm:"default:'active'"`
	CreatedBy      string
	OwnerID        uint `gorm:"index"`
	IsShared       bool `gorm:"default:false"`
	CreatedAt      time.Time
	UpdatedAt      time.Time
	LastRotatedAt  *time.Time
	DeletedAt      gorm.DeletedAt `gorm:"index"`
}

// TableName pins the table name so raw INSERTs below don't depend on GORM's
// pluralization/naming-strategy heuristics.
func (MirrorSecretNode) TableName() string { return "mirror_secret_nodes" }

func openMirrorDB(tb testing.TB) *gorm.DB {
	tb.Helper()
	db, err := gorm.Open(sqlite.New(sqlite.Config{
		DriverName: "sqlite", // modernc.org/sqlite's self-registered database/sql name (ADR-048)
		DSN:        ":memory:",
	}), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		tb.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&MirrorSecretNode{}); err != nil {
		tb.Fatalf("AutoMigrate: %v", err)
	}
	return db
}

// mirrorColumns are the columns fuzzed via raw INSERT below, chosen to cover
// every scan shape in MirrorSecretNode: a custom sql.Scanner/BLOB-affinity
// column (metadata), nullable pointer columns of three different underlying
// Kinds (expiration *time.Time, max_reads *int, parent_id *uint), a
// non-nullable indexed uint (owner_id), a non-nullable time.Time
// (created_at), a plain indexed string (classification), a bool
// (is_secret), and GORM's own soft-delete scanner (deleted_at).
var mirrorColumns = []string{
	"metadata",
	"expiration",
	"max_reads",
	"parent_id",
	"owner_id",
	"created_at",
	"classification",
	"is_secret",
	"deleted_at",
}

// FuzzGormScanSecretNode drives GORM's own struct-scanning reflection code
// (not the sqlite driver's wire/file format, already fuzzed clean elsewhere
// in this campaign) with data of an unexpected shape already sitting in a
// column — simulating a migration bug, manual DB intervention, or a
// driver-level coercion difference (e.g. the ADR-048 mattn<->modernc swap) —
// by writing the fuzzer-chosen raw driver.Value directly into one column via
// parameterized raw SQL (bypassing GORM's own type-safe insert path
// entirely), then reading it back through GORM's normal Find/First into the
// real MirrorSecretNode struct. The only assertion is: no panic, for any
// column x any value-shape combination. A returned error is an expected,
// correct outcome (GORM's schema.Field Set functions are designed to error,
// not panic, on an unconvertible shape) and is deliberately not asserted on.
func FuzzGormScanSecretNode(f *testing.F) {
	f.Add(uint8(0), uint8(0), []byte(nil), int64(0), float64(0))                          // metadata <- NULL
	f.Add(uint8(0), uint8(1), []byte(`{"a":1}`), int64(0), float64(0))                    // metadata <- valid JSON string
	f.Add(uint8(0), uint8(2), []byte{0xff, 0xfe, 0x00, 0x01}, int64(0), float64(0))       // metadata <- invalid-UTF8 blob
	f.Add(uint8(0), uint8(3), []byte(nil), int64(42), float64(0))                         // metadata <- INTEGER (wrong affinity)
	f.Add(uint8(0), uint8(4), []byte(nil), int64(0), float64(3.14))                       // metadata <- REAL (wrong affinity)
	f.Add(uint8(1), uint8(1), []byte("not-a-time"), int64(0), float64(0))                 // expiration <- garbage string
	f.Add(uint8(1), uint8(2), []byte{0x00, 0x01, 0x02}, int64(0), float64(0))             // expiration <- BLOB
	f.Add(uint8(1), uint8(0), []byte(nil), int64(0), float64(0))                          // expiration <- NULL (already nullable, control)
	f.Add(uint8(2), uint8(1), []byte("99999999999999999999999999"), int64(0), float64(0)) // max_reads <- oversized numeric string
	f.Add(uint8(3), uint8(0), []byte(nil), int64(0), float64(0))                          // parent_id <- NULL (already nullable, control)
	f.Add(uint8(4), uint8(0), []byte(nil), int64(0), float64(0))                          // owner_id (non-nullable) <- NULL
	f.Add(uint8(4), uint8(1), []byte("not-a-number"), int64(0), float64(0))               // owner_id <- non-numeric string
	f.Add(uint8(5), uint8(0), []byte(nil), int64(0), float64(0))                          // created_at (non-nullable) <- NULL
	f.Add(uint8(5), uint8(2), []byte{0xde, 0xad, 0xbe, 0xef}, int64(0), float64(0))       // created_at <- BLOB
	f.Add(uint8(6), uint8(2), []byte{0xff, 0xff, 0xff, 0xff}, int64(0), float64(0))       // classification (string) <- invalid-UTF8 BLOB
	f.Add(uint8(7), uint8(3), []byte(nil), int64(2), float64(0))                          // is_secret (bool) <- INTEGER 2 (not 0/1)
	f.Add(uint8(8), uint8(1), []byte("garbage"), int64(0), float64(0))                    // deleted_at (gorm.DeletedAt) <- garbage string
	f.Add(uint8(8), uint8(3), []byte(nil), int64(0), float64(0))                          // deleted_at <- INTEGER 0

	f.Fuzz(func(t *testing.T, colSel uint8, kindSel uint8, raw []byte, i64 int64, f64 float64) {
		col := mirrorColumns[int(colSel)%len(mirrorColumns)]

		var val interface{}
		switch kindSel % 5 {
		case 0:
			val = nil
		case 1:
			val = string(raw)
		case 2:
			val = append([]byte(nil), raw...)
		case 3:
			val = i64
		case 4:
			if f64 != f64 || f64 > 1e308 || f64 < -1e308 { // NaN/Inf: skip, driver-binding concern, not GORM scan
				return
			}
			val = f64
		}

		db := openMirrorDB(t)

		// Bypass GORM's own type-safe insert path entirely: write the
		// fuzzer-chosen raw value directly into one column via a
		// parameterized raw SQL statement.
		query := fmt.Sprintf("INSERT INTO mirror_secret_nodes (id, name, %s) VALUES (?, ?, ?)", col)
		if err := db.Exec(query, 1, "fuzz", val).Error; err != nil {
			// SQLite/the driver legitimately rejected this particular
			// binding outright (e.g. NOT NULL violation) -- nothing to
			// scan, nothing to assert.
			return
		}

		// The only assertion: reading it back through GORM's normal
		// scanning path must not panic, no matter what shape ended up in
		// the column. A non-nil error here is an expected, correct
		// outcome and is intentionally not treated as a failure.
		var rec MirrorSecretNode
		_ = db.First(&rec, 1).Error

		var recs []MirrorSecretNode
		_ = db.Find(&recs).Error
	})
}

// FuzzMirrorJSONScan directly fuzzes the custom sql.Scanner Scan method
// mirrored from internal/storage/models/json.go's models.JSON.Scan, against
// every driver.Value shape database/sql's convertAssign can plausibly hand a
// custom Scanner (nil, string, []byte, int64, float64, bool -- per
// database/sql/driver's Value contract). Asserts, per the methodology's step
// 2b: (a) no panic for any shape; (b) nil/string/[]byte are accepted without
// error (the three shapes the real driver can produce for a TEXT/BLOB
// column); (c) every other shape is REJECTED with a non-nil error, never
// silently accepted with corrupted/wrong data. (c) is the load-bearing
// check: a Scan that silently succeeded on an int64/float64/bool would leave
// SecretNode.Metadata holding a nonsense value with no error signal anywhere
// in the call chain.
func FuzzMirrorJSONScan(f *testing.F) {
	f.Add(uint8(0), []byte(nil))
	f.Add(uint8(1), []byte(`{}`))
	f.Add(uint8(1), []byte(""))
	f.Add(uint8(2), []byte{0xff, 0x00, 0xfe})
	f.Add(uint8(3), []byte(nil))
	f.Add(uint8(4), []byte(nil))
	f.Add(uint8(5), []byte(nil))

	f.Fuzz(func(t *testing.T, kindSel uint8, raw []byte) {
		var in interface{}
		switch kindSel % 6 {
		case 0:
			in = nil
		case 1:
			in = string(raw)
		case 2:
			in = append([]byte(nil), raw...)
		case 3:
			in = int64(len(raw))
		case 4:
			in = float64(len(raw))
		case 5:
			in = len(raw)%2 == 0
		}

		var j mirrorJSON
		err := j.Scan(in)

		switch in.(type) {
		case nil, string, []byte:
			if err != nil {
				t.Fatalf("Scan(%T %v) unexpectedly returned an error: %v", in, in, err)
			}
		default:
			if err == nil {
				t.Fatalf("Scan(%T %v) should have rejected an unsupported driver value type, got nil error (value now %q)", in, in, j)
			}
		}

		// Value() must never panic on whatever state Scan left j in,
		// regardless of whether Scan succeeded or errored.
		_, _ = j.Value()
	})
}
