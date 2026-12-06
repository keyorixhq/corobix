package sqlitedemo

/*
extern long long sqlite3_memory_used(void);
extern int sqlite3_open(const char *, void **);
extern int sqlite3_close(void *);
extern int sqlite3_exec(void *, const char *, void *, void *, char **);

// One in-memory database opened, used and closed without Go's database/sql.
static void churn_once(void) {
  void *db = 0;
  if (sqlite3_open(":memory:", &db) != 0) return;
  sqlite3_exec(db, "CREATE TABLE t(v); INSERT INTO t VALUES (1)", 0, 0, 0);
  sqlite3_close(db);
}
*/
import "C"

// MemoryUsed is SQLite's own count of live bytes. It reads 0 here throughout,
// which may only mean memory statistics are compiled out, so it cannot tell a
// leak from allocator retention. Kept to show that the check was tried.
func MemoryUsed() int64 { return int64(C.sqlite3_memory_used()) }

// ChurnC opens, uses and closes a database straight through the C API.
func ChurnC() { C.churn_once() }
