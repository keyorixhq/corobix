# pgx/v5 (PostgreSQL wire protocol) — review notes

Library: `github.com/jackc/pgx/v5` v5.11.0 (pinned in keyorix's go.mod).
Format: PostgreSQL wire protocol v3 (frontend/backend messages), parsed by
pgx's `pgproto3` sub-package and consumed by `pgconn`/`pgx` above it.

## 1. Trust-model determination

**Question:** does keyorix ever connect to a Postgres server it does not
fully control, such that a malicious/compromised server's wire-protocol
responses become a real attacker-controlled input surface?

**Answer: yes, for two of keyorix's three pgx call sites.**

- `internal/dynamic/postgres.go` (`PostgresEngine`): connects to
  `adminDSN` — an **operator-configured target database** for the dynamic
  secrets feature (mints/drops short-lived `kx_dyn_*` LOGIN roles on it).
  The whole point of the feature is that this target is a database
  keyorix's operator wants to hand out credentials for — realistically a
  customer's own service database, not keyorix's own control-plane
  Postgres. The file's own `dialPostgres` comment and the G48
  DNS-rebinding hardening (`allowPrivateNetwork`, custom `LookupFunc` +
  `DialFunc` pinned to a re-validated address) are direct evidence keyorix's
  own engineers do not treat the resolved target as trusted network
  infrastructure — that hardening exists specifically because an attacker
  might be able to influence what address gets connected to.
- `internal/rotation/postgres.go` (`PostgresExecutor`): same shape — an
  admin DSN naming a target whose role passwords get rotated. The comment
  "layer TWO of defense in depth" against a crafted role name reaching raw
  SQL is written from the same "this input path is not fully trusted"
  posture.
- `internal/auditverify/db.go` — **does not exist in this checkout**
  (verified: `find internal/auditverify` and `rg jackc/pgx` across the repo
  both come up empty apart from the two files above). Either planned and
  not yet built, or the assignment's premise here was stale. Not counted as
  a third call site.

So: **if either the dynamic-secrets target database or a rotation target
database is ever compromised, or if an attacker can interpose on the
connection despite the DNS-rebinding hardening, pgx's client-side
wire-protocol parser is exercised with attacker-chosen bytes.** This is a
real, if narrow and already partially-defended, surface — closer to the
"BYO database" scenario the assignment flagged as the one case where this
investigation would matter than to the "Postgres is always trusted
infra" default framing. It does **not** make Postgres a general
attacker-facing surface the way pkcs7/JWT/SAML parsing of arbitrary
end-user-submitted bytes is; it is scoped specifically to whatever target
database an operator has configured for these two features.

**Caveat that matters more than the trust-model answer itself (see
Section 3): the two real call sites only ever call `conn.Exec()` for DDL.
Neither calls `conn.Query()`/`rows.Values()`. Whatever pgx does on a
Query+Values() path is currently unreachable from keyorix's own code**,
regardless of how untrusted the target database is. The trust-model
determination justifies *building this harness*; it does not by itself
mean today's keyorix is exposed to what the harness found.

## 2. How valid messages were constructed

pgx's own `pgproto3` package ships message types with real `Encode()`
methods matching the documented wire format (1-byte type tag + 4-byte
big-endian length + payload for backend messages; a bare 4-byte length for
the client's initial StartupMessage). Rather than hand-rolling byte
layouts, this harness:

- Uses `pgproto3.NewBackend(r, w)` — a full server-side codec — to receive
  a real client `StartupMessage` (`ReceiveStartupMessage()`) and a real
  simple-protocol `Query` message (`Receive()`), and to *send* real,
  correctly-encoded `AuthenticationOk` / `ParameterStatus` /
  `BackendKeyData` / `ReadyForQuery` / `RowDescription` / `DataRow` /
  `CommandComplete` messages via their own `Encode()` implementations.
- Drives a real `*pgx.Conn` (via `pgx.ConnectConfig`, `DialFunc` rewired to
  a `net.Pipe()` pair, `LookupFunc` stubbed, `sslmode=disable`) through a
  genuine connection handshake and a genuine `conn.Query()` call, so the
  code under test is the *actual* production pgx client path, not a
  decoder called in isolation.
- Discovered along the way, non-obviously: pgx's simple-protocol query
  path refuses to run at all unless the server has reported
  `standard_conforming_strings=on` in a `ParameterStatus` during the
  handshake (`Query failed: simple protocol queries must be run with
  standard_conforming_strings...`) — the fake server must send this or
  every query attempt fails before ever reaching the code under test.

This is upstream pgproto3's own established idiom too: its shipped
`pgproto3/fuzz_test.go` (upstream, not written by this harness) already
does exactly this "build a real length-prefixed message and feed it to a
real Frontend/Backend" pattern for message-level fuzzing of every
individual message type (`FuzzFrontend`, `FuzzErrorResponse`,
`FuzzRowDescription`, `FuzzDataRow`, `FuzzNotificationResponse`, etc.).
**pgx's own per-decoder wire-format parsing is therefore already fuzzed
upstream, thoroughly, for vulnerability classes (a) and (b) from the
assignment.** This harness's from-scratch `FuzzPostgresFrontendReceive`
(below) is a positive-control rebuild of that same idea, not a novel
surface — the differentiated new work here is
`FuzzPostgresRowDescValueMismatch`, which upstream's per-decoder fuzzing
structurally cannot reach (see Section 3): it needs two message types
correlated through the real `pgx.Rows` layer above `pgproto3`, which
individual `Decode()` fuzzing never exercises.

## 3. Findings

### 3.1 CONFIRMED, DEMONSTRATED: `(*pgx.baseRows).Values()` panics on a RowDescription/DataRow field-count mismatch

`rows.go:322` (`github.com/jackc/pgx/v5@v5.11.0/rows.go`), inside
`(*baseRows).Values()`:

```go
for i := range rows.FieldDescriptions() {   // ranges over N (RowDescription's claimed column count)
    buf := rows.values[i]                   // indexes M-length slice (DataRow's actual value count) — no bounds check
    ...
```

If a server's `RowDescription` claims more columns (N) than the `DataRow`
that follows actually carries (M < N), `rows.values[i]` panics with
`index out of range` once `i` reaches `M`. Reproduced twice, independently:

1. **Deterministic reproducer** (`postgres_debug_test.go`,
   `TestPostgresRowsValuesPanicsOnFieldCountMismatch`): fieldCount=3,
   valueCount=1 — panics every time, recovered and asserted so the test
   documents the finding without crashing `go test ./...`.
2. **Independently rediscovered by the fuzzer itself**, in 5 executions,
   <0.03s, from a seed corpus containing *no* crashing example
   (fieldCount=20, valueCount=1 — `testdata/fuzz/FuzzPostgresRowDescValueMismatch/dbe6bf4e4af4e10d`).
   This is stronger evidence than the hand-built reproducer alone: the bug
   is trivially reachable by random mutation of two bytes, not a narrow
   edge case that needed careful construction.

Full panic trace (from the deterministic reproducer, before it was wrapped
in `recover()`):

```
panic: runtime error: index out of range [1] with length 1 [recovered, repanicked]
github.com/jackc/pgx/v5.(*baseRows).Values(0x116bad3ef560)
	/Users/abeshkov/go/pkg/mod/github.com/jackc/pgx/v5@v5.11.0/rows.go:322 +0x4d0
```

**By contrast, `(*baseRows).Scan()` is correctly guarded** — `rows.go:262`
explicitly checks `len(fieldDescriptions) != len(values)` and returns an
error (not a panic) before ever indexing either slice
(`rows.go:262,278`). So this is specifically a `Values()` defect, not a
defect in the whole `pgx.Rows` API — `Scan()` callers are safe;
`Values()` callers are not.

**Reachability from keyorix (the part that actually matters for
prioritization): NOT reachable today.** Both real call sites
(`internal/dynamic/postgres.go`, `internal/rotation/postgres.go`) only
ever call `conn.Exec()` for DDL (`CREATE ROLE`, `ALTER ROLE ... PASSWORD`,
`DROP ROLE`, etc.) — never `conn.Query()` or `rows.Values()`. `Exec()`'s
own result-draining path in pgx/pgconn never constructs a `pgx.Rows` or
calls its `Values()` method, so this panic cannot be triggered via
keyorix's current production code, no matter how malicious the target
Postgres server is. Per this repo's own "check liveness before designing a
fix" discipline: this is a real, demonstrated, upstream bug with a
confirmed trigger condition, but it is a **filed observation, not a fix
keyorix needs to make today** — unless/until a future keyorix feature adds
a `Query()` + `Values()` call against a target database from
dynamic-secrets/rotation (or any other admin-DSN-driven feature) that it
does not fully trust. `Scan()`-based call sites would remain unaffected by
construction.

This has not been reported upstream as part of this exercise (private,
pre-disclosure research per this campaign's standing scope) — see the
campaign's overall disclosure process for how/whether it gets forwarded.

### 3.2 CONFIRMED CLEAN: generic message framing (`pgproto3.Frontend.Receive`)

`FuzzPostgresFrontendReceive` fuzzed the message type byte, the 4-byte
length prefix, and the body independently (including deliberately
mismatched/huge/negative-looking length prefixes) for 91s combined,
~2.29M executions, 0 crashes. Static reading of `frontend.go`'s `Receive()`
and `chunkreader.go`'s `Next()` confirms why: the claimed length is
validated (`msgLength < 4` rejected) and bounded against `maxBodyLen`
(defaults to ~1GiB, matching Postgres's own `PQ_LARGE_MESSAGE_LIMIT`)
*before* any buffer is sized or read from — there is no equivalent of the
pkcs7 CBC-unpad bug class here (a claimed length is never trusted past a
bounds check to slice/allocate).

One **documentation-only** inconsistency noted, not a functional bug:
`Frontend.SetMaxBodyLen`'s doc comment says "The default value is 0" /
"If maxBodyLen is 0, then no maximum is enforced", but `NewFrontend`
actually initializes `maxBodyLen: maxMessageBodyLen` (~1GiB) unconditionally,
and `pgconn` only calls `SetMaxBodyLen` to *override* that when
`Config.MaxProtocolMessageBodyLen > 0` — so through pgx, a real per-message
cap (~1GiB) is always in effect regardless of whether the config field is
touched. The actual behavior is more restrictive than the (misleading)
doc text implies, not less — reassuring, not a finding worth acting on.

### 3.3 CONFIRMED CLEAN (by code reading, not by this harness's own fuzzing): `error_response.go` / `data_row.go` / `row_description.go` decoders

Read directly (not separately fuzzed here, since upstream's own
`pgproto3/fuzz_test.go` already fuzzes each of these `Decode()` methods in
isolation — `FuzzErrorResponse`, `FuzzDataRow`, `FuzzRowDescription`, etc.):

- `ErrorResponse.Decode` uses `bytes.Buffer.ReadByte()`/`ReadBytes(0)`,
  which return a plain `error` (not a panic) on a missing terminator —
  vulnerability class (b) is handled by construction, not by a bounds
  check someone could get wrong.
- `DataRow.Decode` explicitly checks `len(src[rp:]) < valueLen || valueLen
  < 0` before slicing a claimed-length value out of the message body.
- `RowDescription.Decode` explicitly checks `len(src[rp:]) < 18` before
  reading each field's fixed-size trailer, and uses `bytes.IndexByte` (not
  an unbounded scan) to find each field's name terminator.

All three fail closed with a typed `invalidMessageFormatErr`/plain `error`
on malformed input rather than panicking. This is table-stakes but worth
recording since it's exactly the class of defect this campaign found for
real in digitorus/pkcs7's CBC unpad.

## 4. What this harness did not cover

- COPY protocol / large-object messages (class (d) in the assignment) —
  explicitly deprioritized per the assignment's own guidance, not
  reached given the RowDescription/DataRow finding used the remaining
  budget.
- Extended-query-protocol (Parse/Bind/Describe/Execute/Sync) sequencing
  bugs — the fake server here only implements the simple-protocol path.
  A field-count mismatch could plausibly also be reachable via a `Describe`
  response feeding a cached statement's field descriptions that later
  disagree with a `Bind`-driven `DataRow` count; not investigated.
- SCRAM/SASL authentication message parsing (`auth_scram.go`) — a
  malicious server drives this too, and it is a nontrivial state machine;
  out of scope for the time budget.
- No coverage-instrumented baseline (`go test -fuzz` here has no prior
  corpus to diff against; `baseline_coverage_pct` is N/A for the same
  reason it was N/A for prior negative-control targets in this campaign —
  no existing target existed to baseline against).
