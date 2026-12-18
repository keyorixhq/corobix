# Standard PoC shape per finding type

Status: process doc (FINDING-VERIFY-CHECKLIST-1). One skeleton per finding type. Every
skeleton below is a **TEMPLATE**: placeholders in angle brackets, no real finding, no
crash bytes. The PoC is step 1 of `docs/finding-fix-verification.md` (it must fail
before the patch) and the thing the critic opens in `docs/finding-critic-pass.md`.

## Rules that apply to every shape

1. **The input travels by path and hash, never inline.** A reproducer is a file in the
   repository that owns the finding; the finding names its repo-relative path and
   SHA-256. Nothing in a doc, PR body or test name carries the bytes.
2. **It fails before the fix and passes after**, and the failure is for the stated
   reason (ledger lesson 11): a clean input that trips the oracle on the claimed
   property alone.
3. **Assert the effect, not the return value.** A swallowed error returns success at
   every layer; only the missing or extra effect shows it (keyorix `CLAUDE.md`, "To test
   a fails-open path, assert the effect").
4. **A green control sits next to the PoC**: the same flow with a benign input, which
   must pass both before and after. A PoC without a control cannot tell a broken
   harness from a real bug.
5. **Third-party defects stay private.** A PoC for a bug in someone else's library lives
   only in the private fuzz-corpus repo. A public test states a class-level property of
   our own code, with no upstream name, version, input or defect text (standing rule).
6. The finding doc names the test in its `**Regression test:**` line
   (`docs/findings/TEMPLATE.md` in keyorix) or says `N/A — <reason>`.

## Shape 1: library / unit — a `go test -run` regression test

Use for a defect in a function or package that a test can call directly (parsers,
decoders, validators, collectors, a third-party library behind our wrapper).

Deliverable:

- one Go test, named for the property, runnable alone: `go test -run '^TestX$' ./pkg`;
- the minimal input as a file under the package's `testdata/`, named by path and
  SHA-256 in the finding;
- a green-control test beside it.

The test checks the input's hash first, so a silently edited reproducer fails loudly
instead of passing for the wrong reason.

TEMPLATE (do not copy a real finding into this block):

```go
// TEMPLATE: replace every <placeholder>. The input file is NOT in this doc.
package <pkg>

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

const poc<Name>Path = "testdata/<reproducer-file>"
const poc<Name>SHA256 = "<64 hex characters, recorded when the file was committed>"

func readPoC(t *testing.T, path, wantSHA string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read reproducer: %v", err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != wantSHA {
		t.Fatalf("reproducer %s changed: sha256 %s, finding says %s", path, got, wantSHA)
	}
	return b
}

// <Property that must hold>, stated as a property of OUR code.
func Test<PropertyName>(t *testing.T) {
	in := readPoC(t, poc<Name>Path, poc<Name>SHA256)

	got, err := <callUnderTest>(in)

	// Assert the effect the bug violates, not just err == nil.
	<assert the property: no panic, rejected, same value back, bounded work, ...>
	_ = got
	_ = err
}

// Green control: a benign input through the same call must pass before and after.
func Test<PropertyName>_Control(t *testing.T) {
	<same call with an ordinary input, same assertion>
}
```

Notes:

- A panic is the property "returns an error instead": use a `defer recover()` that
  fails the test with the fingerprint, so the red run names the same frames the finding
  quotes.
- If the bug came from a fuzz target, also commit the input under the target's
  `testdata/fuzz/<FuzzName>/` so the fuzz target replays it, but keep the named test:
  it is the PoC a reviewer can run alone.
- Run it at the pre-fix commit first. Record the command and the failing output in the
  PR (red proof), then at the fix commit (green).

## Shape 2: live API — fresh-server reproducer plus a curl transcript

Use for a defect that only shows through the HTTP (or gRPC) surface: authorization,
status codes, headers, response content, audit effects.

Deliverable, both parts:

**(a) An `httptest` fresh-server test.** It builds a new server on a fresh store for
every run (no shared state, no seeded leftovers from another test), drives the exact
requests, and asserts on the observable effect: the response, and the state read back
through a second, independent request.

TEMPLATE:

```go
// TEMPLATE: replace every <placeholder>. No real finding, no real credentials.
func Test<Route><Property>(t *testing.T) {
	srv := newFreshTestServer(t) // new store, new keys, nothing shared; httptest.NewServer inside
	defer srv.Close()

	admin := srv.<createUserWithRole>(t, "<role-allowed>")
	actor := srv.<createUserWithRole>(t, "<role-under-test>")

	// Step 1: the request that must be refused (or must not have the effect).
	resp := actor.Do(t, "<METHOD>", "<path>", <body-from-testdata-file>)
	<assert status and body, not just that no error was returned>

	// Step 2: read the effect back through an independent request.
	state := admin.Do(t, "GET", "<path-that-shows-the-effect>", nil)
	<assert the state did NOT change (or did), as the finding claims>
}
```

**(b) A curl transcript** against a real server binary, so someone without the test
harness can see the same thing. Sanitized: tokens and hosts replaced by placeholders,
the request body referenced by file path and hash, never pasted. Same layout every
time:

TEMPLATE:

```
# TEMPLATE transcript. Server: <binary and version or commit>, fresh data dir, SQLite.
# Body file: <repo-relative path>  sha256 <hash>

$ curl -sS -i -X <METHOD> "$BASE/<path>" \
    -H "Authorization: Bearer $TOKEN_<ROLE>" \
    -H "Content-Type: application/json" \
    --data-binary @<body-file>
HTTP/1.1 <status>
<relevant headers only>

<response body, or "(omitted: <reason>)">

# Expected after the fix: <status and effect>
# Control (benign body, same call): <status>
```

Notes:

- Fresh means a fresh database per run on both backends the finding touches. If only
  one backend is checked, say so in the finding; a Postgres leg that cannot run locally
  is marked `pending e2e VM`, not skipped silently.
- The transcript is evidence, not the regression test. The Go test is what stays in CI.

## Shape 3: durability — a fault schedule embedded in the corpus file

Use for crash-consistency and fault-injection findings: a multi-step durable operation
(write, DB commit, rename, fsync) or a storage call sequence that fails, panics or
applies its effect and then errors (ledger lessons 5 and 9).

Deliverable: a **fuzz corpus file** whose bytes ARE the schedule, plus the oracle that
reads it. The corpus file replays deterministically under `go test` with no fuzzing,
so it is both the PoC and the permanent regression seed.

What the schedule encodes (the keyorix storage fault fuzzer decodes five bytes per
case: which operation, which method, which call number, which fault kind; see the
decoder in `server/faultops/fuzz_storage_fault_operations_test.go`):

| Field | Meaning | Examples of values |
|---|---|---|
| operation | the REST/gRPC/core operation driven | one entry of the operation catalogue |
| method | the storage method that is faulted | one entry of the method catalogue |
| call number | the Nth call to that method | 1, 2, ... |
| fault kind | what the fault does | error; panic; effect-then-error (the call applies, then reports failure) |

For crash-consistency targets the equivalent is the checkpoint index at which the
process is interrupted. The corpus file and the finding state the schedule in words
too, so a reader does not need the decoder.

TEMPLATE:

```
# TEMPLATE. Corpus file: <repo-relative path under testdata/fuzz/<FuzzName>/>
#           sha256 <hash>
# Go fuzz corpus format: first line is the version header, then one value line.
#   go test fuzz v1
#   []byte(<encoded schedule bytes, from the committed file; not shown here>)
#
# Schedule in words (kept in the finding and in this header):
#   operation:   <op key>
#   method:      <storage method>
#   call number: <N>
#   fault kind:  <error | panic | effect-then-error>
#
# Oracle that must fire at the pre-fix commit: <oracle id>, for the stated reason:
#   <the property: "all-or-nothing", "response matches committed state", "no leak", ...>
#
# Replay (no fuzzing):
#   go test ./<pkg> -run '^<FuzzName>/<corpus-file-name>$' -count=1
#
# Control: the same operation with no fault scheduled passes before and after.
```

Notes:

- The oracle must accept the legitimate outcomes for an ambiguous fault ("old state OR
  new state, never a mix", ledger lesson 9a), or the PoC proves nothing.
- While the bug is open, the harness carries a narrowly fingerprinted known-open
  tolerance tied to the finding (ledger lesson 9b). The fix PR deletes it (step 3 of
  `docs/finding-fix-verification.md`), and the corpus file then becomes the regression
  test.
- Check that the schedule actually fires: a fault that never triggers for the named
  (method, call number) is "undrivable", not "clean" (`TestKnownOpenTolerances_AreLoadBearing`
  in keyorix makes the same distinction).
- Derive the test schema from production's migration code, not a hand-copied list, or
  the oracle can fire for the wrong reason (ledger lesson 15).

## Choosing the shape

| The defect is visible... | Shape |
|---|---|
| by calling a function or package with one input | 1, library / unit |
| only through a request to a running server | 2, live API |
| only when a step in a multi-step operation fails or is interrupted | 3, durability |
| in more than one of these | one PoC per shape; the finding lists each |
