# taint: input-to-sink taint oracle for Go fuzz harnesses

The harness puts a fixed marker (`qz7kx4m9vtw2`) into the strings it feeds the
code under test. Hooks inside the (overlay-patched) standard library report when
the marker, or a common encoding of it, reaches a dangerous sink. `taint.Check`
then fails the fuzz iteration.

| class      | sinks hooked                                                                 |
|------------|-------------------------------------------------------------------------------|
| `path`     | os.OpenFile (so Open/Create/ReadFile/WriteFile), Stat, Lstat, ReadDir, Mkdir, MkdirAll, Remove, RemoveAll, Rename, Readlink, Link, Symlink, Truncate, Chdir, unix-socket dials, Cmd.Dir |
| `command`  | exec.Command name/args, Cmd.Start path/args/env, os.StartProcess             |
| `host`     | net.Dialer.DialContext, Resolver.LookupHost/LookupIPAddr, http.Client.do host, URL authority |
| `query`    | database/sql query text (query, exec, prepare; bound arguments are not sinks) |
| `template` | text/template `Parse` (html/template goes through it)                        |
| `log`      | log output, slog message and string/error attributes (recorded, not fatal)   |
| `urltail`  | marker in a URL's path/query, not its host (recorded, not fatal)             |

Not covered, by design: reflect/unsafe sizes (an integer carries no marker; use
`fuzzguard/cost`), taint through hashing or lossy re-encoding, raw `syscall`,
cgo, `os.Root`.

## Why an overlay and not a source rewriter

`go build -overlay` patches the standard library itself (`taintoverlay` writes
the patched files), so every call site is covered with no change to the target
or its dependencies: third-party code, stdlib-internal funnels
(`os.ReadFile -> os.OpenFile`, `http.Get -> Dialer.DialContext`) and method
sinks (`(*sql.DB).Query`, `(*exec.Cmd).Start`). A go/ast call-site rewriter
would need a vendored and rewritten copy of every dependency, type information
for method sinks, and still miss stdlib-internal funnels. See PREREG.md for the
sink-count evidence.

Cost when no marker is in play: one nil-check of a function variable per sink
call. With a hook installed: a few `strings.Contains` per sink call; the stack
walk runs only on a match, and a repeated site is de-duplicated by program
counters before it is symbolized.

## Use

```go
func FuzzX(f *testing.F) {
    f.Fuzz(func(t *testing.T, s string) {
        taint.RequireOverlay(t.Fatalf)  // fail if built without the overlay
        taint.Reset()
        defer taint.Check(t.Fatalf)
        in := taint.Str(s)              // or taint.PathStr(s) for path-like fields
        libUnderTest(in)
    })
}
```

Build and run through the wrapper (generates the overlay once per Go version):

    harnesses/fuzzguard/taint/taintgo test -run '^$' -fuzz FuzzX ./pkg

or by hand: `go run ./taint/cmd/taintoverlay -out DIR` then
`go test -tags taintoverlay -overlay DIR/overlay.json -vet=off ...`.
`-vet=off` is needed because vet cannot find the overlay-added std package.
The Go toolchain must not live under GOMODCACHE (overlay refuses to replace
files there): with `GOTOOLCHAIN=auto` downloads, copy the toolchain elsewhere
and use `GOTOOLCHAIN=local`.

### Expected flows

* `defer taint.Expect(taint.Path, "why")()`: all flows of a class during a call
  are expected (kept in `Flows()` as allowed, never dropped).
* `taint.Allow(taint.Rule{Class, Op, Frame, Root, Func, Why})`: Op is a glob on
  the sink (`os.*`), Frame a substring of any stack frame, Root (path flows)
  allows paths strictly inside a directory (glob elements allowed), Func is an
  arbitrary predicate. Confined-path rules make `../` and absolute-marker escapes
  (`taint.PathStr`) the only reported path flows.
* `taint.Sink(class, op, s)` reports a flow at a boundary that is a test double
  (a fake `Source`, executor or loader interface).

`taint.Flows()` returns the unexpected and the allowed flows; `Check` fails only
on unexpected flows of fatal classes (path, host, command, query, template).

## Files

* `taint.go`, `hook_overlay.go` (tag `taintoverlay`), `hook_stub.go`
* `cmd/taintoverlay`: overlay generator (anchored patches; fails loudly if the
  Go version moved an anchor)
* `cmd/taintdict`: mechanical key vocabulary from package sources
* `taintgo`: wrapper; `overhead.sh`, `bench.sh`: overhead measurement
* `planted_test.go`: planted defects and negative controls; `PREREG.md`
