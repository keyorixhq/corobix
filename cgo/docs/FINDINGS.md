# Findings

Measured on darwin/arm64 (MacBook Air, 10 cores shared with other work), Go 1.27.3, Apple clang 21.0.0. Runs were short and capped at two cores (`GOMAXPROCS=2`). Rule applied: `docs/PREREG.md`, written before the real-world run.

## Corrections to the starting design

| Starting assumption | What is true |
|---|---|
| `GODEBUG=cgocheck=2` or the `cgocheck2` experiment | `GODEBUG=cgocheck=2` throws at start: "cgocheck > 1 mode is no longer supported at runtime. Use GOEXPERIMENT=cgocheck2 at build time instead." (`runtime/runtime1.go`). Only the build-time experiment works. |
| `go build -asan` as the way to get ASan | Supported on Linux only (`internal/platform/supported.go`). On macOS the C side can still be instrumented with `CGO_CFLAGS=-fsanitize=address`; that works and catches C heap overflows and use-after-free. Go-side pointer handling is not instrumented there. |
| LeakSanitizer for leaked `C.malloc` | Not supported on macOS (`detect_leaks is not supported on this platform`). The `rss` leak oracle covers it there. LSan is a Linux step. |
| ThreadSanitizer for the C side | On macOS a Go binary built with `-fsanitize=thread` aborts at start (`ThreadSanitizer: nested bug in the same thread`, in `runtime.sigtramp`). Linux step. |
| libFuzzer to get C-side coverage | Apple clang ships no `libclang_rt.fuzzer_osx.a`. `cover` uses `-fsanitize-coverage=trace-pc-guard` with hooks defined in the package itself, which needs no sanitizer runtime. cgo rejects that flag in `#cgo` lines; it needs `CGO_CFLAGS_ALLOW`. |
| "Death oracle: look at the exit signal" | A Go program that hits SIGABRT or SIGSEGV in C does not die by signal: the runtime catches it, prints `SIGABRT: abort ... signal arrived during cgo execution` and exits with status 2. The oracle reads the report, not the wait status. |
| RSS from `ps` on macOS | A leak of compressible data looked 15 times smaller (15 B/iter against a planted 256) because the memory compressor hides pages. The oracle reads `phys_footprint` via `proc_pid_rusage`. |
| RSS minus `HeapInuse` as "C-side" memory | Overstates it: the Go runtime keeps freed heap resident for a while. The oracle subtracts everything the Go runtime holds from the OS and has not released (`Sys - HeapReleased`). |
| A leaked `malloc` in the planted library | The C optimiser deleted it (result only used for a value it could fold). The planted leak has to escape through a volatile global. Worth knowing for anyone writing test libraries. |

## Self-test results

All planted bugs are caught by their oracle and all fixed twins are quiet, on the platform where the oracle can run. See the matrix in the README. Not run on this machine: LeakSanitizer, ThreadSanitizer, MemorySanitizer, `go build -asan` (Linux only). `Dockerfile` and `run-linux.sh` exist for them; they have not been executed.

## Real-world demo: mattn/go-sqlite3 v1.14.47

| Oracle | Result | Interpretation |
|---|---|---|
| Leak, open/use/close a database, 100k iterations | clean (13 B/iter whole run, second half negative) | At 20k iterations the same test reported `rss-growth` (78-98 B/iter): the oracle's own false positive on a short run. The slope decays (88 then 10 B/iter over the next runs) and a direct C-API loop (no `database/sql`) is clean at 100k and 400k iterations (0.5 B/iter late). **Finding about the oracle, not about the library**: below roughly 100k iterations allocator warm-up looks like a leak. Documented; the late-half rule was added because of this. |
| Leak, prepared statements with parameters, 100k | clean | |
| File descriptors, file database open/close | clean | |
| Thread flood, 48 slow queries | unbounded pool: peak 53 threads (exceeds the 24 cap); `SetMaxOpenConns(4)`: peak 9 | By design. Each blocked cgo call pins an OS thread; the mitigation is a bounded pool. It is the property this oracle exists to expose, not a defect. Threads, once created, stay for a while, so run each configuration in a fresh process or bounded-first as the demo does. |
| Embedded NUL in SQL text | 54 disagreeing variants; `<stmt1>;<NUL><stmt2>` runs only stmt1 and returns no error | By design in SQLite (prepare ends at the first NUL); `Exec` does not reject it. A footgun for callers that build SQL from strings, not a driver bug. Not reported. |
| Embedded NUL in a bound text parameter | 0 disagreements | The driver binds with explicit 64-bit lengths. |
| Blob length sweep, 2^15 to 2^32+1 | no finding | Parameters go through `sqlite3_bind_blob64`; lengths above SQLite's limit are refused. The SQL text length still goes through `C.int(len(query))`; it could not be exercised without committing gigabytes and SQLite's own limit stops such text earlier. Not a finding. |
| Serial against 8 parallel workers | 0 disagreements | |
| Panic in a user-defined SQL function | panic recovered in Go; the second connection could write afterwards | `database/sql` cleans up the statement with deferred calls, so no leaked lock was observed. |
| ASan on the C side (SQLite compiled with `-fsanitize=address`), same tests except the slow ones | no report | One caveat: `rss.Leak` is meaningless under ASan (its quarantine holds freed memory; it reported 134 B/iter). Do not combine them. |

Outcome against the pre-registered rule: planted bugs caught, controls quiet, real-world demo ended with every result clean or characterised. One result was a false positive of the oracle itself, characterised and fixed in the oracle. No defect in the real library was found, so nothing was filed privately.

## Honest limits of this evidence

- One real library, one machine, short runs. "Clean" means no finding in about 15 minutes of oracle time, not absence of bugs.
- The macOS sanitizer coverage is C-side ASan and UBSan only.
- The planted bugs were written by the same author as the oracles, so the self-tests show the oracles work, not that they find what real code hides.
