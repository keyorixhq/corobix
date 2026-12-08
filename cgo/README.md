# crbx-fz cgo oracles

Oracles for the bugs Go's native fuzzing cannot see in cgo code. Part of [corobix](../README.md); a separate Go module (`github.com/keyorixhq/corobix/cgo`) so it adds nothing to the shell runner.

## Why

`go test -fuzz` instruments Go code and catches Go panics. When a Go program calls C, four things go wrong without it noticing:

- **C memory errors** (overflow, use-after-free, leaks, undefined behaviour) corrupt memory silently, or kill the process with no Go panic.
- **Coverage stops at the boundary**: the fuzzer cannot see which C branches an input reached.
- **The boundary itself loses information**: lengths truncated by a C type, strings cut at an embedded NUL, panics that skip C cleanup.
- **The process-level behaviour is invisible**: `abort()`, `exit()`, replaced signal handlers, native threads pinned by blocked calls, memory that `runtime.MemStats` does not count.

This repository is a small set of independent checks for those, each proven against a planted bug and its fixed twin. It does not replace sanitizers; it sets them up (`sancfg`), reads their output as one word (`death`), and covers what they do not (`boundary`, `rss`, `conc`, `sigcheck`).

## Packages

| Package | What it does | Needs |
|---|---|---|
| `death` | Runs a target in a child process and classifies the ending: `clean`, `abort`, `c-fault`, `go-panic`, `exit-nonzero`, `exit-zero-early`, `timeout`, `signal-handler`, or `sanitizer` with the tool and class. Returns words only, never the child's output. | any |
| `sigcheck` | Snapshots signal handlers before and after a call; flags a replaced handler that lost `SA_ONSTACK`, or a replaced synchronous one. | cgo |
| `lsan` | `lsan.Check()` runs LeakSanitizer's check before a Go program exits (Go skips the at-exit check). No-op without `-asan`. | cgo, Linux `-asan` |
| `sancfg` | Tested build recipes and a builder for ASan, UBSan, LSan, TSan, MSan, cgocheck2, with an honest per-platform support table. | Go toolchain |
| `rss` | Leak oracle on process memory (not `MemStats`), file descriptors and threads; a thread-pinning flood test. | any (macOS uses cgo) |
| `boundary` | Size sweep around 2^15/2^16/2^31/2^32 on lazily mapped buffers; embedded-NUL differential against a Go model; panic-through-C and re-entry checks. | any |
| `conc` | Serial-versus-parallel differential for non-reentrant C state. | any (run with `-race`) |
| `cover` (tag `covdemo`) | Example: coverage of the C side guiding an input search, with plain clang, no libFuzzer. | cgo + clang |
| `internal/badlib` | The planted bugs and fixed twins used by every self-test. | cgo |
| `demo/sqlite` | The oracles run against `mattn/go-sqlite3` v1.14.47. | cgo |

## Planted-bug matrix

Run on darwin/arm64, Go 1.27.3, Apple clang 21. "Not run here" means built and unit-tested as a recipe, but the tool does not exist on this platform.

| Planted bug | Oracle | Result here | Fixed twin |
|---|---|---|---|
| heap overflow by one byte | ASan (C side) via `sancfg` + `death` | caught, `asan/heap-buffer-overflow` | quiet |
| use after free | ASan | caught, `asan/heap-use-after-free` | quiet |
| signed integer overflow | UBSan | caught, `ubsan` | quiet |
| leak, 256 B per call | `rss.Leak` | caught (late slope 100+ B/iter) | quiet |
| leak, 256 B per call | LSan | **not run here** on macOS; on Linux needs `lsan.Check()` (see Running on Linux) | n/a |
| length through `C.int` / `unsigned short` | `boundary.SizeSweep` | caught at 2^31, 2^32 / 2^16 | quiet with `size_t` |
| NUL truncation of a path check | `boundary.NULDiff` | caught | quiet when NUL rejected |
| panic through a C frame | `boundary.PanicThroughC` | caught (`c-frame-skipped`) | quiet when callback recovers |
| non-reentrant static buffer | `conc.Differential` | caught | quiet with `_r` variant |
| `abort()` / `exit()` / segfault in C | `death` | `abort`, `exit-nonzero` / `exit-zero-early`, `c-fault` | quiet |
| replaced `SIGSEGV` handler | `sigcheck` | caught, `clobber-no-onstack` | `SA_ONSTACK` handler = information only |
| blocked cgo calls pin threads | `rss.Flood` | caught | quiet with a limiter |
| TSan data race in C | TSan | **not run here**: aborts under Go on macOS | n/a |

`go test ./...` runs everything that works on the host and skips (with the reason) what does not. `make test` also runs the C-coverage example.

## What each oracle does not catch

| Oracle | Blind to |
|---|---|
| `death` | bugs that do not end the process; sanitizer reports only if the build used the sanitizer |
| `sigcheck` | handlers changed by another thread later, or by a library loaded after the snapshot |
| `rss` | leaks smaller than the threshold per call; allocator warm-up looks like a leak below about 100k iterations (see FINDINGS) |
| `boundary.SizeSweep` | code that reads the whole buffer (it commits memory); only the lengths you list |
| `boundary.NULDiff` | semantics your Go model does not describe; you must write the model |
| `conc` | races whose window your inputs do not hit; C-side races need TSan |
| `cover` | the example reaches C coverage in a toy target; it is not a full fuzzer |

## Limits worth knowing

- `GODEBUG=cgocheck=2` no longer works: the runtime throws. Use `GOEXPERIMENT=cgocheck2` at build time.
- `go build -asan` supports Linux only. On macOS the C side can still be instrumented with `-fsanitize=address`, which is what `sancfg` does there.
- Apple clang ships no libFuzzer; `cover` shows the C-coverage idea without it, and docs/RECIPES.md has the Linux libFuzzer recipe (built, not run here).
- Do not combine `rss.Leak` with ASan: its quarantine holds freed memory and reads as growth.
- On macOS the process "RSS" hides memory the compressor holds; `rss` reads `phys_footprint` instead.

## Running on Linux

`run-linux.sh` runs the whole matrix and prints PASS, FAIL, SKIPPED or UNSUPPORTED per step. SKIPPED and UNSUPPORTED are never PASS. First Linux run: Debian 13, gcc 14.2, Go 1.24.4, 2026-11-07. What it showed:

| Checker | Linux result (gcc 14.2, no clang) |
|---|---|
| ASan (`go build -asan`) | works: heap overflow and use-after-free caught, twins quiet |
| UBSan | works: planted signed overflow caught, twin quiet |
| LSan | **needed a fix.** A Go program leaves through the `exit_group` system call, which skips libc's `atexit` handlers, so LeakSanitizer's usual end-of-process check never ran and the planted leak looked clean (a plain C program on the same host reported it). `lsan.Check()` calls `__lsan_do_leak_check()` through cgo; `cmd/badlibrun` calls it after the case. Call it at the end of your own `main` or `TestMain` in a `-asan` build with `ASAN_OPTIONS=detect_leaks=1`. In a build without `-asan` it does nothing. |
| TSan | **unsupported in combination with Go.** Go's `-race` runtime and `-fsanitize=thread` are two ThreadSanitizer runtimes; the combined test binary was killed by SIGSEGV at start (gcc 14.2, Go 1.24.4, kernel 6.17, with and without ASLR disabled). A plain C program under `gcc -fsanitize=thread` works only with ASLR off (`setarch -R`), because the kernel's `vm.mmap_rnd_bits=32` is outside what that libtsan supports. The `run-linux.sh` TSan steps print UNSUPPORTED when the binary dies at start; they print PASS only when a running binary reports (or stays quiet on) the race. Untested whether clang's TSan behaves the same. |
| MSan | not available without clang (gcc has no `-fsanitize=memory`); the step prints SKIPPED. Needs an MSan-instrumented libc++ to be useful anyway. |
| C-coverage example | needs clang (`trace-pc-guard`); SKIPPED with gcc. |

## License

Apache License 2.0, the same as the rest of corobix (see the repository root `LICENSE`).
