# Sanitizer and coverage recipes for cgo

`sancfg.For(kind, goos, goarch)` returns these as data; this page explains them. Verified means run on darwin/arm64 or read from the Go source (go1.27.3); "Linux, not run" means written from the documentation and not executed here.

## AddressSanitizer

```sh
# Linux (not run): instruments Go-side pointer handling too
CGO_ENABLED=1 CGO_CFLAGS='-fsanitize=address -g -O1 -fno-omit-frame-pointer' \
CGO_LDFLAGS='-fsanitize=address' go build -asan ./...
ASAN_OPTIONS=halt_on_error=1:detect_leaks=0:symbolize=1 ./prog

# macOS (verified): C side only, no -asan flag
CGO_CFLAGS='-fsanitize=address -g -O1 -fno-omit-frame-pointer' CGO_LDFLAGS='-fsanitize=address' go build ./...
```

Do not run the `rss` leak oracle under ASan: freed memory sits in the quarantine and reads as growth.

## UndefinedBehaviorSanitizer (verified on macOS)

```sh
CGO_CFLAGS='-fsanitize=undefined -fno-sanitize-recover=undefined -g' CGO_LDFLAGS='-fsanitize=undefined' go build ./...
```

Without `-fno-sanitize-recover` UBSan prints and continues; `death` still classifies the output as a sanitizer report, but the exit code stays 0.

## LeakSanitizer (Linux, not run)

Runs with ASan: `ASAN_OPTIONS=detect_leaks=1`. Unsupported on macOS.

## ThreadSanitizer (Linux, not run)

```sh
CGO_CFLAGS='-fsanitize=thread -g -O1' CGO_LDFLAGS='-fsanitize=thread' go test -race ./...
```

`-race` is Go's own TSan runtime; the C flags add the C side. Aborts at start on macOS (measured).

## MemorySanitizer (Linux, not run)

`CC=clang CGO_CFLAGS='-fsanitize=memory -fsanitize-memory-track-origins' CGO_LDFLAGS='-fsanitize=memory' go build -msan`. Every C library linked must be MSan-instrumented or it reports false positives.

## cgocheck2

`GOEXPERIMENT=cgocheck2 go build`. The runtime option `GODEBUG=cgocheck=2` throws in current Go. Passing a Go pointer to C that points at pinned memory is allowed; pin with `runtime.Pinner` and unpin after C no longer holds the pointer (`cmd/cgo` documentation).

## What `go test -fuzz` can and cannot do

| | Native Go fuzzing | Needs another tool |
|---|---|---|
| Go panics and Go coverage | yes | |
| Go code reached through cgo | yes | |
| Coverage of the C code | no | `-fsanitize-coverage=...` on the C side |
| C memory errors | only if built with a sanitizer, and then the process dies without a minimised report | ASan/UBSan build + `death` |
| A crash input that kills the process in C | not saved reliably | run in a child (`death`) |

## C-side coverage

Two ways:

1. **`cover` (verified on macOS, plain clang).** Compile the C with `-fsanitize-coverage=trace-pc-guard`, define the two compiler hooks yourself (`cover/cov.c`), read the edge table from Go after each call, keep inputs that reach new edges. Needs `CGO_CFLAGS_ALLOW='-fsanitize-coverage=.*'` because cgo refuses the flag inside `#cgo` lines.
2. **libFuzzer (Linux, not run).** Build the C target with `-fsanitize=fuzzer,address`, write `LLVMFuzzerTestOneInput` in C or export it from Go with `-buildmode=c-archive`, and let libFuzzer drive. Apple clang does not ship the libFuzzer runtime.
