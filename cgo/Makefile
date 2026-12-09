# `go test ./...` runs everything that needs no special flags.
# `make test` also runs the C-coverage example, which needs cgo's flag allowlist
# opened for -fsanitize-coverage (cgo refuses that flag in #cgo lines otherwise).
.PHONY: test test-cover test-race
test:
	go vet ./...
	go test ./... -count=1
	$(MAKE) test-cover
test-cover:
	CGO_CFLAGS_ALLOW='-fsanitize-coverage=.*' go test -tags covdemo ./cover -count=1 -v
test-race:
	go test -race ./conc ./boundary ./rss -count=1
