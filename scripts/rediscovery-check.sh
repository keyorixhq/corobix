#!/usr/bin/env bash
# rediscovery-check.sh — continuous regression monitor for the digitorus/pkcs7 BER
# amplification DoS (found by fuzzing, disclosed, fixed upstream 2026-09-14).
#
# It resolves digitorus/pkcs7 + timestamp @latest into a throwaway module and probes
# the deep-thin nested-indefinite-BER shape (the amplification trigger) through
# pkcs7.Parse and timestamp.Parse under a wall-clock ceiling. While upstream stays
# fixed this is SILENT (exit 0). If a future release ever reintroduces the
# amplification (a parse blows past the ceiling, or panics), it exits non-zero and,
# when $NTFY_TOPIC is set, posts an alert — so a supply-chain regression can't slip
# back in unnoticed.
#
# Self-contained: no checkout of the research module needed, no archive required.
# Intended to run weekly via systemd timer on the libs rig (see the runbook).
set -uo pipefail

CEILING_SECS="${CEILING_SECS:-3}"
NTFY_TOPIC="${NTFY_TOPIC:-}"        # e.g. https://ntfy.sh/keyorix-libs-fuzz  (optional)
export GOTOOLCHAIN="${GOTOOLCHAIN:-local}"   # don't chase a go.mod toolchain download on the rig

D="$(mktemp -d)"; trap 'rm -rf "$D"' EXIT
cd "$D"
go mod init rediscovery-monitor >/dev/null 2>&1
if ! GOFLAGS=-mod=mod go get github.com/digitorus/pkcs7@latest github.com/digitorus/timestamp@latest >/tmp/rediscovery-goget.log 2>&1; then
  echo "rediscovery-check: go get @latest failed (network?):"; cat /tmp/rediscovery-goget.log; exit 3
fi
PVER="$(go list -m github.com/digitorus/pkcs7)"
TVER="$(go list -m github.com/digitorus/timestamp)"

cat > main.go <<'GOEOF'
package main

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

// deep-thin nested indefinite-length BER: one `30 80 … 00 00` wrap per level (~4B/level),
// tiny in bytes but deep in recursion — the shape that drove the ber2der amplification.
func nested(depth int) []byte {
	node := []byte{0x05, 0x00} // NULL
	for i := 0; i < depth; i++ {
		next := append([]byte{0x30, 0x80}, node...)
		next = append(next, 0x00, 0x00)
		node = next
	}
	return node
}

func probe(name string, parse func([]byte) error, data []byte, ceiling time.Duration) (bool, string) {
	done := make(chan bool, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- true
			}
		}()
		_ = parse(data)
		done <- false
	}()
	select {
	case panicked := <-done:
		if panicked {
			return true, name + ": PANIC"
		}
		return false, ""
	case <-time.After(ceiling):
		return true, name + ": exceeded ceiling (amplification)"
	}
}

func main() {
	ceiling, _ := strconv.Atoi(os.Getenv("CEILING_SECS"))
	if ceiling <= 0 {
		ceiling = 3
	}
	c := time.Duration(ceiling) * time.Second
	for _, depth := range []int{40, 60, 90, 120, 160, 220, 300} {
		p := nested(depth)
		if repro, detail := probe("pkcs7.Parse", func(b []byte) error { _, e := pkcs7.Parse(b); return e }, p, c); repro {
			fmt.Printf("REGRESSION depth=%d %s\n", depth, detail)
			os.Exit(2)
		}
		if repro, detail := probe("timestamp.Parse", func(b []byte) error { _, e := timestamp.Parse(b); return e }, p, c); repro {
			fmt.Printf("REGRESSION depth=%d %s\n", depth, detail)
			os.Exit(2)
		}
	}
	fmt.Println("clean: no amplification up to depth 300")
}
GOEOF

OUT="$(CEILING_SECS="$CEILING_SECS" go run main.go 2>&1)"; RC=$?
STAMP="$(date -u +%FT%TZ)"
if [ "$RC" -eq 0 ]; then
  echo "[$STAMP] rediscovery-check OK — $PVER / $TVER — $OUT"
  exit 0
fi

MSG="[$STAMP] digitorus/pkcs7 amplification REGRESSED at $PVER ($TVER): $OUT"
echo "$MSG" >&2
if [ -n "$NTFY_TOPIC" ]; then
  curl -fsS -H "Title: pkcs7 BER DoS regression" -H "Priority: high" -d "$MSG" "$NTFY_TOPIC" >/dev/null 2>&1 || true
fi
exit "$RC"
