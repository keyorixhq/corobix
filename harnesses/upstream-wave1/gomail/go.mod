module upstreamwave1/gomail

go 1.27

// Pinned to Keyorix origin/main 87586ad0e: wneessen/go-mail v0.8.1. Indirect
// versions enforced by ../check-pins.sh against pins/keyorix-87586ad0e.tsv.
require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/wneessen/go-mail v0.8.1
)

require (
	github.com/google/go-cmp v0.7.0 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/mod v0.42.0 // indirect
	golang.org/x/net v0.61.0 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/term v0.47.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	golang.org/x/tools v0.52.0 // indirect
)

replace fuzzcorpus/fuzzguard => ../../fuzzguard
