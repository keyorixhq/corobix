module upstreamwave1/gomail

go 1.27

// Pinned to Keyorix origin/main 87586ad0e: wneessen/go-mail v0.8.1. Indirect
// versions enforced by ../check-pins.sh against pins/keyorix-87586ad0e.tsv.
require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/wneessen/go-mail v0.8.2
)

require (
	github.com/google/go-cmp v0.7.0 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/telemetry v0.0.0-20261116191925-e77a43154acb // indirect
	golang.org/x/term v0.48.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
)

replace fuzzcorpus/fuzzguard => ../../fuzzguard
