module upstreamwave1/pkcs8

go 1.27

// youmark/pkcs8 v0.0.0-20240726163527-a2c0da244d78: Keyorix origin/main
// 87586ad0e pin (indirect, via go.mongodb.org/mongo-driver/v2 v2.9.2).
// ../check-pins.sh enforces it (and golang.org/x/crypto's version).
require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/youmark/pkcs8 v0.0.0-20240726163527-a2c0da244d78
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
