module upstreamwave1/mongoscram

go 1.27

// Pinned to Keyorix origin/main 87586ad0e (go list -m): mongo-driver/v2
// v2.9.2, xdg-go/scram v1.2.0, xdg-go/stringprep v1.0.4. The only replace is
// the dependency-free shared fuzzguard helper module.
require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/xdg-go/stringprep v1.0.5
	go.mongodb.org/mongo-driver/v2 v2.10.1
)

require (
	github.com/davecgh/go-spew v1.1.2-0.20180830191138-d8f796af33cc // indirect
	github.com/klauspost/compress v1.20.5 // indirect
	github.com/xdg-go/pbkdf2 v1.0.0 // indirect
	github.com/xdg-go/scram v1.4.0 // indirect
	github.com/youmark/pkcs8 v0.0.0-20240726163527-a2c0da244d78 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/telemetry v0.0.0-20261116191925-e77a43154acb // indirect
	golang.org/x/term v0.48.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
	golang.org/x/xerrors v0.0.0-20191204190536-9bdfabe68543 // indirect
)

replace fuzzcorpus/fuzzguard => ../../fuzzguard
