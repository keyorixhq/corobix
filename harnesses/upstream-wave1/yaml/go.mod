module upstreamwave1/yaml

go 1.27

// gopkg.in/yaml.v3 v3.0.1, go.yaml.in/yaml/v3 v3.0.5, oasdiff/yaml v0.1.1,
// oasdiff/yaml3 v0.0.14: Keyorix origin/main 87586ad0e pins (oasdiff ones are
// test-only there). PINS lists Keyorix then DashDiag; ../check-pins.sh
// enforces them.
require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/oasdiff/yaml v0.1.1
	github.com/oasdiff/yaml3 v0.0.14
	go.yaml.in/yaml/v3 v3.0.6
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/kr/pretty v0.3.1 // indirect
	github.com/kr/text v0.2.0 // indirect
	github.com/rogpeppe/go-internal v1.9.0 // indirect
	gopkg.in/check.v1 v1.0.0-20201130134442-10cb98267c6c // indirect
)

replace fuzzcorpus/fuzzguard => ../../fuzzguard
