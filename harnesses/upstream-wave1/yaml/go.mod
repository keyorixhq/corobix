module upstreamwave1/yaml

go 1.27

// gopkg.in/yaml.v3 and go.yaml.in/yaml/v3: the Keyorix and DashDiag pins
// (PINS lists Keyorix then DashDiag; ../check-pins.sh enforces them).
// oasdiff/yaml v0.1.3 and oasdiff/yaml3 v0.0.16: NOT pinned by any consumer.
// They were test-only in Keyorix 87586ad0e (via kin-openapi) and left Keyorix's
// module graph when kin-openapi moved to v0.153.0, so check-pins.sh has no
// reference for them. They are kept at their latest release by hand as two of
// the decoders in the differential and cost targets.
require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/oasdiff/yaml v0.1.3
	github.com/oasdiff/yaml3 v0.0.16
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
