module upstreamwave1/jsonschema

go 1.27

// santhosh-tekuri/jsonschema/v6 v6.0.3 pinned to Keyorix origin/main
// 87586ad0e (test-only there: not in shipped binary); google/jsonschema-go
// v0.4.3 pinned to DashDiag origin/main 590a11b8. Both references listed in
// PINS; ../check-pins.sh enforces them.
require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/google/jsonschema-go v0.4.3
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
)

require (
	golang.org/x/mod v0.42.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	golang.org/x/tools v0.52.0 // indirect
)

replace fuzzcorpus/fuzzguard => ../../fuzzguard
