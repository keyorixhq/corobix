module upstreamwave1/jsonschema

go 1.27

// santhosh-tekuri/jsonschema/v6 v6.0.3 pinned to Keyorix origin/main
// 87586ad0e (test-only there: not in shipped binary); google/jsonschema-go
// v0.4.3 pinned to DashDiag origin/main 6bd3706d. Both references listed in
// PINS; ../check-pins.sh enforces them.
require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/google/jsonschema-go v0.4.4
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
)

require (
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/telemetry v0.0.0-20261116191925-e77a43154acb // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
)

replace fuzzcorpus/fuzzguard => ../../fuzzguard
