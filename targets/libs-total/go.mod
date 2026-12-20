module keyorix-libs-total-fuzz

go 1.27

require (
	github.com/fxamacker/cbor/v2 v2.10.0
	github.com/keyorixhq/fuzz-harness/resguard v0.0.0
)

require (
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	go.yaml.in/yaml/v4 v4.0.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

// resguard lives in this repo; the replace keeps the lane module buildable from a plain clone.
replace github.com/keyorixhq/fuzz-harness/resguard => ../../resguard
