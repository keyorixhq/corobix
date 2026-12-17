module upstreamwave1/crossimpl

go 1.27

// Library versions pinned to Keyorix origin/main 87586ad0e (go list -m):
// goxmldsig v1.6.1, etree v1.8.1, digitorus/pkcs7, santhosh-tekuri/jsonschema/v6
// v6.0.3. External oracles (xmllint, openssl, python jsonschema) are NOT Go
// modules; see README.md.
require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/beevik/etree v1.8.1
	github.com/digitorus/pkcs7 v0.0.0-20261207145846-7cfcfa4eef35
	github.com/russellhaering/goxmldsig v1.6.1
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
)

require (
	github.com/davecgh/go-spew v1.1.2-0.20180830191138-d8f796af33cc // indirect
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/jonboulle/clockwork v0.5.0 // indirect
	github.com/pmezard/go-difflib v1.0.1-0.20181226105442-5d4384ee4fb2 // indirect
	github.com/stretchr/objx v0.8.0 // indirect
	github.com/stretchr/testify v1.12.1 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/telemetry v0.0.0-20261116191925-e77a43154acb // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
)

replace fuzzcorpus/fuzzguard => ../../fuzzguard
