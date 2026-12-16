module upstreamwave1/etree-xmldsig-sibling

go 1.27

// Pinned to Keyorix origin/main 87586ad0e (go list -m): goxmldsig v1.6.1,
// beevik/etree v1.8.1. The only replace is the dependency-free shared
// fuzzguard helper module.
require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/beevik/etree v1.8.1
	github.com/russellhaering/goxmldsig v1.6.1
)

require (
	github.com/davecgh/go-spew v1.1.2-0.20180830191138-d8f796af33cc // indirect
	github.com/jonboulle/clockwork v0.5.0 // indirect
	github.com/pmezard/go-difflib v1.0.1-0.20181226105442-5d4384ee4fb2 // indirect
	github.com/stretchr/objx v0.8.0 // indirect
	github.com/stretchr/testify v1.12.1 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
)

replace fuzzcorpus/fuzzguard => ../../fuzzguard
