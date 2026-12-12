package repro

import _ "embed"

// Schema is the JSON schema of Document (schema.json). The Go validation in this package is
// the one that runs; a test keeps the two in step (modes, version, required fields).
//
//go:embed schema.json
var Schema []byte
