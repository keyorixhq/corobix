module oraclekit-demo-cbor

go 1.24

require (
	github.com/fxamacker/cbor/v2 v2.10.0
	github.com/keyorixhq/fuzz-harness/oraclekit v0.0.0
)

require github.com/x448/float16 v0.8.4 // indirect

replace github.com/keyorixhq/fuzz-harness/oraclekit => ../..
