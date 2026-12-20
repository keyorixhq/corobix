module oraclekit-demo-yaml

go 1.24

require (
	github.com/keyorixhq/fuzz-harness/oraclekit v0.0.0
	go.yaml.in/yaml/v4 v4.0.0
)

replace github.com/keyorixhq/fuzz-harness/oraclekit => ../..
