module upstreamwave1/redis

go 1.27

// Pinned to Keyorix origin/main 87586ad0e: redis/go-redis/v9 v9.23.0.
// Indirect versions enforced by ../check-pins.sh.
require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/redis/go-redis/v9 v9.24.1
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace fuzzcorpus/fuzzguard => ../../fuzzguard
