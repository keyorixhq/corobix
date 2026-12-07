module upstreamwave1/groupd

go 1.27

// subosito/gotenv v1.6.0 and xo/terminfo v1.3.1:
// DashDiag origin/main 6bd3706d pins. ../check-pins.sh enforces them.
require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/subosito/gotenv v1.6.0
	github.com/xo/terminfo v1.3.1
)

require (
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/stretchr/testify v1.12.1 // indirect
	golang.org/x/exp v0.0.0-20230905200255-921286631fa9 // indirect
	golang.org/x/mod v0.41.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	golang.org/x/tools v0.51.0 // indirect
)

replace fuzzcorpus/fuzzguard => ../../fuzzguard
