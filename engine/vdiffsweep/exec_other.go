//go:build !unix

package vdiffsweep

import (
	"context"
	"errors"
)

// ExecRunner is only available on unix hosts (process groups).
func ExecRunner(ctx context.Context, args []string) (int, []byte, error) {
	return 2, nil, errors.New("vdiff-sweep runs on unix hosts only")
}
