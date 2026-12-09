package discover

import (
	"fmt"
	"golang.org/x/tools/go/packages"
	"regexp"
	"strings"
)

// Who is at fault when the module does not load. A person reading "go: ...
// missing go.sum entry" cannot tell whether the tool broke or the repository
// is out of order; the answer decides what to do next.
const (
	CauseLibrary     = "library"     // the repository does not build as checked out
	CauseEnvironment = "environment" // the machine: Go missing or too old, no network
	CauseUnknown     = "unknown"
)

// LoadError is a failure to load the module, with the cause named.
type LoadError struct {
	Cause   string
	Summary string
	Hint    string
	Raw     string // what go printed
}

func (e *LoadError) Error() string {
	s := "loading packages: " + e.Summary
	if e.Cause != CauseUnknown {
		s += " (" + e.Cause + "-caused)"
	}
	if e.Hint != "" {
		s += ". " + e.Hint
	}
	if first := firstGoLine(e.Raw); first != "" {
		s += "\n  go said: " + first
	}
	return s
}

func (e *LoadError) Unwrap() error { return fmt.Errorf("%s", e.Raw) }

var downloadHint = regexp.MustCompile(`go (mod download|get) [^\s]+`)

// ExplainLoad names the cause of a package-loading failure from what go printed.
func ExplainLoad(raw string) *LoadError {
	e := &LoadError{Cause: CauseUnknown, Summary: "the module could not be loaded", Raw: raw}
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(raw, s) {
				return true
			}
		}
		return false
	}
	switch {
	case has("missing go.sum entry"):
		e.Cause = CauseLibrary
		e.Summary = "go.sum lacks an entry that go.mod needs, so the repository does not build as checked out"
		e.Hint = "crbx-fz never edits go.mod or go.sum; in a copy of the repository run `" + commandFrom(raw, "go mod download") + "` (or `go mod tidy`) and run crbx-fz on the copy"
	case has("could not import"):
		e.Cause = CauseLibrary
		e.Summary = "a package the module imports could not be loaded: its go.sum entry or its download is missing"
		e.Hint = "in a copy of the repository run `go mod download` (or `go mod tidy`); on a machine without network fill the module cache first"
	case has("updates to go.mod needed"):
		e.Cause = CauseLibrary
		e.Summary = "go.mod is out of date for this repository"
		e.Hint = "in a copy of the repository run `go mod tidy` and run crbx-fz on the copy"
	case has("no required module provides package", "cannot find module providing package"):
		e.Cause = CauseLibrary
		e.Summary = "go.mod does not list a module the code imports"
		e.Hint = "in a copy of the repository run `go mod tidy` and run crbx-fz on the copy"
	case has("build constraints exclude all Go files"):
		e.Cause = CauseLibrary
		e.Summary = "no Go file of the module builds for this operating system and architecture with the default tags"
		e.Hint = "set GOOS, GOARCH or GOFLAGS=-tags=... to a supported combination"
	case has("requires go >=", "toolchain"):
		e.Cause = CauseEnvironment
		e.Summary = "the installed Go is older than the module asks for"
		e.Hint = "install the Go version named in go.mod (GOTOOLCHAIN=local keeps go from fetching one)"
	case has("fork/exec") && has("no such file or directory"):
		e.Cause = CauseEnvironment
		e.Summary = "the go command could not be started"
		e.Hint = "check that `go` is on PATH for this process and that the directory exists"
	case has("dial tcp", "no such host", "connection refused", "proxy.golang.org", "TLS handshake", "i/o timeout"):
		e.Cause = CauseEnvironment
		e.Summary = "go needed the network and could not reach it"
		e.Hint = "allow the module download, or fill the module cache first and set GOFLAGS=-mod=mod GOPROXY=off"
	}
	return e
}

func commandFrom(raw, fallback string) string {
	if m := downloadHint.FindString(raw); m != "" {
		return m
	}
	return fallback
}

// firstGoLine is the first non-empty line of go's own output, without the
// "err: exit status 1: stderr:" wrapper packages.Load adds.
func firstGoLine(raw string) string {
	if i := strings.Index(raw, "stderr:"); i >= 0 {
		raw = raw[i+len("stderr:"):]
	}
	for _, l := range strings.Split(raw, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			if len(l) > 240 {
				l = l[:240] + "..."
			}
			return l
		}
	}
	return ""
}

// wholeModuleBroken reports a module in which no package got type information
// and at least one has a load error: that is the repository (or the machine),
// not a thing to scan around. Partial failures are left to the scan.
func wholeModuleBroken(pkgs []*packages.Package) *LoadError {
	var msgs []string
	for _, p := range pkgs {
		if p.Types != nil && p.TypesInfo != nil && len(p.Errors) == 0 {
			return nil
		}
		for _, e := range p.Errors {
			msgs = append(msgs, e.Msg)
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	return ExplainLoad(strings.Join(msgs, "\n"))
}
