package telemetry

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	longFlag  = regexp.MustCompile(`^--[A-Za-z][A-Za-z0-9-]{0,40}$`)
	shortFlag = regexp.MustCompile(`^-[A-Za-z]$`)
	// A path starts like one and has no '=', '+', ':' or space, which URLs,
	// assignments and most keys have.
	pathRE    = regexp.MustCompile(`^(\.{0,2}|~)/[A-Za-z0-9_./@-]*$`)
	assignKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,40}$`)
	command   = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,64}$`)
)

// goFlags are the single-dash words that are kept. Any other single-dash word of
// more than one letter may be a flag with its value glued on (-pPASSWORD).
var goFlags = map[string]bool{}

func init() {
	for _, f := range strings.Fields("asan bench benchmem benchtime count cover coverprofile cpu failfast fuzz fuzzminimizetime fuzztime json list msan overlay parallel race run short shuffle tags timeout vet") {
		goFlags["-"+f] = true
	}
}

// SanitizeArgs is the command line as the manifest may keep it. Kept: the base
// name of the command, "--" , flag names, and values that look like a path.
// Everything else becomes "<dropped>", as does anything next to a name that
// looks like a secret.
//
// A secret that is itself a path (/hooks/T0/SECRET) is kept: it cannot be told
// from one.
func SanitizeArgs(argv []string) []string {
	out := make([]string, 0, len(argv))
	secretNext := false
	for i, a := range argv {
		if i == 0 {
			base := filepath.Base(a)
			if !command.MatchString(base) || secretRE.MatchString(base) {
				base = Dropped
			}
			out = append(out, base)
			continue
		}
		name, value, assigned := strings.Cut(a, "=")
		switch {
		case a == "--":
			out = append(out, a)
			secretNext = false
		case strings.HasPrefix(a, "-"):
			secretNext = false
			if !longFlag.MatchString(name) && !shortFlag.MatchString(name) && !goFlags[name] {
				out = append(out, Dropped)
				continue
			}
			secret := secretRE.MatchString(name)
			if !assigned {
				out = append(out, name)
				secretNext = secret
				continue
			}
			if secret || !isPath(value) {
				value = Dropped
			}
			out = append(out, name+"="+value)
		case secretNext:
			out = append(out, Dropped)
			secretNext = false
		case assigned && assignKey.MatchString(name):
			// KEY=value, as env and make take it: never the value, even a path.
			out = append(out, name+"="+Dropped)
		case isPath(a):
			out = append(out, a)
		default:
			out = append(out, Dropped)
		}
	}
	return out
}

func isPath(s string) bool {
	return len(s) <= 200 && pathRE.MatchString(s) && !secretRE.MatchString(s)
}
