// Package fuzzconf reads the few keys of a corobix fuzz.conf that crbx-fz quick
// can use. fuzz.conf is a shell file, but it is never executed here: only plain
// KEY=VALUE lines are read (optionally quoted), and a value that needs shell
// expansion ($VAR, backticks, $(...)) is ignored and reported, so reading a
// config can never run anything.
package fuzzconf

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// Conf holds the keys quick understands.
type Conf struct {
	ModuleDir   string        // MODULE_DIR
	FuzzTime    time.Duration // DEFAULT_FUZZTIME (0 = not set)
	Ignored     []string      // keys seen with a value that needs shell expansion
	BadFuzzTime string        // DEFAULT_FUZZTIME text that is not a duration
}

// Read parses the config at path.
func Read(path string) (Conf, error) {
	f, err := os.Open(path)
	if err != nil {
		return Conf{}, err
	}
	defer f.Close()
	return Parse(f)
}

// Parse reads KEY=VALUE lines.
func Parse(r io.Reader) (Conf, error) {
	var c Conf
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		line = strings.TrimPrefix(line, "export ")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k != "MODULE_DIR" && k != "DEFAULT_FUZZTIME" {
			continue
		}
		val, ok := value(v)
		if !ok {
			c.Ignored = append(c.Ignored, k)
			continue
		}
		switch k {
		case "MODULE_DIR":
			c.ModuleDir = val
		case "DEFAULT_FUZZTIME":
			d, err := parseTime(val)
			if err != nil {
				c.BadFuzzTime = val
				continue
			}
			c.FuzzTime = d
		}
	}
	return c, sc.Err()
}

// value strips one level of quotes and a trailing comment; it refuses values
// that the shell would expand.
func value(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v != "" && (v[0] == '"' || v[0] == '\'') {
		q := v[0]
		end := strings.IndexByte(v[1:], q)
		if end < 0 {
			return "", false
		}
		v = v[1 : 1+end]
		if q == '"' && strings.ContainsAny(v, "$`\\") {
			return "", false
		}
		return v, true
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	if strings.ContainsAny(v, "$`\\;|&<>() ") {
		return "", false
	}
	return v, true
}

// parseTime accepts a Go duration (15m) or a bare number of seconds.
func parseTime(s string) (time.Duration, error) {
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return d, nil
	}
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err == nil && n > 0 && fmt.Sprint(n) == s {
		return time.Duration(n) * time.Second, nil
	}
	return 0, fmt.Errorf("not a duration: %q", s)
}
