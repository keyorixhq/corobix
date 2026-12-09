// Package known looks a finding up in a public advisory database (OSV) so a
// person does not have to search for "is this already known?" by hand.
//
// It is opt-in (crbx-fz quick --known) because it uses the network, which an
// air-gapped site does not have. What leaves the machine is the module path and
// nothing else: no code, no input, no version, no finding text.
//
// The match is by the advisory's own list of affected packages and symbols.
// "No advisory found" never means "not known": an advisory may name other
// symbols, or the issue may be reported only in a tracker.
package known

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// DefaultURL is the OSV query endpoint.
const DefaultURL = "https://api.osv.dev/v1/query"

// Advisory is one OSV entry that names the package (and maybe the symbol).
type Advisory struct {
	ID          string   `json:"id"`
	Aliases     []string `json:"aliases,omitempty"`
	Summary     string   `json:"summary,omitempty"`
	Fixed       []string `json:"fixed_in,omitempty"` // versions that fix it, as listed
	SymbolMatch bool     `json:"symbol_match"`       // the advisory lists the fuzzed function itself
	Relevant    bool     `json:"relevant"`           // its text describes the same kind of failure as the finding
	URL         string   `json:"url"`
}

type osvResp struct {
	Vulns []struct {
		ID       string   `json:"id"`
		Aliases  []string `json:"aliases"`
		Summary  string   `json:"summary"`
		Details  string   `json:"details"`
		Affected []struct {
			Ranges []struct {
				Events []struct {
					Fixed string `json:"fixed"`
				} `json:"events"`
			} `json:"ranges"`
			EcosystemSpecific struct {
				Imports []struct {
					Path    string   `json:"path"`
					Symbols []string `json:"symbols"`
				} `json:"imports"`
			} `json:"ecosystem_specific"`
		} `json:"affected"`
	} `json:"vulns"`
}

// Lookup asks OSV for advisories on module and keeps those that name pkgPath.
// symbol is the function (or Type.Method) that was fuzzed.
func Lookup(ctx context.Context, url, module, pkgPath, symbol string, words []string) ([]Advisory, error) {
	body, _ := json.Marshal(map[string]interface{}{"package": map[string]string{"name": module, "ecosystem": "Go"}})
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV answered %s", resp.Status)
	}
	return parse(data, pkgPath, symbol, words)
}

func parse(data []byte, pkgPath, symbol string, words []string) ([]Advisory, error) {
	var r osvResp
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	var out []Advisory
	for _, v := range r.Vulns {
		a := Advisory{ID: v.ID, Aliases: v.Aliases, Summary: v.Summary, URL: "https://osv.dev/" + v.ID}
		named := false
		for _, af := range v.Affected {
			for _, im := range af.EcosystemSpecific.Imports {
				if im.Path != pkgPath {
					continue
				}
				named = true
				for _, s := range im.Symbols {
					if s == symbol {
						a.SymbolMatch = true
					}
				}
			}
			if named {
				for _, rg := range af.Ranges {
					for _, e := range rg.Events {
						if e.Fixed != "" {
							a.Fixed = append(a.Fixed, e.Fixed)
						}
					}
				}
			}
		}
		if named {
			text := strings.ToLower(v.Summary + " " + v.Details)
			for _, w := range words {
				if strings.Contains(text, w) {
					a.Relevant = true
					break
				}
			}
			out = append(out, a)
		}
	}
	// Advisories that describe the same kind of failure and name the function
	// come first; the cap is applied after ranking, not before.
	score := func(a Advisory) int {
		n := 0
		if a.Relevant {
			n += 2
		}
		if a.SymbolMatch {
			n++
		}
		return n
	}
	sort.SliceStable(out, func(i, j int) bool {
		if si, sj := score(out[i]), score(out[j]); si != sj {
			return si > sj
		}
		return out[i].ID > out[j].ID // newer advisories first
	})
	if len(out) > 5 {
		out = out[:5]
	}
	return out, nil
}

// WordsFor are lower-case phrases that mark an advisory as describing the same
// kind of failure as a finding of this class.
func WordsFor(class string) []string {
	switch class {
	case "superlinear-cost", "timeout":
		return []string{"quadratic", "complexity", "non-linear", "nonlinear", "infinite loop", "exhaust", "denial of service", "algorithmic", "excessive", "hang"}
	case "panic-index", "panic-nil", "panic-other":
		return []string{"panic", "out of bounds", "out-of-bounds", "index out of range", "nil pointer", "crash"}
	case "stack-overflow":
		return []string{"stack", "recursion", "exhaust"}
	case "out-of-memory", "unbounded-allocation":
		return []string{"memory", "allocation", "exhaust", "denial of service"}
	}
	return nil
}

// Short is one line for a report.
func (a Advisory) Short() string {
	ids := a.ID
	if len(a.Aliases) > 0 {
		ids += " (" + strings.Join(a.Aliases, ", ") + ")"
	}
	s := ids
	if a.Summary != "" {
		s += ": " + a.Summary
	}
	if len(a.Fixed) > 0 {
		s += "; fixed in " + strings.Join(a.Fixed, ", ")
	}
	if a.SymbolMatch {
		s += " [names this function]"
	}
	if a.Relevant {
		s += " [same kind of failure]"
	}
	return s
}
