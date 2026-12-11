package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxCandidatesBytes = 64 << 20

// ReadCandidates reads the file `crbx-fz sast ingest --candidates` wrote
// (a JSON list). Review fields of an earlier run are accepted and kept.
func ReadCandidates(path string) ([]Cand, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxCandidatesBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxCandidatesBytes {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, maxCandidatesBytes)
	}
	var cs []Cand
	if err := json.Unmarshal(b, &cs); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return cs, nil
}

// AuditPass is one model call of a finding when --passes is greater than 1.
type AuditPass struct {
	Reply       string  `json:"reply"`
	ReplySHA    string  `json:"reply_sha256,omitempty"`
	TokensIn    int     `json:"tokens_in"`
	TokensOut   int     `json:"tokens_out"`
	TokensKnown bool    `json:"tokens_known"`
	Cost        float64 `json:"cost"`
	WallMS      int64   `json:"wall_ms"`
	Verdict     string  `json:"verdict"`
	Rejected    string  `json:"rejected,omitempty"`
}

// Audit is the record kept per finding. With one pass the reply fields are
// that pass; with several, Passes holds every call and TokensIn/TokensOut/
// Cost/WallMS are the sums.
type Audit struct {
	Index       int         `json:"index"`
	Signature   string      `json:"signature"`
	Prompt      string      `json:"prompt,omitempty"`
	PromptSHA   string      `json:"prompt_sha256,omitempty"`
	Reply       string      `json:"reply"`
	ReplySHA    string      `json:"reply_sha256,omitempty"`
	Model       *Model      `json:"model"`
	TokensIn    int         `json:"tokens_in"`
	TokensOut   int         `json:"tokens_out"`
	TokensKnown bool        `json:"tokens_known"`
	Cost        float64     `json:"cost"`
	WallMS      int64       `json:"wall_ms"`
	Verdict     string      `json:"verdict"`
	Rejected    string      `json:"rejected,omitempty"`
	Passes      []AuditPass `json:"passes,omitempty"`
}

// Summary of one run. Disagree counts findings whose passes did not all give
// the same verdict (always 0 with one pass).
type Summary struct {
	Total, Keep, Drop, Unsure, Rejected int
	Disagree                            int
	Cost                                float64
	TokensIn, TokensOut                 int
}

// Options of Process. Passes is the number of independent model calls per
// finding (0 or 1: one).
type Options struct {
	Module string
	Window int
	Model  *Model
	Passes int
}

// pass is the outcome of one model call.
type pass struct {
	verdict, reason, rejected string
	path                      []Step
}

// combine applies the consensus rule to the passes of one finding: a drop
// needs every pass to be a valid drop; otherwise a keep from any pass keeps
// the finding; otherwise it is unsure. With one pass it is that pass.
func combine(ps []pass) (verdict, reason, rejected string, path []Step) {
	if len(ps) == 1 {
		return ps[0].verdict, ps[0].reason, ps[0].rejected, ps[0].path
	}
	allDrop := true
	for _, p := range ps {
		if p.verdict != Drop || p.rejected != "" {
			allDrop = false
		}
	}
	if allDrop {
		return Drop, ps[0].reason, "", ps[0].path
	}
	for _, p := range ps {
		if p.verdict == Keep && p.rejected == "" {
			return Keep, p.reason, "", p.path
		}
	}
	names := make([]string, len(ps))
	for i, p := range ps {
		names[i] = p.verdict
		if p.rejected != "" && rejected == "" {
			rejected = p.rejected
		}
	}
	return Unsure, "passes: " + strings.Join(names, ", "), rejected, nil
}

// Process reviews every candidate and writes a new directory `out`:
// findings.json (keep and unsure), dropped.json (audit list of drops),
// audit/NNNN.json and summary.json. The input file is only read.
func Process(cs []Cand, o Options, out string) (Summary, error) {
	var s Summary
	n := o.Passes
	if n < 1 {
		n = 1
	}
	if err := os.Mkdir(out, 0o700); err != nil {
		return s, fmt.Errorf("output directory must be new: %v", err)
	}
	if err := os.Mkdir(filepath.Join(out, "audit"), 0o700); err != nil {
		return s, err
	}
	o.Model.HomeDir = filepath.Join(out, ".home")
	if err := os.Mkdir(o.Model.HomeDir, 0o700); err != nil {
		return s, err
	}
	kept, dropped := []Cand{}, []Cand{}
	for i, c := range cs {
		c.Verdict, c.Reason, c.DataPath, c.Rejected = "", "", nil, ""
		a := Audit{Index: i, Signature: c.Signature, Model: o.Model}
		pk, err := BuildPacket(o.Module, c, o.Window)
		if err != nil {
			c.Verdict, c.Rejected = Unsure, "no context: "+err.Error()
			a.Rejected = c.Rejected
		} else {
			a.Prompt = pk.Prompt()
			a.PromptSHA = sum([]byte(a.Prompt))
			var ps []pass
			for k := 0; k < n; k++ {
				call := o.Model.Run(a.Prompt)
				ap := AuditPass{Reply: clipUTF8(call.Reply), ReplySHA: sum(call.Reply), TokensIn: call.TokensIn,
					TokensOut: call.TokensOut, TokensKnown: call.HaveUsage, Cost: o.Model.Cost(call), WallMS: call.Wall.Milliseconds()}
				s.Cost += ap.Cost
				s.TokensIn += call.TokensIn
				s.TokensOut += call.TokensOut
				var p pass
				if call.Err != nil {
					p.verdict, p.rejected = Unsure, call.Err.Error()
				} else if v, r, dp, err := ParseReply(call.Reply, o.Module); err != nil {
					p.verdict, p.rejected = Unsure, "reply rejected: "+err.Error()
				} else {
					p.verdict, p.reason, p.path = v, r, dp
				}
				ap.Verdict, ap.Rejected = p.verdict, p.rejected
				ps = append(ps, p)
				if n == 1 {
					a.Reply, a.ReplySHA = ap.Reply, ap.ReplySHA
					a.TokensIn, a.TokensOut, a.TokensKnown, a.Cost, a.WallMS = ap.TokensIn, ap.TokensOut, ap.TokensKnown, ap.Cost, ap.WallMS
				} else {
					a.Passes = append(a.Passes, ap)
					a.TokensIn += ap.TokensIn
					a.TokensOut += ap.TokensOut
					a.TokensKnown = a.TokensKnown || ap.TokensKnown
					a.Cost += ap.Cost
					a.WallMS += ap.WallMS
				}
			}
			c.Verdict, c.Reason, c.Rejected, c.DataPath = combine(ps)
			a.Rejected = c.Rejected
			for _, p := range ps[1:] {
				if p.verdict != ps[0].verdict {
					s.Disagree++
					break
				}
			}
		}
		a.Verdict = c.Verdict
		s.Total++
		switch c.Verdict {
		case Keep:
			s.Keep++
		case Drop:
			s.Drop++
		default:
			s.Unsure++
		}
		if c.Rejected != "" {
			s.Rejected++
		}
		if c.Verdict == Drop {
			dropped = append(dropped, c)
		} else {
			kept = append(kept, c)
		}
		if err := writeJSON(filepath.Join(out, "audit", fmt.Sprintf("%04d.json", i)), a); err != nil {
			return s, err
		}
	}
	for name, v := range map[string]any{"findings.json": kept, "dropped.json": dropped, "summary.json": s} {
		if err := writeJSON(filepath.Join(out, name), v); err != nil {
			return s, err
		}
	}
	return s, os.RemoveAll(o.Model.HomeDir)
}

func clipUTF8(b []byte) string { return clip(string(b), 1<<20) }

func writeJSON(path string, v any) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", " ")
	if err := enc.Encode(v); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
