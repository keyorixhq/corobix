package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

// Audit is the record kept per finding.
type Audit struct {
	Index       int     `json:"index"`
	Signature   string  `json:"signature"`
	Prompt      string  `json:"prompt,omitempty"`
	PromptSHA   string  `json:"prompt_sha256,omitempty"`
	Reply       string  `json:"reply"`
	ReplySHA    string  `json:"reply_sha256,omitempty"`
	Model       *Model  `json:"model"`
	TokensIn    int     `json:"tokens_in"`
	TokensOut   int     `json:"tokens_out"`
	TokensKnown bool    `json:"tokens_known"`
	Cost        float64 `json:"cost"`
	WallMS      int64   `json:"wall_ms"`
	Verdict     string  `json:"verdict"`
	Rejected    string  `json:"rejected,omitempty"`
}

// Summary of one run.
type Summary struct {
	Total, Keep, Drop, Unsure, Rejected int
	Cost                                float64
	TokensIn, TokensOut                 int
}

// Options of Process.
type Options struct {
	Module string
	Window int
	Model  *Model
}

// Process reviews every candidate and writes a new directory `out`:
// findings.json (keep and unsure), dropped.json (audit list of drops),
// audit/NNNN.json and summary.json. The input file is only read.
func Process(cs []Cand, o Options, out string) (Summary, error) {
	var s Summary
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
			call := o.Model.Run(a.Prompt)
			a.Reply, a.ReplySHA = clipUTF8(call.Reply), sum(call.Reply)
			a.TokensIn, a.TokensOut, a.TokensKnown = call.TokensIn, call.TokensOut, call.HaveUsage
			a.Cost, a.WallMS = o.Model.Cost(call), call.Wall.Milliseconds()
			s.Cost += a.Cost
			s.TokensIn += call.TokensIn
			s.TokensOut += call.TokensOut
			if call.Err != nil {
				c.Verdict, c.Rejected = Unsure, call.Err.Error()
			} else if v, r, p, err := ParseReply(call.Reply, o.Module); err != nil {
				c.Verdict, c.Rejected = Unsure, "reply rejected: "+err.Error()
			} else {
				c.Verdict, c.Reason, c.DataPath = v, r, p
			}
			a.Rejected = c.Rejected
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
