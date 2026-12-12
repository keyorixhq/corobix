package main

import (
	"github.com/keyorixhq/corobix/engine/confirm"
	"github.com/keyorixhq/corobix/engine/repro"
	fzrun "github.com/keyorixhq/corobix/engine/run"
)

// reproOut is the reproduction structure of one finding: the records and what is derived from them.
// It names the input by hash only.
type reproOut struct {
	Version int            `json:"version"`
	Records []repro.Record `json:"records,omitempty"`
	Verdict *repro.Verdict `json:"verdict,omitempty"` // derived from Records, never typed
	Text    string         `json:"text,omitempty"`    // the verdict as text, with modes, runs and bound
	Note    string         `json:"note,omitempty"`    // set when nothing could be replayed
}

// reproduceFinding replays the kept input of f in the default matrix. Starved mode is not run
// here: it lives in ops/ (reproduction contract, decision 2).
func reproduceFinding(root string, f fzrun.Finding, opt fzrun.Options) *reproOut {
	out := &reproOut{Version: repro.Version}
	if f.Input == "" {
		out.Note = "no kept input to replay"
		return out
	}
	t, clean, n := prepareTarget(root, f.Target.ID)
	defer clean()
	if n != "" {
		out.Note = n
		return out
	}
	recs, err := confirm.Reproduce(root, t, f.Input, f.Class, confirm.ReproOptions{Flags: opt.ReplayFlags(t), Env: opt.ReplayEnv(t)})
	if err != nil {
		out.Note = "the replay did not run: " + err.Error()
		return out
	}
	v, err := repro.Derive(recs)
	if err != nil {
		out.Note = err.Error()
		return out
	}
	out.Records, out.Verdict, out.Text = recs, &v, v.String()
	return out
}
