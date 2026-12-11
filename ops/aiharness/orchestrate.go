package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FuncResult is one row of the report.
type FuncResult struct {
	Lib, ID, Role string
	Builds, Valid St
	KillRate      float64
	KillKnown     bool
	Planted       St
	Attempts      int
	TokensIn      int // -1 = unknown
	TokensOut     int
	CostSum       float64
	CostKnown     bool
	Verdict       string
	Reason        string
}

// Config is everything a run needs.
type Config struct {
	Module       string // module root (never built in place)
	Lib          string
	Plan         *Plan
	Model        *Model
	Stages       *Stages
	Audit        string // audit directory
	WorkRoot     string
	Attempts     int
	Threshold    float64
	EngineCommit string
	KeepWork     bool
}

// RunFunction runs one pre-registered function with up to Attempts attempts.
func (c *Config) RunFunction(row PlanRow) FuncResult {
	res := FuncResult{Lib: row.Lib, ID: row.ID, Role: row.Role, TokensIn: 0, TokensOut: 0, CostKnown: true, KillRate: -1}
	fn, err := FindFunction(c.Module, row.ID)
	if err != nil {
		res.Verdict, res.Reason = VFailure, "function not found: "+oneLine(err.Error())
		return res
	}
	feedback := ""
	for n := 1; n <= c.Attempts; n++ {
		res.Attempts = n
		verdict, reason, fb := c.attempt(row, fn, n, feedback, &res)
		res.Verdict, res.Reason = verdict, reason
		if verdict == VSuccess || verdict == VCompileOnly || fb == "" {
			break
		}
		feedback = fb
	}
	return res
}

func (c *Config) attempt(row PlanRow, fn *Function, n int, feedback string, res *FuncResult) (verdict, reason, fb string) {
	start := time.Now()
	rec := AttemptRecord{Function: row.ID, Role: row.Role, Attempt: n, PlanSHA: c.Plan.SHA, EngineCommit: c.EngineCommit,
		Model:    ModelRecord{Name: c.Model.Name, Version: c.Model.Version, Temperature: c.Model.Temperature, CmdSHA: sha([]byte(c.Model.Cmd))},
		TokensIn: -1, TokensOut: -1, Cost: "unknown", Stages: []StageRecord{}}
	var prompt, reply, file string
	defer func() {
		rec.WallMS = time.Since(start).Milliseconds()
		rec.Verdict, rec.Reason = verdict, reason
		if err := WriteAttempt(AttemptDir(c.Audit, c.Lib, row.ID, n), rec, prompt, reply, file); err != nil {
			verdict, reason = VFailure, "audit record not written: "+oneLine(err.Error())
		}
	}()
	prompt, err := BuildPrompt(c.Module, fn, row.Note, feedback)
	if err != nil {
		return VFailure, "prompt: " + oneLine(err.Error()), ""
	}
	rec.PromptSHA = sha([]byte(prompt))
	r, err := c.Model.Run(prompt)
	reply = r.Text
	rec.TokensIn, rec.TokensOut, rec.Cost = r.TokensIn, r.TokensOut, r.Cost
	res.addUsage(r)
	if reply != "" {
		rec.ReplySHA = sha([]byte(reply))
	}
	if err != nil {
		rec.ModelError = err.Error()
		return VFailure, "model: " + err.Error(), "The model command failed: " + err.Error()
	}
	var o Outcome
	o.Role = row.Role
	o.KillRate = -1
	file, err = ExtractFile(reply)
	if err == nil {
		if why := CheckSafety(file); why != "" {
			err = fmt.Errorf("rejected by the text check: %s", why)
		}
	}
	if err != nil {
		rec.Rejected = err.Error()
		o.ExtractWhy = err.Error()
		file = ""
		verdict, reason = Decide(o, c.Threshold)
		return verdict, reason, "Your reply was rejected: " + err.Error()
	}
	o.Extracted = true
	rec.FileSHA = sha([]byte(file))
	work, err := os.MkdirTemp(c.WorkRoot, "aih-")
	if err != nil {
		return VFailure, "work directory: " + oneLine(err.Error()), ""
	}
	if !c.KeepWork {
		defer os.RemoveAll(work)
	}
	rec.Stages = c.Stages.Attempt(c.Module, work, row.ID, file, row.Defect, &o)
	res.Builds, res.Valid = o.Built, o.Validated
	res.KillRate, res.KillKnown, res.Planted = o.KillRate, o.KillKnown, o.Planted
	verdict, reason = Decide(o, c.Threshold)
	switch {
	case o.Built == Fail:
		fb = "The file does not compile. First lines of the compiler error:\n" + rec.Stages[len(rec.Stages)-1].Head
	case verdict != VSuccess && verdict != VCompileOnly:
		fb = "The file builds but was rejected by the checks: " + reason
	}
	if strings.HasPrefix(reason, "ANOMALY") {
		fb = "" // a control that passed is not retried
	}
	return verdict, reason, fb
}

func (r *FuncResult) addUsage(u Reply) {
	if u.TokensIn < 0 || r.TokensIn < 0 {
		r.TokensIn, r.TokensOut = -1, -1
	} else {
		r.TokensIn += u.TokensIn
		r.TokensOut += u.TokensOut
	}
	var cost float64
	if _, err := fmt.Sscanf(u.Cost, "%f", &cost); err != nil {
		r.CostKnown = false
	}
	r.CostSum += cost
}

func auditDirFor(report string) string {
	return strings.TrimSuffix(report, filepath.Ext(report)) + "-audit"
}
