package run

import (
	"context"
	"fmt"
	"os/exec"
	"sync"
	"time"

	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/triage"
)

// Confirmation of timeout and out-of-memory failures by repeated quiet replay.
//
// Both classes depend on the machine: a call that runs past its limit on a loaded host, or a heap
// that is over the guard only while another process holds memory, fails once and then passes.
// Before such a failure becomes a finding the saved input is replayed Options.ConfirmRuns times in
// a row with nothing else of ours running. All runs failing the same way is the finding; fewer is
// triage.ClassResourceFlaky, reported apart and never counted. Panics, mismatches, superlinear
// cost and bounded allocation are deterministic in value and never come here.

const (
	// DefaultConfirmRuns is the number of quiet replays when the caller does not choose.
	DefaultConfirmRuns = 5
	// MinConfirmRuns and MaxConfirmRuns bound --confirm-runs.
	MinConfirmRuns = 3
	MaxConfirmRuns = 20

	// callLimit is the per-call limit of the fuzz run (CRBXFZ_CALL_TIMEOUT); the long replay of a
	// timeout uses 5 times it.
	callLimit = "1s"
	longLimit = "5s"
)

// ValidConfirmRuns says whether n is an allowed number of confirmation replays.
func ValidConfirmRuns(n int) error {
	if n < MinConfirmRuns || n > MaxConfirmRuns {
		return fmt.Errorf("--confirm-runs must be between %d and %d, got %d", MinConfirmRuns, MaxConfirmRuns, n)
	}
	return nil
}

// ResourceConfirm is what the repeated replay of a timeout or out-of-memory failure showed.
// It is separate from Confirmation, the measured check of cost findings.
type ResourceConfirm struct {
	Runs   int    `json:"runs"`   // replays made
	Failed int    `json:"failed"` // replays that failed with Class and the same top frame
	Class  string `json:"class"`  // the class that was being confirmed (timeout or out-of-memory)
	// LongLimitFailed is set for timeouts only: one more replay with the call limit raised to
	// longLimitFactor times the standard one. true = still fails (a hang), false = finishes
	// (slow). Information for the reader; it does not change the verdict.
	LongLimitFailed *bool `json:"long_limit_failed,omitempty"`
}

// Confirmed is the verdict rule: every replay failed with the same class and the same top frame.
func (c ResourceConfirm) Confirmed() bool { return c.Runs > 0 && c.Failed == c.Runs }

// Counts is "failed/runs", for example "2/5".
func (c ResourceConfirm) Counts() string { return fmt.Sprintf("%d/%d", c.Failed, c.Runs) }

// LongLimit names the result of the long replay: "hang", "slow" or "" (not run).
func (c ResourceConfirm) LongLimit() string {
	switch {
	case c.LongLimitFailed == nil:
		return ""
	case *c.LongLimitFailed:
		return "hang"
	}
	return "slow"
}

// Summary is the plain sentence a report prints for the verdict.
func (c ResourceConfirm) Summary() string {
	var s string
	if c.Confirmed() {
		s = fmt.Sprintf("confirmed %s: the saved input failed every one of %d quiet replays with the same class and top frame", c.Counts(), c.Runs)
	} else {
		s = fmt.Sprintf("confirmed %s: the saved input failed only some of %d quiet replays with the same class and top frame, so it is %s and not counted as a finding", c.Counts(), c.Runs, triage.ClassResourceFlaky)
	}
	switch c.LongLimit() {
	case "hang":
		s += fmt.Sprintf("; with the call limit raised to %s it still fails (hang)", longLimit)
	case "slow":
		s += fmt.Sprintf("; with the call limit raised to %s it finishes (slow, not a hang)", longLimit)
	}
	return s
}

// confirmResource replays the saved input runs times and applies the verdict rule. replay(limit)
// returns the output of one replay; limit is "" for the standard call limit. The class passed is
// the one being confirmed. The top frame is the first frame of the code under test of the first
// replay that failed with that class; a replay with another class or another top frame counts as
// not failed.
func confirmResource(class string, runs int, replay func(limit string) string) ResourceConfirm {
	c := ResourceConfirm{Runs: runs, Class: class}
	var ref string
	haveRef := false
	for i := 0; i < runs; i++ {
		text := replay("")
		if !failedRe.MatchString(text) || triage.Classify(text) != class {
			continue
		}
		top := topFrame(text)
		if !haveRef {
			ref, haveRef = top, true
		}
		if top == ref {
			c.Failed++
		}
	}
	if class == triage.ClassTimeout {
		text := replay(longLimit)
		hang := failedRe.MatchString(text) && triage.Classify(text) == triage.ClassTimeout
		c.LongLimitFailed = &hang
	}
	return c
}

// topFrame is the function of the innermost frame of the code under test in a failure text, ""
// when there is none (then two failures without a frame compare equal).
func topFrame(text string) string {
	if own := triage.Own(triage.Frames(text), ""); len(own) > 0 {
		return own[0].Func
	}
	return ""
}

// Replayer runs the saved input once and returns the output. limit is the value of
// CRBXFZ_CALL_TIMEOUT, "" for the standard one. Options.Replayer replaces the real one in tests.
type Replayer func(root string, t target.Target, runExpr string, opt Options, limit string) string

// quiet keeps other fuzz runs of this process away while a confirmation replays: a fuzz run holds
// it shared, a confirmation exclusively, so with --jobs the replays wait for the running targets
// and no new target starts meanwhile.
var quiet sync.RWMutex

// confirmReplayArgs is the command line of one confirmation replay: the plain replay, one test at
// a time.
func confirmReplayArgs(t target.Target, runExpr string, o Options) []string {
	return append(replayArgs(t, runExpr, o), "-parallel", "1")
}

// quietReplay is the real Replayer: same build and environment as the fuzz call (same call limit
// and heap guard, same sanitizer), -parallel 1, -count=1.
func quietReplay(root string, t target.Target, runExpr string, opt Options, limit string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", confirmReplayArgs(t, runExpr, opt)...)
	cmd.Dir = root
	cmd.Env = goEnv(t, opt)
	if limit != "" {
		cmd.Env = append(cmd.Env, "CRBXFZ_CALL_TIMEOUT="+limit)
	}
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// confirmOutcome applies the repeated replay to an outcome. Only a timeout or out-of-memory
// failure with a saved input to replay goes through; anything else is returned unchanged (a
// failure without a saved input keeps the earlier behavior). A failure that is not confirmed
// gets the class triage.ClassResourceFlaky and the counts in Resource.
func confirmOutcome(root string, t target.Target, o Outcome, opt Options) Outcome {
	if opt.ConfirmRuns <= 0 || o.Input == "" || o.runExpr == "" ||
		(o.Class != triage.ClassTimeout && o.Class != triage.ClassOOM) {
		return o
	}
	rep := opt.Replayer
	if rep == nil {
		rep = quietReplay
	}
	quiet.Lock()
	defer quiet.Unlock()
	start := time.Now()
	c := confirmResource(o.Class, opt.ConfirmRuns, func(limit string) string { return rep(root, t, o.runExpr, opt, limit) })
	o.Resource = &c
	o.ConfirmWall = time.Since(start)
	if !c.Confirmed() {
		o.Class = triage.ClassResourceFlaky
	}
	return o
}
