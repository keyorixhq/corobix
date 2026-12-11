package plant

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/keyorixhq/corobix/engine/entries"
)

const defaultEntryTimeout = 300 * time.Second

// FromEntries turns loaded keyorix entries into plant defects (seeds mode):
// the id, marker, heavy flag, requirements and known-blind text, plus what a
// run needs (package, -run pattern, module directory, timeout, patch files,
// replay seeds). Nothing is read from disk here and nothing is run.
//
// lib is the library name the defects are for (Options.Name). Entries the
// engine cannot run keep their id and carry an Unsupported reason, so that
// they are listed as skips.
func FromEntries(es []entries.Entry, lib string) []Defect {
	out := make([]Defect, 0, len(es))
	for _, e := range es {
		ed := e.Defect()
		d := Defect{
			ID: ed.ID, Target: ed.Target, Lib: lib, Marker: ed.Marker, Heavy: ed.Heavy,
			Requires: ed.Requires, KnownBlind: ed.KnownBlind,
			Entry: true, Pkg: ed.Pkg, Run: ed.Run, ModuleDir: ed.ModuleDir,
			Timeout: time.Duration(ed.Timeout) * time.Second, Patches: ed.Patch,
			ReplayDir: ed.ReplayDir, Unsupported: ed.Unsupported,
		}
		out = append(out, d)
	}
	return out
}

// entryRun is one entry as oracle-health.sh runs it: one working copy, the
// replay seeds installed, the control (must be green), then the patches, then
// the planted run, judged by the marker rule. The control log is the one of
// this entry, not a shared one.
func (r *runner) entryRun(rep Report, d Defect, controls *os.File) (Result, error) {
	res := func(o, det string) (Result, error) { return Result{Defect: d, Outcome: o, Detail: det}, nil }
	name := d.ID + "-" + rep.Gen
	wd, err := r.prepare(name)
	if err != nil {
		return Result{}, err
	}
	mod := filepath.Join(wd, d.ModuleDir)
	if _, err := os.Stat(filepath.Join(mod, "go.mod")); err != nil {
		return res(HarnessError, "module dir has no go.mod")
	}
	if d.ReplayDir != "" {
		if err := installReplay(d, mod); err != nil {
			return res(HarnessError, err.Error())
		}
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = defaultEntryTimeout
	}
	pkgs := []string{d.Pkg}
	class, clog := r.seedsRun(mod, "ctl-"+name, pkgs, d.Run, timeout)
	ctl, det := seedsOutcome(class)
	cres := ControlOK
	if class != classPass {
		cres = "control-FAIL(" + ctl + ")"
	}
	if class == classPass {
		det = "seeds only"
	}
	if err := r.line(controls, rep.Gen, d.ID, cres, det); err != nil {
		return Result{}, err
	}
	switch class {
	case classPass:
	case classSkip:
		return res(Skip, "the control skipped itself")
	default:
		return res(ControlFailed, "control: "+ctl)
	}
	if len(d.Patches) == 0 {
		return res(HarnessError, "patch does not apply")
	}
	for i, p := range d.Patches {
		if !r.applyPatchFile(wd, fmt.Sprintf("%s.%d", name, i+1), p) {
			return res(HarnessError, "patch does not apply")
		}
	}
	class, plog := r.seedsRun(mod, name, pkgs, d.Run, timeout)
	o, det := seedsOutcome(class)
	if class == classFail {
		o, det = r.judgeMarker(d, plog, clog)
	}
	return res(o, det)
}

// installReplay copies the regular files of the replay directory into the
// package's testdata/fuzz/<Target>, as oracle-health.sh's install_replay
// (`cp dir/* dest/`: files only). It needs a Target.
func installReplay(d Defect, mod string) error {
	if d.Target == "" || !safeName.MatchString(d.Target) || !filepath.IsLocal(d.Pkg) {
		return fmt.Errorf("replay needs a plain target and a local package")
	}
	dest := filepath.Join(mod, filepath.FromSlash(d.Pkg), "testdata", "fuzz", d.Target)
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return fmt.Errorf("replay install failed")
	}
	des, err := os.ReadDir(d.ReplayDir)
	if err != nil {
		return fmt.Errorf("replay install failed")
	}
	for _, de := range des {
		if !de.Type().IsRegular() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(d.ReplayDir, de.Name()))
		if err != nil || os.WriteFile(filepath.Join(dest, de.Name()), b, 0o644) != nil {
			return fmt.Errorf("replay install failed")
		}
	}
	return nil
}
