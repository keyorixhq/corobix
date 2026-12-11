package entries

import (
	"path/filepath"
	"slices"
	"strings"
)

// ModeSeeds replays the seed corpus only; it is how every oracle-health entry runs.
const ModeSeeds = "seeds"

// Defect is the defect record of the unified model
// (docs/design/2026-12-11-one-rig-oracle-health-plant-unification.md, step 3).
//
// It carries what a seeds run needs: PKG, RUN, MODULE_DIR, TIMEOUT, the patch
// files, KNOWN_BLIND and the REPLAY_DIR files. What the engine never runs
// stays on the Entry (CMD, REPLAY_GEN); an entry that needs it is marked
// Unsupported and skipped.
type Defect struct {
	ID         string   `json:"id"`
	Target     string   `json:"target,omitempty"`
	Pkg        string   `json:"pkg,omitempty"`
	Patch      []string `json:"patch,omitempty"`
	Difficulty string   `json:"difficulty,omitempty"` // entries have none
	Mode       string   `json:"mode"`
	Marker     string   `json:"marker,omitempty"` // all markers, separated by " || "
	Heavy      bool     `json:"heavy"`
	Requires   []string `json:"requires,omitempty"`
	Family     string   `json:"family,omitempty"`

	Run        string `json:"run,omitempty"`
	ModuleDir  string `json:"module_dir,omitempty"`
	Timeout    int    `json:"timeout_s,omitempty"`
	KnownBlind string `json:"known_blind,omitempty"`
	// ReplayDir is the directory of REPLAY_DIR (inside the entries directory,
	// whose path LoadDir records); its files are the seeds to replay.
	ReplayDir string `json:"replay_dir,omitempty"`
	// Unsupported says why the engine cannot run the entry: a fixed word.
	Unsupported string `json:"unsupported,omitempty"`
}

// Defect maps the entry to the unified record.
func (e Entry) Defect() Defect {
	d := Defect{
		ID:     e.ID,
		Target: e.Target,
		Pkg:    e.Pkg,
		Patch:  slices.Clone(e.PatchFiles),
		Mode:   ModeSeeds,
		Marker: e.Markers,
		Heavy:  e.Heavy,
		Family: e.Family,

		Run:        e.Run,
		ModuleDir:  e.ModuleDir,
		Timeout:    e.Timeout,
		KnownBlind: e.KnownBlind,
	}
	switch {
	case e.Kind == KindSelftest:
		d.Unsupported = "selftest-not-supported"
	case e.ReplayGen != "":
		d.Unsupported = "replay-gen-not-supported"
	case !filepath.IsLocal(e.ModuleDir):
		d.Unsupported = "module-dir-not-local"
	case strings.HasPrefix(e.Pkg, "-"):
		d.Unsupported = "pkg-not-a-package-path"
	case e.ReplayDir != "" && (e.Dir == "" || !filepath.IsLocal(e.ReplayDir)):
		d.Unsupported = "replay-dir-not-local"
	case e.ReplayDir != "":
		d.ReplayDir = filepath.Join(e.Dir, e.ReplayDir)
	}
	switch e.Needs {
	case NeedsPG:
		d.Requires = []string{"postgres"}
	case NeedsPGSuperuser:
		d.Requires = []string{"postgres-superuser"}
	}
	return d
}
