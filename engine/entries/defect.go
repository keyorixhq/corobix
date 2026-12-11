package entries

import "slices"

// ModeSeeds replays the seed corpus only; it is how every oracle-health entry runs.
const ModeSeeds = "seeds"

// Defect is the defect record of the unified model
// (docs/design/2026-12-11-one-rig-oracle-health-plant-unification.md, step 3).
//
// It does not carry everything needed to run an entry: RUN, MODULE_DIR,
// TIMEOUT, CMD, KNOWN_BLIND and the replay settings stay on the Entry.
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
	}
	switch e.Needs {
	case NeedsPG:
		d.Requires = []string{"postgres"}
	case NeedsPGSuperuser:
		d.Requires = []string{"postgres-superuser"}
	}
	return d
}
