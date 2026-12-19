// Package keep is the keep-only-if-it-adds-coverage filter: it replays each
// quarantined candidate under coverage, and keeps (greedily, best gain first)
// only those that cover blocks the current corpus does not.
package keep

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/intake"
	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/profile"
)

const Schema = "plateau-seeds/keep/v1"

// ErrHarnessFailed means the replay ran but the harness failed (a panic or an
// oracle hit). The candidate is set aside, not kept.
var ErrHarnessFailed = errors.New("harness failed during replay")

// Replayer replays the harness over the given corpus files (in addition to
// the harness's own f.Add seeds) and returns the coverage profile blocks.
type Replayer interface {
	Replay(files []string) ([]profile.Block, error)
}

type Options struct {
	Replayer   Replayer
	CorpusDir  string         // current corpus (files replayed as the baseline); "" = f.Add seeds only
	Quarantine string         // intake output
	OutDir     string         // kept seeds are copied here
	Include    *regexp.Regexp // only count blocks of matching profile files; nil = all
	Log        io.Writer
}

type Kept struct {
	SHA256 string `json:"sha256"`
	Path   string `json:"path"` // relative to OutDir
	Gain   int    `json:"new_blocks"`
	Stmts  int    `json:"new_stmts"`
}

type Report struct {
	Schema      string   `json:"schema"`
	Harness     string   `json:"harness"`
	BlocksTotal int      `json:"blocks_total"`
	BaseCovered int      `json:"base_covered"`
	Candidates  int      `json:"candidates"`
	Kept        []Kept   `json:"kept"`
	NoGain      []string `json:"no_gain"`        // sha256s
	Failed      []string `json:"harness_failed"` // sha256s: replay hit a panic/oracle failure
	Estimated   int      `json:"estimated_covered_after"`
	Measured    int      `json:"measured_covered_after"` // one replay of base + kept together
	DeltaBlocks int      `json:"delta_blocks"`           // Measured - BaseCovered
	DeltaStmts  int      `json:"delta_stmts"`
}

type cover struct {
	covered map[string]int // key -> stmts
	total   int
}

func coverOf(bl []profile.Block, inc *regexp.Regexp) cover {
	c := cover{covered: map[string]int{}}
	for _, b := range bl {
		if inc != nil && !inc.MatchString(b.File) {
			continue
		}
		c.total++
		if b.Covered() {
			c.covered[b.Key()] = b.NumStmt
		}
	}
	return c
}

func listFiles(dir string) ([]string, error) {
	if dir == "" {
		return nil, nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.Type().IsRegular() {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

func (o *Options) logf(f string, a ...any) {
	if o.Log != nil {
		fmt.Fprintf(o.Log, "keep: "+f+"\n", a...)
	}
}

// Run executes the filter.
func Run(o Options) (*Report, error) {
	man, err := intake.ReadManifest(o.Quarantine)
	if err != nil {
		return nil, fmt.Errorf("quarantine manifest: %w", err)
	}
	baseFiles, err := listFiles(o.CorpusDir)
	if err != nil {
		return nil, err
	}
	o.logf("baseline replay over %d corpus files", len(baseFiles))
	bl, err := o.Replayer.Replay(baseFiles)
	if err != nil {
		return nil, fmt.Errorf("baseline replay: %w", err)
	}
	base := coverOf(bl, o.Include)
	rep := &Report{
		Schema: Schema, Harness: man.Harness, BlocksTotal: base.total, BaseCovered: len(base.covered),
		Candidates: len(man.Accepted), Kept: []Kept{}, NoGain: []string{}, Failed: []string{},
	}
	type cand struct {
		sha, path string
		cov       cover
	}
	var cands []cand
	for i, a := range man.Accepted {
		p := filepath.Join(o.Quarantine, filepath.Base(a.Path))
		if err := verify(p, a.SHA256); err != nil {
			return nil, fmt.Errorf("candidate %s: %w", a.SHA256, err)
		}
		o.logf("replay %d/%d sha256=%s", i+1, len(man.Accepted), a.SHA256)
		cb, err := o.Replayer.Replay([]string{p})
		if errors.Is(err, ErrHarnessFailed) {
			rep.Failed = append(rep.Failed, a.SHA256)
			o.logf("harness failed on sha256=%s (set aside)", a.SHA256)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("replay %s: %w", a.SHA256, err)
		}
		cands = append(cands, cand{a.SHA256, p, coverOf(cb, o.Include)})
	}
	cur := map[string]int{}
	for k, v := range base.covered {
		cur[k] = v
	}
	gain := func(c cand) (n, stmts int) {
		for k, s := range c.cov.covered {
			if _, ok := cur[k]; !ok {
				n++
				stmts += s
			}
		}
		return
	}
	for len(cands) > 0 {
		best, bn, bs := -1, 0, 0
		for i, c := range cands {
			n, s := gain(c)
			if n > bn || (n == bn && n > 0 && c.sha < cands[best].sha) {
				best, bn, bs = i, n, s
			}
		}
		if best < 0 {
			break
		}
		c := cands[best]
		for k, s := range c.cov.covered {
			cur[k] = s
		}
		rep.Kept = append(rep.Kept, Kept{SHA256: c.sha, Path: c.sha, Gain: bn, Stmts: bs})
		cands = append(cands[:best], cands[best+1:]...)
	}
	for _, c := range cands {
		rep.NoGain = append(rep.NoGain, c.sha)
	}
	sort.Strings(rep.NoGain)
	sort.Strings(rep.Failed)
	rep.Estimated = len(cur)

	// Confirm with one replay of baseline + all kept seeds together.
	all := append([]string{}, baseFiles...)
	for _, k := range rep.Kept {
		all = append(all, filepath.Join(o.Quarantine, k.Path))
	}
	o.logf("confirmation replay over %d files (%d kept)", len(all), len(rep.Kept))
	fb, err := o.Replayer.Replay(all)
	if err != nil {
		return nil, fmt.Errorf("confirmation replay: %w", err)
	}
	fin := coverOf(fb, o.Include)
	rep.Measured = len(fin.covered)
	rep.DeltaBlocks = rep.Measured - rep.BaseCovered
	for k, s := range fin.covered {
		if _, ok := base.covered[k]; !ok {
			rep.DeltaStmts += s
		}
	}
	if err := writeOut(o.OutDir, o.Quarantine, rep); err != nil {
		return nil, err
	}
	o.logf("done: kept %d of %d, covered blocks %d -> %d (+%d), report %s", len(rep.Kept), rep.Candidates,
		rep.BaseCovered, rep.Measured, rep.DeltaBlocks, filepath.Join(o.OutDir, "keep.json"))
	return rep, nil
}

func verify(path, want string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	h := sha256.Sum256(b)
	if hex.EncodeToString(h[:]) != want {
		return fmt.Errorf("file does not match its manifest sha256 (tampered after intake?)")
	}
	return nil
}

func writeOut(out, quarantine string, rep *Report) error {
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	for _, k := range rep.Kept {
		b, err := os.ReadFile(filepath.Join(quarantine, k.Path))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, k.Path), b, 0o600); err != nil {
			return err
		}
	}
	js, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "keep.json"), append(js, '\n'), 0o600)
}
