package vdiff

// Shared corpus feeder (DUALV1): kept inputs of BOTH versions of a library are
// pooled, and only those that reach changed code are kept as the corpus that
// vdiff replays. Reach is measured by the callers (RunCover, one build per
// version); this file holds the part that needs no build: collecting, de-
// duplicating, deciding, writing the kept corpus and describing it.
//
// Input bytes are copied between corpus directories (that is the point of a
// corpus) but appear in no report: an input is named by a 12-digit SHA-256
// prefix, which is also the file name in the kept corpus.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
)

// DefaultMaxInput is the largest input the feeder reads (bytes); larger files
// are counted as skipped.
const DefaultMaxInput = 1 << 20

// FeedLead is printed with every feeder report.
const FeedLead = "The kept corpus is the inputs that reach changed functions in at least one of the two builds; reach is a hint, an input that reaches nothing may still differ (a changed type, constant or variable is not a function). A difference vdiff finds on it is a lead for a person, not a finding."

// Source is one corpus directory and the version it came from.
type Source struct {
	Label string // "pinned" or "newer" (any short word)
	Dir   string
}

// Candidate is one distinct input (by content) found in the sources.
type Candidate struct {
	Digest string   // first 12 hex digits of SHA-256; the file name in the kept corpus
	From   []string // labels of the sources that had it, sorted
	Size   int
	path   string // first file with this content
}

// Collected is the pooled corpus.
type Collected struct {
	Cands      []Candidate // sorted by digest
	Files      map[string]int
	Duplicates int // files whose content was already pooled
	Skipped    int // not regular, or larger than the limit
}

// Collect reads the regular files directly inside each source directory
// (symbolic links and subdirectories are skipped), de-duplicates by content and
// returns the candidates sorted by digest. A missing directory is an error.
func Collect(srcs []Source, maxSize int64) (Collected, error) {
	if maxSize <= 0 {
		maxSize = DefaultMaxInput
	}
	c := Collected{Files: map[string]int{}}
	byFull := map[string]*Candidate{}
	short := map[string]string{} // digest12 -> full digest
	for _, s := range srcs {
		es, err := os.ReadDir(s.Dir)
		if err != nil {
			return c, err
		}
		c.Files[s.Label] += 0
		for _, e := range es {
			if !e.Type().IsRegular() {
				c.Skipped++
				continue
			}
			p := filepath.Join(s.Dir, e.Name())
			st, err := os.Stat(p)
			if err != nil {
				return c, err
			}
			if st.Size() > maxSize {
				c.Skipped++
				continue
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return c, err
			}
			c.Files[s.Label]++
			sum := sha256.Sum256(b)
			full := hex.EncodeToString(sum[:])
			if prev, ok := short[full[:12]]; ok && prev != full {
				return c, fmt.Errorf("two different inputs share the digest prefix %s: refusing to merge", full[:12])
			}
			short[full[:12]] = full
			if x, ok := byFull[full]; ok {
				c.Duplicates++
				if !contains(x.From, s.Label) {
					x.From = append(x.From, s.Label)
				}
				continue
			}
			byFull[full] = &Candidate{Digest: full[:12], From: []string{s.Label}, Size: len(b), path: p}
		}
	}
	for _, x := range byFull {
		sort.Strings(x.From)
		c.Cands = append(c.Cands, *x)
	}
	sort.Slice(c.Cands, func(i, j int) bool { return c.Cands[i].Digest < c.Cands[j].Digest })
	return c, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Stage copies the candidates into a new temporary directory under their digest
// names (what RunCover and Run read). The caller removes it.
func (c Collected) Stage() (dir string, names []string, err error) {
	dir, err = os.MkdirTemp("", "crbxfz-vdiff-feed-")
	if err != nil {
		return "", nil, err
	}
	for _, x := range c.Cands {
		if err := copyFile(x.path, filepath.Join(dir, x.Digest)); err != nil {
			os.RemoveAll(dir)
			return "", nil, err
		}
		names = append(names, x.Digest)
	}
	return dir, names, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// ReachSet is what one build reached: per input digest, the keys of the changed
// functions reached; Unmeasured lists inputs that left no profile.
type ReachSet struct {
	Label      string // the build: "pinned" or "newer"
	Reach      map[string][]string
	Unmeasured []string
}

// KeptInput describes one input of the kept corpus, by digest only.
type KeptInput struct {
	Digest  string   `json:"digest"`
	From    []string `json:"from"`       // corpora that had it
	ReachIn []string `json:"reached_in"` // builds in which it reaches changed code
	Reaches []string `json:"reaches"`    // changed functions (file and name), union over the builds
}

// FeedReport describes a feeder run. It carries counts, digests and function
// names; never input bytes.
type FeedReport struct {
	Target     string         `json:"target,omitempty"`
	Sources    map[string]int `json:"source_files"`
	Candidates int            `json:"distinct_inputs"`
	Duplicates int            `json:"duplicates"`
	Skipped    int            `json:"skipped_files"`
	Kept       []KeptInput    `json:"kept"`
	Dropped    int            `json:"dropped_no_reach"`
	Unmeasured int            `json:"unmeasured_inputs"` // no profile in any build and no reach in the others
	Funcs      map[string]int `json:"changed_functions"` // per build: how many changed or removed functions were measured against
	Written    string         `json:"written,omitempty"` // output directory, "" for a dry run
	Lead       string         `json:"lead"`
}

// Decide keeps the candidates that reach changed code in at least one build. An
// input with no profile in a build counts as reaching nothing there. The order
// is by digest.
func Decide(c Collected, sets []ReachSet) FeedReport {
	rep := FeedReport{Sources: c.Files, Candidates: len(c.Cands), Duplicates: c.Duplicates,
		Skipped: c.Skipped, Kept: []KeptInput{}, Funcs: map[string]int{}, Lead: FeedLead}
	unm := map[string]int{} // digest -> builds without a profile
	for _, s := range sets {
		for _, d := range s.Unmeasured {
			unm[d]++
		}
	}
	for _, x := range c.Cands {
		k := KeptInput{Digest: x.Digest, From: x.From, ReachIn: []string{}, Reaches: []string{}}
		seen := map[string]bool{}
		for _, s := range sets {
			if keys := s.Reach[x.Digest]; len(keys) > 0 {
				k.ReachIn = append(k.ReachIn, s.Label)
				for _, key := range keys {
					if !seen[key] {
						seen[key] = true
						k.Reaches = append(k.Reaches, key)
					}
				}
			}
		}
		sort.Strings(k.ReachIn)
		sort.Strings(k.Reaches)
		switch {
		case len(k.ReachIn) > 0:
			rep.Kept = append(rep.Kept, k)
		default:
			rep.Dropped++
			if unm[x.Digest] > 0 {
				rep.Unmeasured++
			}
		}
	}
	return rep
}

// WriteKept copies the kept inputs into outDir, named by digest. outDir must not
// exist or must be empty: nothing is overwritten. It returns an error when outDir
// is one of the source directories.
func WriteKept(outDir string, srcs []Source, c Collected, rep FeedReport) error {
	abs, err := filepath.Abs(outDir)
	if err != nil {
		return err
	}
	for _, s := range srcs {
		if sa, err := filepath.Abs(s.Dir); err == nil && sa == abs {
			return fmt.Errorf("output directory %s is a source directory", outDir)
		}
	}
	if es, err := os.ReadDir(outDir); err == nil && len(es) > 0 {
		return fmt.Errorf("output directory %s is not empty", outDir)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	byDigest := map[string]Candidate{}
	for _, x := range c.Cands {
		byDigest[x.Digest] = x
	}
	for _, k := range rep.Kept {
		if err := copyFile(byDigest[k.Digest].path, filepath.Join(outDir, k.Digest)); err != nil {
			return err
		}
	}
	return nil
}
