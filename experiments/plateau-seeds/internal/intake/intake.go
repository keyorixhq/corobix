// Package intake validates model-written seed candidates and moves the
// accepted ones into a quarantine directory. Candidates are untrusted data:
// they are parsed, never executed; what lands in quarantine is the tool's own
// canonical re-encoding, named by its sha256; logs and the manifest carry
// paths and hashes, never candidate contents.
package intake

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/corpus"
)

const (
	Schema          = "plateau-seeds/intake/v1"
	ManifestName    = "manifest.json"
	DefaultMaxFile  = 64 << 10
	DefaultMaxArg   = 32 << 10
	DefaultMaxFiles = 500
)

type Options struct {
	Harness      string   // Fuzz function name, recorded in the manifest
	Types        []string // argument types from the harness
	ExistingSeed []string // corpus files already in the harness (f.Add); candidates equal to one are duplicates
	InDir        string
	Quarantine   string
	MaxFileBytes int64
	MaxArgBytes  int
	MaxFiles     int
	Log          io.Writer // progress and decisions; nil = silent
}

type Accepted struct {
	Path   string `json:"path"` // relative to the quarantine dir
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"payload_bytes"`
	Source string `json:"source"`
}

type Rejected struct {
	Source string `json:"source"`
	SHA256 string `json:"sha256,omitempty"` // of the raw file, when it was read
	Reason string `json:"reason"`
}

type Manifest struct {
	Schema   string     `json:"schema"`
	Harness  string     `json:"harness"`
	Types    []string   `json:"types"`
	Accepted []Accepted `json:"accepted"`
	Rejected []Rejected `json:"rejected"`
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (o *Options) logf(format string, a ...any) {
	if o.Log != nil {
		fmt.Fprintf(o.Log, "intake: "+format+"\n", a...)
	}
}

// name is a file name made safe for logs and JSON (untrusted, length capped).
func name(s string) string {
	if len(s) > 80 {
		s = s[:80] + "..."
	}
	return strconv.Quote(s)
}

// Run validates every regular file directly inside InDir.
func Run(o Options) (*Manifest, error) {
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFile
	}
	if o.MaxArgBytes <= 0 {
		o.MaxArgBytes = DefaultMaxArg
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = DefaultMaxFiles
	}
	if len(o.Types) == 0 {
		return nil, fmt.Errorf("no argument types")
	}
	in, err := filepath.Abs(o.InDir)
	if err != nil {
		return nil, err
	}
	q, err := filepath.Abs(o.Quarantine)
	if err != nil {
		return nil, err
	}
	if q == in || filepath.Dir(q) == in {
		return nil, fmt.Errorf("quarantine must not be the input directory or inside it")
	}
	if ents, err := os.ReadDir(q); err == nil && len(ents) > 0 {
		return nil, fmt.Errorf("quarantine %s is not empty", o.Quarantine)
	}
	entries, err := os.ReadDir(in)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(q, 0o700); err != nil {
		return nil, err
	}
	seen := map[string]string{}
	for _, s := range o.ExistingSeed {
		if r, err := corpus.Parse([]byte(s), o.Types, 0); err == nil {
			seen[sum([]byte(corpus.Encode(r.Lines)))] = "harness seed"
		}
	}
	m := &Manifest{Schema: Schema, Harness: o.Harness, Types: o.Types, Accepted: []Accepted{}, Rejected: []Rejected{}}
	o.logf("start: %d entries in input, caps file=%dB arg=%dB files=%d", len(entries), o.MaxFileBytes, o.MaxArgBytes, o.MaxFiles)
	reject := func(src, hash, why string) {
		m.Rejected = append(m.Rejected, Rejected{Source: src, SHA256: hash, Reason: why})
		o.logf("rejected %s: %s", name(src), why)
	}
	for i, e := range entries {
		src := e.Name()
		if i >= o.MaxFiles {
			reject(src, "", "file count cap exceeded")
			continue
		}
		p := filepath.Join(in, src)
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() {
			reject(src, "", "not a regular file")
			continue
		}
		if fi.Size() > o.MaxFileBytes {
			reject(src, "", "file larger than size cap")
			continue
		}
		raw, err := readCapped(p, o.MaxFileBytes)
		if err != nil {
			reject(src, "", "unreadable or grew past size cap")
			continue
		}
		rawSum := sum(raw)
		res, err := corpus.Parse(raw, o.Types, o.MaxArgBytes)
		if err != nil {
			reject(src, rawSum, err.Error())
			continue
		}
		canon := corpus.Encode(res.Lines)
		h := sum([]byte(canon))
		if prev, dup := seen[h]; dup {
			reject(src, rawSum, "duplicate of "+prev)
			continue
		}
		seen[h] = h[:12]
		if err := writeNew(filepath.Join(q, h), canon); err != nil {
			return nil, fmt.Errorf("write quarantine: %w", err)
		}
		m.Accepted = append(m.Accepted, Accepted{Path: h, SHA256: h, Bytes: res.Bytes, Source: src})
		o.logf("accepted %s sha256=%s", name(src), h)
	}
	sort.Slice(m.Accepted, func(i, j int) bool { return m.Accepted[i].SHA256 < m.Accepted[j].SHA256 })
	js, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeNew(filepath.Join(q, ManifestName), string(js)+"\n"); err != nil {
		return nil, err
	}
	o.logf("done: accepted=%d rejected=%d manifest=%s", len(m.Accepted), len(m.Rejected), filepath.Join(o.Quarantine, ManifestName))
	return m, nil
}

func readCapped(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("too large")
	}
	return b, nil
}

func writeNew(path, content string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ReadManifest loads a quarantine manifest.
func ReadManifest(dir string) (*Manifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m.Schema != Schema {
		return nil, fmt.Errorf("manifest schema %q, want %q", m.Schema, Schema)
	}
	return &m, nil
}
