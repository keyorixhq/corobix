package telemetry

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Writer appends to the files of one telemetry directory. Every line is one
// write to a file opened for appending, so `crbx-fz record` and the command it
// records can share a directory.
//
// A nil Writer does nothing, so a caller with telemetry off needs no test.
// Failures do not stop the run that is being recorded: the first one is kept
// and returned by Err.
type Writer struct {
	dir string
	now func() time.Time

	mu  sync.Mutex
	err error
}

// Open writes into dir, creating it when it is not there.
func Open(dir string) (*Writer, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return nil, err
	}
	return &Writer{dir: abs, now: time.Now}, nil
}

// Create is Open for a directory that must not exist yet.
func Create(dir string) (*Writer, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return nil, err
	}
	if err := os.Mkdir(abs, 0o755); err != nil {
		return nil, err
	}
	return &Writer{dir: abs, now: time.Now}, nil
}

// Dir is the absolute path of the directory.
func (w *Writer) Dir() string { return w.dir }

// Err is the first thing that could not be written, if any.
func (w *Writer) Err() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func (w *Writer) fail(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err == nil && err != nil {
		w.err = err
	}
}

func (w *Writer) stamp() string { return w.now().UTC().Format(timeLayout) }

// Event appends one event, stamped now. The value of a field whose name looks
// like a secret is replaced. An event outside the limits is not written.
func (w *Writer) Event(phase, event, id string, fields map[string]string) {
	if w == nil {
		return
	}
	e := Event{TS: w.stamp(), Phase: phase, Event: event, ID: id, Fields: redact(fields)}
	if err := e.check(); err != nil {
		w.fail(err)
		return
	}
	w.fail(w.append(EventsFile, e))
}

// Result appends one result; wall_s is kept to two decimals.
func (w *Writer) Result(r Result) {
	if w == nil {
		return
	}
	r.WallS = math.Round(r.WallS*100) / 100
	if err := r.check(); err != nil {
		w.fail(err)
		return
	}
	w.fail(w.append(ResultsFile, r))
}

// Sample appends one line to host.jsonl, stamped now.
func (w *Writer) Sample(s Sample) {
	if w == nil {
		return
	}
	s.TS = w.stamp()
	w.fail(w.append(HostFile, s))
}

// encode is compact JSON in the order of the struct fields, map keys sorted,
// "<" and ">" not escaped.
func encode(v any, indent string) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", indent)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func (w *Writer) append(name string, v any) error {
	line, err := encode(v, "")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(w.dir, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(line)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// WriteManifest replaces manifest.json; a reader sees the old one or the new one.
func (w *Writer) WriteManifest(m Manifest) error {
	b, err := encode(m, "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(w.dir, ManifestFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(w.dir, ManifestFile))
}
