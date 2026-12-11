package telemetry

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// decodeStrict reads exactly one JSON object with no unknown field.
func decodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("more than one value")
	}
	return nil
}

func checkTime(s string) error {
	if _, err := time.Parse(timeLayout, s); err != nil {
		return errors.New("bad time stamp")
	}
	return nil
}

func readManifest(dir string) (Manifest, error) {
	var m Manifest
	b, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return m, err
	}
	if err := decodeStrict(b, &m); err != nil {
		return m, err
	}
	if m.Schema != Schema {
		return m, fmt.Errorf("schema %d, this reads %d", m.Schema, Schema)
	}
	if err := checkTime(m.Start); err != nil {
		return m, err
	}
	if m.End != "" {
		if err := checkTime(m.End); err != nil {
			return m, err
		}
	}
	if m.Host.Cores < 1 || len(m.Command) == 0 {
		return m, errors.New("no cores or no command")
	}
	return m, nil
}

// readLines decodes a .jsonl file. Lines that are not valid are skipped; the
// first of them is described in bad and their number is skipped. A file that is
// not there is empty.
func readLines[T any](dir, name string, check func(T) error) (out []T, skipped int, bad, err error) {
	f, err := os.Open(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil, nil
	}
	if err != nil {
		return nil, 0, nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for n := 1; sc.Scan(); n++ {
		var v T
		lerr := decodeStrict(sc.Bytes(), &v)
		if lerr == nil {
			lerr = check(v)
		}
		if lerr != nil {
			skipped++
			if bad == nil {
				bad = fmt.Errorf("%s line %d: %w", name, n, lerr)
			}
			continue
		}
		out = append(out, v)
	}
	return out, skipped, bad, sc.Err()
}

func checkSample(s Sample) error {
	if s.CPUBusy != nil && (*s.CPUBusy < 0 || *s.CPUBusy > 1) {
		return errors.New("cpu_busy outside 0..1")
	}
	if s.DiskBusy != nil && (*s.DiskBusy < 0 || *s.DiskBusy > 1) {
		return errors.New("disk_busy outside 0..1")
	}
	return checkTime(s.TS)
}

func checkEvent(e Event) error {
	if err := e.check(); err != nil {
		return err
	}
	return checkTime(e.TS)
}

// Validate checks every telemetry file that is in dir against schema 1. A file
// that is not there is not an error; an empty directory is.
func Validate(dir string) error {
	found := 0
	for _, name := range []string{ManifestFile, HostFile, EventsFile, ResultsFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			found++
		}
	}
	if found == 0 {
		return fmt.Errorf("%s has no telemetry file", dir)
	}
	var errs []error
	if _, err := readManifest(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, fmt.Errorf("%s: %w", ManifestFile, err))
	}
	_, _, bad, err := readLines(dir, HostFile, checkSample)
	errs = append(errs, bad, err)
	_, _, bad, err = readLines(dir, EventsFile, checkEvent)
	errs = append(errs, bad, err)
	_, _, bad, err = readLines(dir, ResultsFile, Result.check)
	errs = append(errs, bad, err)
	return errors.Join(errs...)
}
