// Package telemetry is the record of one run on one machine: what the host was
// (manifest.json), how busy it was (host.jsonl), what the run was doing
// (events.jsonl) and what came out (results.jsonl). One directory per run.
//
// It never holds input bytes, crash data, output of the recorded command or its
// environment. Every free-text value is held to a short, fixed character set
// (see Validate), and the command line is cut down by SanitizeArgs.
//
// The format is described in docs/design/2026-12-11-run-telemetry-schema.md.
package telemetry

import (
	"fmt"
	"regexp"
	"strings"
)

// Schema is the version in manifest.json. A change that a reader of version 1
// would misread needs a new number.
const Schema = 1

// File names inside a telemetry directory.
const (
	ManifestFile = "manifest.json"
	HostFile     = "host.jsonl"
	EventsFile   = "events.jsonl"
	ResultsFile  = "results.jsonl"
)

// Kinds of event.
const (
	Start = "start"
	End   = "end"
	Note  = "note"
)

// timeLayout is UTC with milliseconds; `date -u +%FT%T.%3NZ` writes the same.
const timeLayout = "2006-01-02T15:04:05.000Z"

// Manifest is manifest.json. It is written at the start of a run and again at the
// end; one without "end" is a run that is still going or was killed.
type Manifest struct {
	Schema       int      `json:"schema"`
	Host         Host     `json:"host"`
	Engine       Engine   `json:"engine"`
	Command      []string `json:"command"` // as cut down by SanitizeArgs
	Start        string   `json:"start"`
	End          string   `json:"end,omitempty"`
	ExitCode     *int     `json:"exit_code,omitempty"`
	PricePerHour *float64 `json:"price_per_hour_eur,omitempty"`
	Sampling     Sampling `json:"sampling"`
	// EventsRejected counts lines of the CRBX_EVENTS file that were not a valid event.
	EventsRejected int `json:"events_rejected,omitempty"`
}

// Host is the machine. There is no host name or address on purpose.
type Host struct {
	Cores         int    `json:"cores"`
	MemTotalBytes int64  `json:"mem_total_bytes,omitempty"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	GoVersion     string `json:"go_version"` // the Go that built the writer
}

// Engine is the build of crbx-fz that wrote the record.
type Engine struct {
	Version string `json:"version"`
	Commit  string `json:"commit"` // "unknown" for a build without VCS stamping
}

// Sampling says whether host.jsonl is being written.
type Sampling struct {
	Host      bool    `json:"host"`
	IntervalS float64 `json:"interval_s,omitempty"`
	Note      string  `json:"note,omitempty"`
}

// Sample is one line of host.jsonl. A field is absent when the host did not say.
type Sample struct {
	TS                string   `json:"ts"`
	CPUBusy           *float64 `json:"cpu_busy,omitempty"` // 0..1 over the time since the previous sample
	Load1             *float64 `json:"load1,omitempty"`
	Load5             *float64 `json:"load5,omitempty"`
	Load15            *float64 `json:"load15,omitempty"`
	MemAvailableBytes *int64   `json:"mem_available_bytes,omitempty"`
	SwapUsedBytes     *int64   `json:"swap_used_bytes,omitempty"`
	PSICPU            *float64 `json:"psi_cpu_some_avg10,omitempty"` // percent, from /proc/pressure
	PSIMem            *float64 `json:"psi_mem_some_avg10,omitempty"`
	PSIIO             *float64 `json:"psi_io_some_avg10,omitempty"`
	DiskBusy          *float64 `json:"disk_busy,omitempty"` // 0..1, the busiest physical disk
	CPUTempC          *float64 `json:"cpu_temp_c,omitempty"`
}

// Event is one line of events.jsonl.
type Event struct {
	TS     string            `json:"ts"`
	Phase  string            `json:"phase"`
	Event  string            `json:"event"` // start, end or note
	ID     string            `json:"id"`
	Fields map[string]string `json:"fields,omitempty"`
}

// Result is one line of results.jsonl.
type Result struct {
	Kind           string  `json:"kind"`
	ID             string  `json:"id"`
	Outcome        string  `json:"outcome"`
	WallS          float64 `json:"wall_s"`
	Execs          *int64  `json:"execs,omitempty"`
	ExecsPerSec    *int64  `json:"execs_per_sec,omitempty"`
	NewInteresting *int64  `json:"new_interesting,omitempty"`
}

// Limits of the text in events and results.
const (
	maxName   = 64  // phase, kind, outcome, field key
	maxID     = 200 // id
	maxValue  = 64  // field value
	maxFields = 8
)

// No spaces, quotes, '=' or control characters in any of them, so that none can
// carry a line of output or an input.
var (
	nameRE  = regexp.MustCompile(`^[A-Za-z0-9_.:-]+$`)
	idRE    = regexp.MustCompile(`^[A-Za-z0-9_.:/@#,+*()\[\]-]+$`)
	valueRE = regexp.MustCompile(`^[A-Za-z0-9_.:/@#,+%-]*$`)
	badID   = regexp.MustCompile(`[^A-Za-z0-9_.:/@#,+*()\[\]-]`)
	// secretRE marks a name whose value is never written.
	secretRE = regexp.MustCompile(`(?i)token|secret|passw|passphrase|credential|api[-_]?key|private[-_]?key|auth|cookie`)
)

// Dropped stands where a value was left out.
const Dropped = "<dropped>"

// CleanID makes an id out of a name of the engine (a target, a defect): other
// characters become "_" and the result is cut to the allowed length.
func CleanID(s string) string {
	s = badID.ReplaceAllString(s, "_")
	if len(s) > maxID {
		s = s[:maxID]
	}
	if s == "" {
		return "_"
	}
	return s
}

func okName(s string) bool { return len(s) <= maxName && nameRE.MatchString(s) }
func okID(s string) bool   { return len(s) <= maxID && idRE.MatchString(s) }

// check does not put the refused text into its error: it may be what must not be written.
func (e Event) check() error {
	switch {
	case !okName(e.Phase):
		return fmt.Errorf("event: bad phase")
	case e.Event != Start && e.Event != End && e.Event != Note:
		return fmt.Errorf("event: kind is not start, end or note")
	case !okID(e.ID):
		return fmt.Errorf("event: bad id")
	case len(e.Fields) > maxFields:
		return fmt.Errorf("event: more than %d fields", maxFields)
	}
	for k, v := range e.Fields {
		if !okName(k) {
			return fmt.Errorf("event: bad field name")
		}
		if v != Dropped && (len(v) > maxValue || !valueRE.MatchString(v)) {
			return fmt.Errorf("event: bad value of a field")
		}
		if v != Dropped && secretRE.MatchString(k) {
			return fmt.Errorf("event: a field named like a secret has a value")
		}
	}
	return nil
}

// redact replaces the values of fields whose name says they are secret.
func redact(fields map[string]string) map[string]string {
	if len(fields) == 0 {
		return nil
	}
	out := make(map[string]string, len(fields))
	for k, v := range fields {
		if secretRE.MatchString(k) {
			v = Dropped
		}
		out[k] = v
	}
	return out
}

func (r Result) check() error {
	switch {
	case !okName(r.Kind):
		return fmt.Errorf("result: bad kind")
	case !okID(r.ID):
		return fmt.Errorf("result: bad id")
	case !okName(r.Outcome):
		return fmt.Errorf("result: bad outcome")
	case !(r.WallS >= 0) || r.WallS > 1e12: // also refuses NaN
		return fmt.Errorf("result: bad wall_s")
	}
	for _, n := range []*int64{r.Execs, r.ExecsPerSec, r.NewInteresting} {
		if n != nil && *n < 0 {
			return fmt.Errorf("result: negative count")
		}
	}
	return nil
}

// ParseEventLine reads one line a shell driver appended to the CRBX_EVENTS file:
//
//	CRBX-EVENT <phase> <start|end|note> <id> [k=v ...]
//
// The returned event has no TS.
func ParseEventLine(line string) (Event, error) {
	f := strings.Fields(line)
	if len(f) < 4 || f[0] != "CRBX-EVENT" {
		return Event{}, fmt.Errorf("not a CRBX-EVENT line")
	}
	e := Event{Phase: f[1], Event: f[2], ID: f[3]}
	for _, kv := range f[4:] {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return Event{}, fmt.Errorf("event: a field is not k=v")
		}
		if e.Fields == nil {
			e.Fields = map[string]string{}
		}
		e.Fields[k] = v
	}
	e.Fields = redact(e.Fields)
	return e, e.check()
}
