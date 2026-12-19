package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/keyorixhq/corobix/engine/internal/sampleloop"
	"github.com/keyorixhq/corobix/engine/telemetry"
)

const recordUsage = `usage: crbx-fz record --out DIR [--interval 5s] [--price-per-hour EUR] -- CMD ARGS...
       crbx-fz record report DIR`

// eventsEnv names the file the recorded command may append CRBX-EVENT lines to.
const eventsEnv = "CRBX_EVENTS"

// How often that file is read; an event gets the time it was read.
const eventsEvery = 500 * time.Millisecond

// cmdRecord runs a command and records the host while it runs. The exit status is
// that of the command (128+N when signal N ended it), 127 when it could not be
// started, 2 when nothing was recorded.
func cmdRecord(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "report" {
		if len(args) != 2 {
			fmt.Fprintln(stderr, recordUsage)
			return 2
		}
		if err := telemetry.Report(stdout, args[1]); err != nil {
			fmt.Fprintln(stderr, "crbx-fz record report:", err)
			return 2
		}
		return 0
	}
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "telemetry directory, must not exist (required)")
	interval := fs.Duration("interval", 5*time.Second, "time between host samples")
	price := fs.Float64("price-per-hour", 0, "price of this machine in EUR per hour, for the cost in the report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	argv := fs.Args()
	if *out == "" || len(argv) == 0 || *interval < 100*time.Millisecond || !(*price >= 0 && *price < 1e9) {
		fmt.Fprintln(stderr, recordUsage)
		return 2
	}
	w, err := telemetry.Create(*out)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz record:", err)
		return 2
	}
	// The raw lines may hold anything, so the file is outside the telemetry
	// directory and only what parses is copied there.
	tmp, err := os.MkdirTemp("", "crbxfz-record")
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz record:", err)
		return 2
	}
	defer os.RemoveAll(tmp)
	events := &eventTail{path: filepath.Join(tmp, "events"), w: w}
	if err := os.WriteFile(events.path, nil, 0o600); err != nil {
		fmt.Fprintln(stderr, "crbx-fz record:", err)
		return 2
	}
	m := telemetry.NewManifest(version, argv, *interval)
	if *price > 0 {
		m.PricePerHour = price
	}
	if err := w.WriteManifest(m); err != nil {
		fmt.Fprintln(stderr, "crbx-fz record:", err)
		return 2
	}

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr
	cmd.Env = append(os.Environ(), eventsEnv+"="+events.path)
	// A terminal sends Ctrl-C to the command itself, so SIGINT is only kept from
	// ending the recorder; SIGTERM and SIGHUP are passed on.
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)
	stopSampler := w.StartSampler(*interval)
	stopTail := sampleloop.Start(eventsEvery, eventsEvery, events.read)
	rc := 127
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, "crbx-fz record:", err)
	} else {
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		for waiting := true; waiting; {
			select {
			case s := <-sig:
				if s != os.Interrupt {
					_ = cmd.Process.Signal(s)
				}
			case err = <-done:
				waiting = false
			}
		}
		rc = exitCode(cmd.ProcessState)
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			fmt.Fprintln(stderr, "crbx-fz record:", err)
		}
	}
	stopTail()
	events.read()
	stopSampler()

	m.End, m.ExitCode, m.EventsRejected = telemetry.Now(), &rc, events.rejected
	if err := w.WriteManifest(m); err != nil {
		fmt.Fprintln(stderr, "crbx-fz record:", err)
	}
	// Only with a price: a run recorded without one writes no cost.json.
	if err := w.WriteServerCost(m); err != nil {
		fmt.Fprintln(stderr, "crbx-fz record: cost.json:", err)
	}
	if err := w.Err(); err != nil {
		fmt.Fprintln(stderr, "crbx-fz record: telemetry is incomplete:", err)
	}
	return rc
}

func exitCode(st *os.ProcessState) int {
	if ws, ok := st.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return st.ExitCode()
}

// maxEventLine is longer than any valid event line.
const maxEventLine = 2048

// eventTail copies the new complete lines of the events file into events.jsonl.
// It is used by one goroutine at a time.
type eventTail struct {
	path     string
	w        *telemetry.Writer
	offset   int64
	skipping bool // inside a line that is already too long
	rejected int
}

func (t *eventTail) read() {
	f, err := os.Open(t.path)
	if err != nil {
		return
	}
	defer f.Close()
	buf := make([]byte, 64<<10)
	for {
		n, _ := f.ReadAt(buf, t.offset)
		chunk := buf[:n]
		used := 0
		for {
			i := bytes.IndexByte(chunk[used:], '\n')
			if i < 0 {
				break
			}
			t.line(chunk[used : used+i])
			used += i + 1
		}
		// A line that never ends is not kept in memory: drop it as it comes.
		if rest := n - used; rest > maxEventLine {
			used, t.skipping = n, true
		}
		t.offset += int64(used)
		if used == 0 || n < len(buf) {
			return
		}
	}
}

func (t *eventTail) line(b []byte) {
	if t.skipping || len(b) > maxEventLine {
		t.skipping = false
		t.rejected++
		return
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return
	}
	e, err := telemetry.ParseEventLine(string(b))
	if err != nil {
		t.rejected++
		return
	}
	t.w.Event(e.Phase, e.Event, e.ID, e.Fields)
}

const telemetryHelp = "also write events.jsonl and results.jsonl into this directory (see crbx-fz record)"

// openTelemetry is the writer of --telemetry; nil, which writes nothing, without it.
func openTelemetry(dir string) (*telemetry.Writer, error) {
	if dir == "" {
		return nil, nil
	}
	return telemetry.Open(dir)
}

// warnTelemetry says that the record is incomplete; the exit status stays that of the run.
func warnTelemetry(stderr io.Writer, cmd string, w *telemetry.Writer) {
	if err := w.Err(); err != nil {
		fmt.Fprintf(stderr, "crbx-fz %s: telemetry is incomplete: %v\n", cmd, err)
	}
}
