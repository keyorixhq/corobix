package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/features"
)

// The guard test of export-features: a fixture crasher with recognisable bytes,
// next to the log and meta.txt of a bundle that quote them, goes through the
// command; neither stream may hold them raw, hex-encoded or base64-encoded.
func TestExportFeaturesNeverPrintsTheInput(t *testing.T) {
	input := "\x00GUARDFIXTURE-recognisable-input-bytes\xff\xfe-END"
	file := fmt.Sprintf("go test fuzz v1\n[]byte(%q)\n", input)
	d := filepath.Join(t.TempDir(), "proj/pkg/FuzzGuard/cafe")
	if err := os.MkdirAll(filepath.Join(d, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"cafe":       file,
		"meta.txt":   "input_mtime=2026-12-01T00:00:00Z\n--- failure (first log) ---\npanic: bad input " + input + "\n",
		"logs/a.log": "panic: bad input " + input + "\n",
	} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, format := range []string{"tsv", "json"} {
		var out, errOut bytes.Buffer
		if rc := run([]string{"export-features", "--format", format, "--defect-id", "D-1", d}, &out, &errOut); rc != 0 {
			t.Fatalf("%s: exit %d: %s", format, rc, errOut.String())
		}
		all := out.String() + errOut.String()
		for form, s := range map[string]string{
			"raw":       "GUARDFIXTURE",
			"raw tail":  "input-bytes",
			"hex":       hex.EncodeToString([]byte("GUARDFIXTURE")),
			"hex upper": strings.ToUpper(hex.EncodeToString([]byte("GUARDFIXTURE"))),
			"base64 0":  base64.StdEncoding.EncodeToString([]byte("GUARDFIXTURE")),
			"base64 1":  base64.StdEncoding.EncodeToString([]byte("UARDFIXTU")),
			"base64 2":  base64.StdEncoding.EncodeToString([]byte("ARDFIXTUR")),
		} {
			if strings.Contains(all, s) {
				t.Errorf("%s: output holds the input (%s)", format, form)
			}
		}
		if err := features.CheckOutput([]byte(all), []byte(input), []byte(file[len("go test fuzz v1\n"):])); err != nil {
			t.Errorf("%s: %v", format, err)
		}
		if !strings.Contains(out.String(), "panic-other") || !strings.Contains(out.String(), "D-1") || !strings.Contains(out.String(), "FuzzGuard") {
			t.Errorf("%s: row is missing its features", format)
		}
		if format == "tsv" {
			lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
			if len(lines) != 2 || lines[0] != strings.Join(features.Columns, "\t") {
				t.Fatalf("want a header and one row, got %d lines", len(lines))
			}
			v := strings.Split(lines[1], "\t")
			if len(v) != len(features.Columns) {
				t.Fatalf("%d fields", len(v))
			}
			if err := features.CheckFields(features.MaxField, features.Columns, v); err != nil {
				t.Error(err)
			}
		}
	}
}

func TestExportFeaturesExitCodes(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "in")
	if err := os.WriteFile(f, []byte("fixture-input-used-as-defect-id"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		args []string
		rc   int
	}{
		{"no path", nil, 2},
		{"bad format", []string{"--format", "csv", f}, 2},
		{"missing path", []string{filepath.Join(d, "absent")}, 2},
		{"guard refuses", []string{"--defect-id", "fixture-input-used-as-defect-id", f}, 1},
		{"ok", []string{f}, 0},
	} {
		var out, errOut bytes.Buffer
		if rc := run(append([]string{"export-features"}, c.args...), &out, &errOut); rc != c.rc {
			t.Errorf("%s: exit %d, want %d: %s", c.name, rc, c.rc, errOut.String())
		}
		if c.rc != 0 && out.Len() != 0 {
			t.Errorf("%s: wrote to stdout", c.name)
		}
		if strings.Contains(errOut.String(), "used-as-defect") {
			t.Errorf("%s: stderr repeats the input", c.name)
		}
	}
}
