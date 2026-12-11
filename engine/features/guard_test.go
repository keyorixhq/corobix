package features

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// marker is a fixture input made only of characters every free-form column
// accepts, so that what stops it is the guard and not the shape of a field.
// It is not a crasher of anything.
const marker = "ZZmarkerQQfixtureXXbytesJJ0123456789"

func TestCheckOutputForms(t *testing.T) {
	in := []byte("\x00\x01" + marker + "\xff\xfe\"\n")
	quoted := fmt.Sprintf("%q", in)
	leaks := map[string]string{
		"raw":                 string(in),
		"raw excerpt":         "see " + marker[5:20] + " here",
		"hex":                 hex.EncodeToString(in),
		"hex upper":           strings.ToUpper(hex.EncodeToString(in)),
		"hex excerpt":         "x" + hex.EncodeToString(in[7:22]) + "y",
		"base64":              base64.StdEncoding.EncodeToString(in),
		"base64 url":          base64.URLEncoding.EncodeToString(in),
		"base64 excerpt":      base64.StdEncoding.EncodeToString(in[4:25]),
		"base64 in more data": base64.StdEncoding.EncodeToString(append([]byte("p"), in...)),
		"base64 shifted":      base64.StdEncoding.EncodeToString(append([]byte("pq"), in...)),
		"go-quoted":           "value " + quoted,
	}
	for name, out := range leaks {
		var l *Leak
		if err := CheckOutput([]byte("before\t"+out+"\tafter"), in); !errors.As(err, &l) {
			t.Errorf("%s: not detected", name)
		} else if strings.Contains(err.Error(), marker[:8]) {
			t.Errorf("%s: the error repeats the input", name)
		}
	}
	clean := "sha256\tlength\nabc\t42\tpanic-index\tpanic\tFuzzParse\t2026-12-11T00:00:00Z\tD-1\n"
	if err := CheckOutput([]byte(clean), in); err != nil {
		t.Errorf("clean output refused: %v", err)
	}
}

func TestCheckOutputShortInput(t *testing.T) {
	if err := CheckOutput([]byte("id=Qx9#kP."), []byte("Qx9#kP")); err == nil {
		t.Error("a whole input of MinInput bytes was not detected")
	}
	// Below MinInput nothing is searched; this is the documented limit.
	if err := CheckOutput([]byte("panic"), []byte("panic")); err != nil {
		t.Errorf("input below MinInput: %v", err)
	}
}

func TestCheckFields(t *testing.T) {
	long := strings.Repeat("a", MaxField+1)
	err := CheckFields(MaxField, []string{"ok", "target"}, []string{"x", long})
	if err == nil || !strings.Contains(err.Error(), "target") || strings.Contains(err.Error(), "aaaa") {
		t.Errorf("long field: %v", err)
	}
	if err := CheckFields(MaxField, nil, []string{long[:MaxField]}); err != nil {
		t.Errorf("field at the limit: %v", err)
	}
}

// Write must refuse on its own, whichever column the bytes arrived in.
func TestWriteRefusesLeakingRow(t *testing.T) {
	in := []byte(marker)
	base := Row{SHA256: strings.Repeat("ab", 32), Length: len(in), Class: "unclassified"}
	h := hex.EncodeToString(in)
	b := base64.RawStdEncoding.EncodeToString(in)
	for name, mut := range map[string]func(*Row){
		"raw in defect_id":    func(r *Row) { r.DefectID = marker },
		"raw in target":       func(r *Row) { r.Target = marker },
		"raw in oracle":       func(r *Row) { r.Oracle = marker },
		"hex in defect_id":    func(r *Row) { r.DefectID = h[:60] },
		"base64 in defect_id": func(r *Row) { r.DefectID = b },
		"long target":         func(r *Row) { r.Target = strings.Repeat("t", MaxField+1) },
		"free text class":     func(r *Row) { r.Class = "something else" },
		"free text time":      func(r *Row) { r.FoundAt = "yesterday" },
		"spaces in defect_id": func(r *Row) { r.DefectID = "two words" },
	} {
		r := base
		mut(&r)
		for _, format := range []string{TSV, JSON} {
			var w bytes.Buffer
			if err := (Set{Rows: []Row{r}, inputs: [][]byte{in}}).Write(&w, format); err == nil {
				t.Errorf("%s (%s): written", name, format)
			}
			if w.Len() != 0 {
				t.Errorf("%s (%s): %d bytes written despite the refusal", name, format, w.Len())
			}
		}
	}
	var w bytes.Buffer
	if err := (Set{Rows: []Row{base}, inputs: [][]byte{in}}).Write(&w, TSV); err != nil {
		t.Errorf("clean row refused: %v", err)
	}
}
