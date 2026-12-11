package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleEntries = "../../entries/testdata/entries.d"

func TestEntriesList(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := run([]string{"entries", "--dir", sampleEntries}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	for _, s := range []string{
		"6 entries", "plant 4, selftest 2", "none 5, pg 0, pg-superuser 1", "heavy:       2", "known-blind: 0",
		"canary-echo-pg", "authzdiff-plants",
	} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("missing %q in\n%s", s, out.String())
		}
	}
	// What an entry would run is not part of the listing.
	if strings.Contains(out.String(), "go test") {
		t.Errorf("CMD printed:\n%s", out.String())
	}
	out.Reset()
	if rc := run([]string{"entries", "--dir", sampleEntries, "--json"}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	var got entriesOut
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Total != 6 || len(got.Entries) != 6 || got.ByKind["plant"] != 4 || got.ByNeeds["pg-superuser"] != 1 ||
		got.Heavy != 2 || got.KnownBlind != 0 || got.Warnings == nil {
		t.Fatalf("%+v", got)
	}
}

func TestEntriesBadEntryListsNothing(t *testing.T) {
	dir := t.TempDir()
	for n, body := range map[string]string{
		"good.conf": "KIND=selftest\nCMD=true\nMARKERS=x\nKNOWN_BLIND=why\n",
		"bad.conf":  "NOPE=1\nnope\nKIND=selftest\nCMD=true\nMARKERS=x\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, extra := range [][]string{nil, {"--json"}} {
		var out, errb bytes.Buffer
		rc := run(append([]string{"entries", "--dir", dir}, extra...), &out, &errb)
		if rc != 2 || out.Len() != 0 {
			t.Fatalf("rc %d, stdout %q", rc, out.String())
		}
		for _, s := range []string{"bad.conf:1: unknown key", "bad.conf:2: not KEY=VALUE", "2 error(s)"} {
			if !strings.Contains(errb.String(), s) {
				t.Errorf("missing %q in %s", s, errb.String())
			}
		}
	}
	if err := os.Remove(filepath.Join(dir, "bad.conf")); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if rc := run([]string{"entries", "--dir", dir}, &out, &errb); rc != 0 || !strings.Contains(out.String(), "known-blind: 1") {
		t.Fatalf("rc %d: %s%s", rc, out.String(), errb.String())
	}
}

func TestEntriesUsage(t *testing.T) {
	for _, a := range [][]string{
		{"entries"}, {"entries", "--dir", t.TempDir()}, {"entries", "--dir", sampleEntries, "extra"},
	} {
		var out, errb bytes.Buffer
		if rc := run(a, &out, &errb); rc != 2 || out.Len() != 0 {
			t.Errorf("%v: rc %d %s", a, rc, out.String())
		}
	}
}
