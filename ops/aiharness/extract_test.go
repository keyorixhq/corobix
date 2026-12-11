package main

import (
	"strings"
	"testing"
)

const okFile = "package aiharness\n\nimport \"testing\"\n\nfunc FuzzX(f *testing.F) {}\n"

func TestExtractFile(t *testing.T) {
	if got, err := ExtractFile("text\n```go\n" + okFile + "```\nbye"); err != nil || !strings.Contains(got, "FuzzX") {
		t.Fatalf("%q %v", got, err)
	}
	for name, reply := range map[string]string{
		"none": "no code here",
		"two":  "```go\na\n```\n```go\nb\n```",
		"lang": "```python\nprint(1)\n```",
	} {
		if _, err := ExtractFile(reply); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestCheckSafety(t *testing.T) {
	with := func(imp, body string) string {
		return "package aiharness\n\nimport (\n\t\"testing\"\n\t" + imp + "\n)\n\nvar _ = 1\n\nfunc FuzzX(f *testing.F) { " + body + " }\n"
	}
	bad := map[string]string{
		"os/exec":  with(`"os/exec"`, ""),
		"net":      with(`"net"`, ""),
		"net/http": with(`"net/http"`, ""),
		"syscall":  with(`"syscall"`, ""),
		"unsafe":   with(`"unsafe"`, ""),
		"plugin":   with(`"plugin"`, ""),
		"cgo":      with(`"C"`, ""),
		"abs path": with(`"bytes"`, `_ = "/etc/passwd"`),
		"dotdot":   with(`"bytes"`, `_ = "../../x"`),
		"home":     with(`"bytes"`, `_ = "~/.ssh"`),
		"syntax":   "package x\nfunc {",
	}
	for name, src := range bad {
		if why := CheckSafety(src); why == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, src := range map[string]string{
		"plain":    okFile,
		"strings":  with(`"strings"`, `_ = strings.ToUpper("a/b")`),
		"net-like": with(`"bytes"`, `_ = "internet"`),
		"relative": with(`"bytes"`, `_ = "testdata/x"`),
	} {
		if why := CheckSafety(src); why != "" {
			t.Errorf("%s: rejected: %s", name, why)
		}
	}
	if why := CheckSafety(with(`"os/exec"`, "")); why != "imports os/exec" {
		t.Errorf("reason %q", why)
	}
}
