package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const envSecretValue = "VALUE-must-not-be-recorded-7731"

// Rule 1: the name pattern.
func TestModelEnvNamePattern(t *testing.T) {
	for _, n := range []string{"user", "1USER", "US-ER", "USER ", "_X", "Us", "A.B"} {
		t.Setenv(n, "u") // set, so only the pattern can refuse it
		if err := (&Model{}).SetEnv([]string{n}); err == nil {
			t.Errorf("name %q accepted", n)
		}
	}
	t.Setenv("USER", "u")
	t.Setenv("LOGNAME", "l")
	if err := (&Model{}).SetEnv([]string{"USER", "LOGNAME"}); err != nil {
		t.Fatal(err)
	}
}

// Rule 2: the hard deny-list, even when asked and even when the variable is set.
func TestModelEnvDenyList(t *testing.T) {
	for _, n := range []string{"MY_API_KEY", "KEYRING", "GH_HOST", "GITHUB_ACTOR", "AWS_REGION", "ANTHROPIC_BASE_URL",
		"OPENAI_ORG", "SSH_AUTH_SOCK", "DB_PASSWORD", "DB_PASSWD", "X_TOKEN", "MY_SECRET", "GCP_CREDENTIALS",
		"LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_X"} {
		t.Setenv(n, "set")
		err := (&Model{}).SetEnv([]string{n})
		if err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%s not refused: %v", n, err)
		}
	}
}

// The runner's own variables cannot be replaced (HOME is the empty directory).
func TestModelEnvReservedRefused(t *testing.T) {
	for _, n := range []string{"HOME", "TMPDIR", "LANG", "PATH"} {
		if err := (&Model{}).SetEnv([]string{n}); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
}

// Rule 4: a name that is not set is an error, not an empty value; a set empty one is fine.
func TestModelEnvUnsetIsError(t *testing.T) {
	os.Unsetenv("SASTLLM_NOT_SET")
	if err := (&Model{}).SetEnv([]string{"SASTLLM_NOT_SET"}); err == nil || !strings.Contains(err.Error(), "not set") {
		t.Fatalf("err = %v", err)
	}
	t.Setenv("SASTLLM_EMPTY", "")
	if err := (&Model{}).SetEnv([]string{"SASTLLM_EMPTY"}); err != nil {
		t.Fatal(err)
	}
}

// The listed variable arrives; an unlisted one does not.
func TestModelEnvArrivesAndUnlistedDoesNot(t *testing.T) {
	mod, _ := module(t)
	t.Setenv("SASTLLM_PASSED", envSecretValue)
	t.Setenv("SASTLLM_OTHER", "other-value")
	m := fake(t, `cat >/dev/null
echo "passed=[$SASTLLM_PASSED] other=[$SASTLLM_OTHER]" >&2
echo '{"verdict":"keep","reason":"'"$SASTLLM_PASSED"'","data_path":[]}'`)
	if err := m.SetEnv([]string{"SASTLLM_PASSED"}); err != nil {
		t.Fatal(err)
	}
	c := m.Run("p")
	if c.Err != nil || !strings.Contains(string(c.Reply), envSecretValue) {
		t.Fatalf("passed variable did not arrive: %v %q", c.Err, c.Reply)
	}
	m.Cmd = fake(t, `cat >/dev/null; echo '{"verdict":"keep","reason":"r","data_path":[]}'`).Cmd
	out := filepath.Join(t.TempDir(), "o")
	s, err := Process([]Cand{cand("keep-me", 8, 8)}, Options{Module: mod, Window: 5, Model: m}, out)
	if err != nil {
		t.Fatal(err)
	}
	_ = s
	// Rule 3: only names in the audit record, never values.
	a := readFile(t, filepath.Join(out, "audit", "0000.json"))
	if !has(a, `"env_names"`) || !has(a, "SASTLLM_PASSED") {
		t.Fatalf("names not recorded: %s", a)
	}
	if has(a, "SASTLLM_OTHER") {
		t.Fatal("unlisted name recorded")
	}
	for _, f := range []string{"summary.json", "findings.json", "dropped.json"} {
		if b, err := os.ReadFile(filepath.Join(out, f)); err == nil && bytes.Contains(b, []byte(envSecretValue)) {
			t.Fatalf("value in %s", f)
		}
	}
	// the unlisted variable is not visible to the command
	m2 := fake(t, `cat >/dev/null; echo "[$SASTLLM_OTHER][$SASTLLM_PASSED]"`)
	if r := m2.Run("p"); string(r.Reply) != "[][]\n" {
		t.Fatalf("unlisted variable visible: %q", r.Reply)
	}
}

// Rule 3 for the audit record: the model echoing the value in its reply must not make the value
// appear in the audit record as an env value; recorded env is names only.
func TestModelEnvValueNotInAuditRecord(t *testing.T) {
	mod, _ := module(t)
	t.Setenv("SASTLLM_PASSED", envSecretValue)
	m := fake(t, `cat >/dev/null; echo "$SASTLLM_PASSED" >&2; echo '{"verdict":"keep","reason":"r","data_path":[]}'`)
	if err := m.SetEnv([]string{"SASTLLM_PASSED"}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "o")
	if _, err := Process([]Cand{cand("keep-me", 8, 8)}, Options{Module: mod, Window: 5, Model: m}, out); err != nil {
		t.Fatal(err)
	}
	filepath.Walk(out, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(envSecretValue)) {
				t.Errorf("value in %s", p)
			}
		}
		return nil
	})
}

// Rule 5: a reply that carries the passed value is still only data: bad JSON stays unsure.
func TestModelEnvReplyStaysData(t *testing.T) {
	mod, _ := module(t)
	t.Setenv("SASTLLM_PASSED", "$(touch /tmp/sastllm-pwn)")
	m := fake(t, `cat >/dev/null; echo "$SASTLLM_PASSED"`)
	if err := m.SetEnv([]string{"SASTLLM_PASSED"}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "o")
	s, err := Process([]Cand{cand("drop-me", 8, 8)}, Options{Module: mod, Window: 5, Model: m}, out)
	if err != nil {
		t.Fatal(err)
	}
	if s.Drop != 0 || s.Unsure != 1 {
		t.Fatalf("summary %+v", s)
	}
}

// The CLI refuses at start-up, before anything is created.
func TestModelEnvCLI(t *testing.T) {
	mod, _ := module(t)
	t.Setenv("MY_TOKEN", "x")
	cf := filepath.Join(t.TempDir(), "c.json")
	write(t, cf, "[]", 0o644)
	out := filepath.Join(t.TempDir(), "o")
	var so, se bytes.Buffer
	code := realMain([]string{"run", "--candidates", cf, "--module", mod, "--out", out, "--model-cmd", "/bin/true",
		"--model-name", "n", "--model-version", "v", "--temperature", "0", "--model-env", "MY_TOKEN"}, &so, &se)
	if code != 2 || !strings.Contains(se.String(), "refused") {
		t.Fatalf("code %d: %s", code, se.String())
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("output created")
	}
}

func TestModelEnvEmptyNameRefused(t *testing.T) {
	if err := (&Model{}).SetEnv([]string{""}); err == nil {
		t.Fatal("empty name accepted")
	}
}
