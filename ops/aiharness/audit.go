package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// AttemptRecord is record.json of one attempt (design 3.4). It holds hashes and
// verdicts. It never holds input bytes of a crash: stage logs are a verdict and a
// hash, only the compile step keeps its first lines.
type AttemptRecord struct {
	Function     string        `json:"function"`
	Role         string        `json:"role"`
	Attempt      int           `json:"attempt"`
	PlanSHA      string        `json:"plan_sha256"`
	EngineCommit string        `json:"engine_commit"`
	Model        ModelRecord   `json:"model"`
	PromptSHA    string        `json:"prompt_sha256"`
	ReplySHA     string        `json:"reply_sha256,omitempty"`
	FileSHA      string        `json:"file_sha256,omitempty"`
	Rejected     string        `json:"extract_rejection,omitempty"`
	ModelError   string        `json:"model_error,omitempty"`
	Stages       []StageRecord `json:"stages"`
	TokensIn     int           `json:"tokens_in"`  // -1 = unknown
	TokensOut    int           `json:"tokens_out"` // -1 = unknown
	WallMS       int64         `json:"wall_ms"`
	Cost         string        `json:"cost"`
	Verdict      string        `json:"verdict"`
	Reason       string        `json:"reason,omitempty"`
}

// ModelRecord is what was asked of the model, as given on the command line. The
// command line itself can carry a secret, so only its hash is kept.
type ModelRecord struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Temperature string `json:"temperature"`
	CmdSHA      string `json:"cmd_sha256"`
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9_.-]`)

// AttemptDir is audit/<lib>/<function>/attempt-N; retries are kept.
func AttemptDir(audit, lib, id string, n int) string {
	return filepath.Join(audit, unsafeName.ReplaceAllString(lib, "_"), unsafeName.ReplaceAllString(id, "_"), "attempt-"+itoa(n))
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// WriteAttempt stores the prompt, the raw reply, the extracted file and the
// record. Existing files are never overwritten.
func WriteAttempt(dir string, rec AttemptRecord, prompt, reply, file string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	put := func(name, s string) error {
		if s == "" {
			return nil
		}
		return writeNew(filepath.Join(dir, name), []byte(s))
	}
	if err := put("prompt.txt", prompt); err != nil {
		return err
	}
	if err := put("reply.txt", reply); err != nil {
		return err
	}
	if err := put("harness_test.go", file); err != nil {
		return err
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeNew(filepath.Join(dir, "record.json"), append(b, '\n'))
}

func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
