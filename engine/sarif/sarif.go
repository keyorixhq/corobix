// Package sarif writes crbx-fz findings as SARIF 2.1.0, the format GitHub code
// scanning, VS Code and most security dashboards read. A finding becomes an
// annotation on the code under test, de-duplicated across runs by a fingerprint
// of its root-cause signature.
//
// What is deliberately not in the file: the crashing input (the rule is that
// crash bytes are never stored or shared by a report) and any panic text that
// could contain it. Only the message of a Go runtime error (index out of range,
// nil dereference) is passed through, because the runtime builds it from
// numbers, not from the data.
package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"
	"strings"

	"github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/triage"
)

const schema = "https://json.schemastore.org/sarif-2.1.0.json"

// FingerprintKey is the partialFingerprints key; the suffix is its version.
const FingerprintKey = "crbxFzSignature/v1"

type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri,omitempty"`
	Rules          []Rule `json:"rules"`
}

type Rule struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	ShortDescription Text    `json:"shortDescription"`
	DefaultConfig    *Config `json:"defaultConfiguration,omitempty"`
}

type Config struct {
	Level string `json:"level"`
}

type Text struct {
	Text string `json:"text"`
}

type Result struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             Text              `json:"message"`
	Locations           []Location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]string `json:"properties,omitempty"`
}

type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           Region           `json:"region"`
}

type ArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type Region struct {
	StartLine int `json:"startLine"`
}

// Level maps a rating label to a SARIF level.
func Level(label string) string {
	switch label {
	case "DEFECT":
		return "error"
	case "POSSIBLE VULNERABILITY":
		return "warning"
	}
	return "note"
}

// Fingerprint is the stable identity of a root cause across runs and machines.
func Fingerprint(signature string) string {
	h := sha256.Sum256([]byte(signature))
	return hex.EncodeToString(h[:16])
}

// text builds the message of a result.
func text(f run.Finding) string {
	var b strings.Builder
	b.WriteString(f.Target.DisplayName() + " " + triage.Describe(f.Class) + ".")
	if f.Class == triage.ClassPanicIndex || f.Class == triage.ClassPanicNil {
		if m := oneLine(f.Message, 160); m != "" {
			b.WriteString(" Runtime says: " + m + ".")
		}
	}
	b.WriteString(" " + f.Rating.Label + ": " + f.Rating.Rule)
	return b.String()
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// Build converts findings into a SARIF log. root is the module directory the
// locations are made relative to.
func Build(version string, findings []run.Finding, root string) Log {
	d := Driver{Name: "crbx-fz", Version: version, InformationURI: "https://github.com/keyorixhq/corobix", Rules: []Rule{}}
	classes := map[string]bool{}
	results := []Result{}
	for _, f := range findings {
		classes[f.Class] = true
		file, line := f.Location(root)
		if line < 1 {
			line = 1
		}
		results = append(results, Result{
			RuleID:  "crbx-fz/" + f.Class,
			Level:   Level(f.Rating.Label),
			Message: Text{text(f)},
			Locations: []Location{{PhysicalLocation{
				ArtifactLocation{URI: file, URIBaseID: "%SRCROOT%"}, Region{StartLine: line},
			}}},
			PartialFingerprints: map[string]string{FingerprintKey: Fingerprint(f.Signature)},
			Properties: map[string]string{
				"target":    f.Target.ID,
				"class":     f.Class,
				"rating":    f.Rating.Label,
				"reproduce": "crbx-fz quick --target '" + f.Target.ID + "' .",
			},
		})
	}
	var ids []string
	for c := range classes {
		ids = append(ids, c)
	}
	sort.Strings(ids)
	for _, c := range ids {
		d.Rules = append(d.Rules, Rule{
			ID: "crbx-fz/" + c, Name: c, ShortDescription: Text{"The function " + triage.Describe(c)},
			DefaultConfig: &Config{Level: "warning"},
		})
	}
	return Log{Schema: schema, Version: "2.1.0", Runs: []Run{{Tool: Tool{Driver: d}, Results: results}}}
}

// Write encodes the log as indented JSON.
func Write(w io.Writer, l Log) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(l)
}
