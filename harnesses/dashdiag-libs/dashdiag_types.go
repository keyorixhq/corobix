// Package dashdiaglibsfuzz fuzzes github.com/modelcontextprotocol/go-sdk
// v1.8.0's JSON-RPC message decode and typed-tool-input-argument decode
// paths, as used by DashDiag's `dsd mcp` command.
package dashdiaglibsfuzz

// The five input structs below are hand-copied verbatim (field names, json
// tags, jsonschema tags) from dashdiag's cmd/mcp.go (private repo, not a
// module dependency here), lines 83-128 as of the dashdiag checkout at
// /Users/abeshkov/proj/dashdiag on 2026-09-25. They drive
// github.com/google/jsonschema-go's struct-tag inference exactly the way
// the real `dsd mcp` tools do: mcp.AddTool[In, Out] derives the tool's
// input JSON Schema from these exact tags, so copying them (not
// approximating a "similar" struct) is required for the schema this
// harness validates against to match production.
//
// mcpCaptureOutput (the Out type for dsd_capture) is intentionally NOT
// copied: this harness uses Out = the same type as In (an echo handler) for
// every tool, which only affects the OUTPUT schema, not the INPUT decode
// path under test.

type mcpHealthInput struct {
	Deep bool `json:"deep,omitempty" jsonschema:"run extended analysis: per-core CPU breakdown and top memory/IO consumers"`
	CVE  bool `json:"cve,omitempty"  jsonschema:"include CVE security advisory scan (CVSS>=7 WARN; >=9 or CISA KEV CRIT; may be slow)"`
}

type mcpCaptureInput struct {
	OutPath     string `json:"out_path"              jsonschema:"destination file path for the bundle (e.g. /tmp/host.tar.gz)"`
	Sanitize    bool   `json:"sanitize,omitempty"    jsonschema:"best-effort redaction of credentials from the bundle before writing"`
	Identifiers bool   `json:"identifiers,omitempty" jsonschema:"also redact IPv4, MAC, and hostname (implies sanitize)"`
}

type mcpReplayInput struct {
	BundlePath string `json:"bundle_path" jsonschema:"path to a bundle created with dsd_capture or dsd capture --raw"`
}

type mcpDiffInput struct {
	BaselinePath string `json:"baseline_path" jsonschema:"path to the baseline (before) bundle"`
	CurrentPath  string `json:"current_path"  jsonschema:"path to the current (after) bundle"`
}

type mcpShareInput struct {
	Format   string `json:"format,omitempty"    jsonschema:"output format: md|html|text|blob (default: text)"`
	FromPath string `json:"from_path,omitempty" jsonschema:"optional path to a past run to share instead of running collectors now -- a snapshot.json or a bundle.tar.gz created by dsd_capture"`
	Deep     bool   `json:"deep,omitempty"      jsonschema:"run extended analysis (live run only, ignored with from_path)"`
	CVE      bool   `json:"cve,omitempty"       jsonschema:"include CVE security advisory scan (live run only, ignored with from_path)"`
}
