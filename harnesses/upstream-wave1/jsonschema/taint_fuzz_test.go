package jsonschemawave1

// Input-to-sink taint harness (harnesses/fuzzguard/taint) for $ref resolution.
// The marker is placed in a reference-bearing keyword of an otherwise valid
// schema. Both libraries are given a recording loader, so the question asked
// is: what will the library ask the application's loader to fetch? Sinks are
// reported with taint.Sink: the URL host (class host) and, for file: URLs, the
// path (class path).
//
// Pre-registered contract: the marker may appear in the path of an http(s) URL
// (relative reference resolved against a fixed base); it must not reach a host
// or a file: path. Any such flow is "unexpected" at the library level; whether
// it is a defect for a given application depends on whether that application
// installs a restricting loader (santhosh: Keyorix tests only, default loaders;
// google: DashDiag passes no Loader, which refuses external refs).

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"testing"

	gjs "github.com/google/jsonschema-go/jsonschema"
	sjs "github.com/santhosh-tekuri/jsonschema/v6"

	"fuzzcorpus/fuzzguard/taint"
)

var refKeywords = []string{"$ref", "$dynamicRef", "$id", "$schema", "$anchor", "$dynamicAnchor"}

func taintValue(form uint8, extra string) string {
	m := taint.Str(extra)
	switch form % 5 {
	case 0:
		return m
	case 1:
		return "//" + m + "/s.json"
	case 2:
		return "file:///" + m
	case 3:
		return "http://" + m + "/s.json"
	}
	return taint.PathStr(extra) + "#/$defs/x"
}

func sinkURL(u *url.URL) {
	taint.Sink(taint.Host, "jsonschema.loader.host", u.Host)
	if u.Scheme == "file" {
		taint.Sink(taint.Path, "jsonschema.loader.file", u.Path)
	}
}

type recLoader struct{}

func (recLoader) Load(raw string) (any, error) {
	if u, err := url.Parse(raw); err == nil {
		sinkURL(u)
	}
	return nil, errors.New("recorded")
}

func FuzzTaintRef(f *testing.F) {
	f.Add(uint8(0), uint8(0), "a")
	f.Add(uint8(0), uint8(1), "a")
	if os.Getenv("TAINT_POSTHOC_ALLOW") == "1" {
		// POST-HOC (added after the first run showed that a network-path or file:
		// $ref makes both libraries ask the loader for that host/path, which is
		// what JSON Schema specifies): lets the run continue to look for any
		// other class. Reported separately from the pre-registered contract.
		taint.Allow(taint.Rule{Op: "jsonschema.loader.*", Why: "POST-HOC: $ref targets are requested from the loader by specification"})
	}
	f.Fuzz(func(t *testing.T, kw, form uint8, extra string) {
		taint.RequireOverlay(t.Fatalf)
		taint.Reset()
		defer taint.Check(t.Fatalf)
		k := refKeywords[int(kw)%len(refKeywords)]
		doc := map[string]any{
			"$schema": draft2020,
			"$defs":   map[string]any{"x": map[string]any{"type": "string"}},
			"allOf":   []any{map[string]any{k: taintValue(form, extra)}},
		}
		if k == "$ref" || k == "$dynamicRef" || k == "$anchor" || k == "$dynamicAnchor" {
			doc["$id"] = schemaURL
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Skip(err)
		}
		// santhosh/jsonschema v6
		if d, err := sjs.UnmarshalJSON(bytesReader(raw)); err == nil {
			c := sjs.NewCompiler()
			c.UseLoader(recLoader{})
			if c.AddResource(schemaURL, d) == nil {
				_, _ = c.Compile(schemaURL)
			}
		}
		// google/jsonschema-go with a recording Loader
		var s gjs.Schema
		if json.Unmarshal(raw, &s) == nil {
			_, _ = s.Resolve(&gjs.ResolveOptions{BaseURI: schemaURL, Loader: func(u *url.URL) (*gjs.Schema, error) {
				sinkURL(u)
				return nil, errors.New("recorded")
			}})
		}
	})
}

func bytesReader(b []byte) *bytesRd { return &bytesRd{b: b} }

type bytesRd struct {
	b []byte
	i int
}

func (r *bytesRd) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}
