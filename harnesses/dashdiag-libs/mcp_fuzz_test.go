package dashdiaglibsfuzz

import (
	"context"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ---------------------------------------------------------------------------
// Positive controls -- run BEFORE trusting any fuzz result. Each proves the
// harness reaches the real SDK decode/dispatch code and produces a correct,
// observable result, through the exact entry point the corresponding fuzz
// target below drives.
// ---------------------------------------------------------------------------

// TestPositiveControl_ToolCallRoundTrips proves FuzzMCPToolArguments's entry
// point (a real client+server pair over mcp.NewInMemoryTransports, a real
// tools/call round trip) decodes well-formed arguments correctly, and that
// the schema-enforcement properties the fuzz target relies on as its oracle
// (required fields, additionalProperties:false) are real, not assumed.
func TestPositiveControl_ToolCallRoundTrips(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cs, closeFn, err := connectedClient(ctx)
	if err != nil {
		t.Fatalf("connectedClient: %v", err)
	}
	defer closeFn()

	// 1. Well-formed call decodes correctly.
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "dsd_health",
		Arguments: json.RawMessage(`{"deep":true,"cve":false}`),
	})
	if err != nil {
		t.Fatalf("dsd_health call: %v", err)
	}
	if res.IsError {
		t.Fatalf("dsd_health: unexpected tool error: %v", res.Content)
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("dsd_health: expected TextContent, got %T", res.Content[0])
	}
	var got mcpHealthInput
	if err := json.Unmarshal([]byte(text.Text), &got); err != nil {
		t.Fatalf("dsd_health: decoding echoed content: %v (text=%s)", err, text.Text)
	}
	if !got.Deep || got.CVE {
		t.Fatalf("dsd_health: decoded fields wrong: got %+v, want {Deep:true CVE:false}", got)
	}

	// 2. Required-field enforcement: mcpReplayInput.BundlePath has no
	// `omitempty`, so jsonschema-go's struct inference marks it `required`
	// (confirmed by reading infer.go directly: a field is appended to
	// s.Required unless it carries "omitempty" or "omitzero"). This is NOT
	// something Go's json.Unmarshal enforces on its own -- if this
	// assertion ever fails, the SDK stopped enforcing schema-derived
	// "required" and dashdiag's mcpReplayInput.BundlePath (and
	// mcpCaptureInput.OutPath, mcpDiffInput's two path fields) would
	// silently zero-value instead of being rejected.
	res2, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "dsd_replay",
		Arguments: json.RawMessage(`{}`),
	})
	if err == nil && !res2.IsError {
		t.Fatalf("dsd_replay: missing required bundle_path should be rejected, got success: %+v", res2)
	}

	// 3. additionalProperties:false enforcement: an unknown extra field is
	// rejected, not silently ignored (confirmed by reading infer.go: struct
	// schemas set AdditionalProperties = falseSchema()).
	res3, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "dsd_health",
		Arguments: json.RawMessage(`{"deep":true,"bogus_extra_field":1}`),
	})
	if err == nil && !res3.IsError {
		t.Fatalf("dsd_health: unknown extra field should be rejected, got success: %+v", res3)
	}
}

// TestPositiveControl_RawFrameReachesDecode proves FuzzMCPJSONRPCFrame's
// entry point (raw bytes over an mcp.IOTransport backed by two io.Pipes, no
// client library involved) reaches the same real decode/dispatch code and
// produces a correct end-to-end result -- a hand-rolled initialize +
// notifications/initialized + tools/call sequence, newline-delimited, gets
// a real tools/call response back with the expected decoded content.
func TestPositiveControl_RawFrameReachesDecode(t *testing.T) {
	srv := newTestServer()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	transport := &mcp.IOTransport{Reader: inR, Writer: outW}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := srv.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("srv.Connect: %v", err)
	}
	defer sess.Close()

	// Use protocol version 2025-11-25 (the traditional
	// initialize/notifications-initialized/tools-call flow), not the
	// 2026-07-28 "new protocol" (which replaces some of these methods and
	// isn't what this positive control is characterizing).
	frames := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"raw-fuzz-client","version":"0.0.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dsd_health","arguments":{"deep":true,"cve":false}}}`,
	}

	readDone := make(chan string, 1)
	go func() {
		buf := make([]byte, 64*1024)
		var acc strings.Builder
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			n, err := outR.Read(buf)
			if n > 0 {
				acc.Write(buf[:n])
				if strings.Contains(acc.String(), `"deep":true`) {
					break
				}
			}
			if err != nil {
				break
			}
		}
		readDone <- acc.String()
	}()

	go func() {
		for _, fr := range frames {
			if _, err := inW.Write([]byte(fr + "\n")); err != nil {
				return
			}
		}
	}()

	select {
	case out := <-readDone:
		if !strings.Contains(out, `"deep":true`) {
			t.Fatalf("raw frame positive control: expected response containing %q, got: %s", `"deep":true`, out)
		}
	case <-time.After(4 * time.Second):
		t.Fatalf("raw frame positive control: timed out waiting for a tools/call response")
	}

	_ = inW.Close()
	_ = outW.Close()
}

// ---------------------------------------------------------------------------
// Fuzz target 1: typed tool-argument decode, through a real client+server
// pair connected over mcp.NewInMemoryTransports() (net.Pipe -- no real
// sockets, no subprocess).
// ---------------------------------------------------------------------------

func FuzzMCPToolArguments(f *testing.F) {
	f.Add(uint8(0), []byte(`{"deep":true,"cve":true}`))
	f.Add(uint8(1), []byte(`{"out_path":"/tmp/x.tar.gz","sanitize":true,"identifiers":false}`))
	f.Add(uint8(2), []byte(`{"bundle_path":"/tmp/x.tar.gz"}`))
	f.Add(uint8(3), []byte(`{"baseline_path":"/tmp/a","current_path":"/tmp/b"}`))
	f.Add(uint8(4), []byte(`{"format":"md","from_path":"","deep":false,"cve":false}`))
	// Structurally interesting, but not crash-inducing, seeds:
	f.Add(uint8(2), []byte(`{}`))                                              // missing required field
	f.Add(uint8(0), []byte(`{"deep":"notabool"}`))                             // wrong type
	f.Add(uint8(0), []byte(`{"deep":true,"unknown_extra_field":123}`))         // extra field
	f.Add(uint8(0), []byte(`{"deep":{"nested":{"garbage":true}}}`))            // nested garbage in a bool field
	f.Add(uint8(4), []byte("{\"format\":\"md\",\"from_path\":\"a\\u0000b\"}")) // embedded NUL
	f.Add(uint8(4), []byte(`{"format":"éè中文\ud83d"}`))                         // unicode incl. lone surrogate half
	f.Add(uint8(4), []byte(`{"format":"`+strings.Repeat("A", 50000)+`"}`))     // huge string
	deepNestSeed := []byte(`{"deep":` + strings.Repeat("[", 1500) + strings.Repeat("]", 1500) + `}`)
	f.Add(uint8(0), deepNestSeed) // exceeds internal/json's 1000-level depth cap

	f.Fuzz(func(t *testing.T, toolIdx uint8, body []byte) {
		if !json.Valid(body) {
			// Non-JSON garbage as "arguments" can't be carried through
			// mcp.CallToolParams.Arguments (an `any` marshaled client-side
			// via encoding/json.RawMessage, which requires valid JSON) --
			// that case is exercised at the wire-frame level instead, by
			// FuzzMCPJSONRPCFrame, which controls the raw bytes directly.
			return
		}
		if len(body) > 2<<20 {
			return // keep bursts fast; huge-string coverage is in the seed corpus
		}

		idx := int(toolIdx) % len(toolNames)
		name := toolNames[idx]

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		cs, closeFn, err := connectedClient(ctx)
		if err != nil {
			t.Fatalf("connectedClient: %v", err)
		}
		defer closeFn()

		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: json.RawMessage(body)})
		if err != nil {
			// A clean Go error (protocol-level rejection) is a fine outcome.
			// The oracle for "did something silently go wrong" is the
			// round-trip check below on the SUCCESS path; the oracle for
			// "did something silently go catastrophically wrong" is go test
			// -fuzz's own panic/crash detection on the whole process, which
			// this function does not (and must not) recover() around.
			return
		}
		if res == nil {
			t.Fatalf("tool %q: CallTool returned (nil, nil) for body=%s", name, body)
		}
		if res.IsError {
			return // clean application/schema-validation error result
		}
		if len(res.Content) == 0 {
			t.Fatalf("tool %q: successful result has no content, body=%s", name, body)
		}
		text, ok := res.Content[0].(*mcp.TextContent)
		if !ok {
			t.Fatalf("tool %q: expected TextContent, got %T", name, res.Content[0])
		}
		checkRoundTrip(t, name, idx, body, text.Text)
	})
}

// checkRoundTrip independently decodes the fuzzer's own input bytes with
// plain stdlib encoding/json and compares against what the SDK's real
// decode-plus-schema-validate path produced (echoed back verbatim by the
// handlers in server.go). A successful tools/call implies the arguments
// passed schema validation (required fields present, no unknown properties,
// correct types), so both decodes should agree on every field; any
// disagreement means the SDK's decode path (segmentio/encoding/json,
// wrapped by internal/json) silently produced a different struct than
// standard Go JSON semantics would -- a real correctness bug, not a crash.
func checkRoundTrip(t *testing.T, name string, idx int, body []byte, gotText string) {
	t.Helper()
	switch idx {
	case 0:
		roundTrip[mcpHealthInput](t, name, body, gotText)
	case 1:
		roundTrip[mcpCaptureInput](t, name, body, gotText)
	case 2:
		roundTrip[mcpReplayInput](t, name, body, gotText)
	case 3:
		roundTrip[mcpDiffInput](t, name, body, gotText)
	case 4:
		roundTrip[mcpShareInput](t, name, body, gotText)
	}
}

func roundTrip[T any](t *testing.T, name string, body []byte, gotText string) {
	t.Helper()
	var want T
	if err := json.Unmarshal(body, &want); err != nil {
		t.Fatalf("tool %q: SDK accepted arguments (body=%s) that stdlib json.Unmarshal into %T rejects: %v", name, body, want, err)
		return
	}
	var got T
	if err := json.Unmarshal([]byte(gotText), &got); err != nil {
		t.Fatalf("tool %q: decoding echoed output failed: %v (text=%s)", name, err, gotText)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("tool %q: round-trip mismatch: body=%s want=%+v got=%+v", name, body, want, got)
	}
}

// ---------------------------------------------------------------------------
// Fuzz target 2: top-level JSON-RPC envelope decode, driving raw fuzzer
// bytes directly at mcp.Server over an mcp.IOTransport backed by two
// io.Pipes -- no client library, no real sockets, no subprocess.
// ---------------------------------------------------------------------------

func FuzzMCPJSONRPCFrame(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dsd_health","arguments":{"deep":true}}}`))
	f.Add([]byte(`not json at all`))
	f.Add([]byte(``))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1}`))                                                            // no method, has id -> treated as a Response
	f.Add([]byte(`{"jsonrpc":"2.0","method":"tools/call","id":"abc","params":[1,2,3]}`))                 // params is an array, not object
	f.Add([]byte(`{"jsonrpc":"2.0","id":{"nested":true},"method":"ping"}`))                              // id of the wrong type (object)
	f.Add([]byte(`{"jsonrpc":"2.0","id":1.5,"method":"ping"}`))                                          // id is a non-integer number
	f.Add([]byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]`)) // batch
	f.Add([]byte(`[]`))                                                                                  // empty batch
	f.Add([]byte(`{"jsonrpc":"1.0","id":1,"method":"ping"}`))                                            // wrong version tag
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":123}`))                                               // method wrong type
	deep := strings.Repeat("[", 2000) + strings.Repeat("]", 2000)
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dsd_health","arguments":` + deep + `}}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<18 {
			data = data[:1<<18]
		}
		runOneFrame(t, data)
	})
}

// runOneFrame drives one raw fuzzer-controlled frame through a fresh
// mcp.Server connected over an in-memory io.Pipe-backed IOTransport. Its
// oracle is: (1) go test -fuzz's own crash detector, for a panic anywhere
// in the decode/dispatch path -- nothing here recovers from one, by design;
// (2) an explicit t.Fatalf if the server's connection goroutine does not
// exit within a bounded grace period after the input is fully delivered and
// the context is canceled, distinguishing a real hang from a clean
// rejection or a clean (possibly delayed) response.
func runOneFrame(t *testing.T, data []byte) {
	t.Helper()
	srv := newTestServer()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	transport := &mcp.IOTransport{Reader: inR, Writer: outW}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	connDone := make(chan struct{})
	go func() {
		defer close(connDone)
		sess, err := srv.Connect(ctx, transport, nil)
		if err == nil && sess != nil {
			<-ctx.Done()
			_ = sess.Close()
		}
	}()

	// Drain the server's output so a response write never blocks on us.
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		buf := make([]byte, 4096)
		for {
			if _, err := outR.Read(buf); err != nil {
				return
			}
		}
	}()

	// Feed the frame, then close the write end so the server's frame reader
	// observes EOF instead of blocking forever on an unterminated line.
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		_, _ = inW.Write(data)
		_, _ = inW.Write([]byte("\n"))
		_ = inW.Close()
	}()

	select {
	case <-writeDone:
	case <-time.After(2 * time.Second):
	}

	cancel()
	_ = inR.Close()
	_ = outR.Close()
	_ = outW.Close()

	select {
	case <-connDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("server connection goroutine did not exit within 2s after cancel -- possible hang for input %q", data)
	}
	<-drainDone
}
