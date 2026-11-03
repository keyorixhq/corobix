package dashdiaglibsfuzz

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// toolNames mirrors the order/names of the 5 real dsd_* tools registered by
// dashdiag's cmd/mcp.go runMCP. Index into this slice is what fuzz seeds use
// to select a tool.
var toolNames = [5]string{"dsd_health", "dsd_capture", "dsd_replay", "dsd_diff", "dsd_share"}

// echo handlers: each returns the exact decoded, schema-validated input
// struct back as both the tool's Out value (-> StructuredContent) and its
// JSON text content. This turns "did decode succeed and preserve every
// field correctly" into a checkable round-trip: the fuzz target can decode
// the tool's OWN input bytes independently (stdlib encoding/json) and
// compare against what the SDK's real decode-plus-schema-validate path
// produced. A real handler does real work with these fields instead; using
// echo handlers here isolates the SDK's decode/validate machinery from any
// application logic, which is exactly the surface this harness targets.

func handleHealth(_ context.Context, _ *mcp.CallToolRequest, in mcpHealthInput) (*mcp.CallToolResult, mcpHealthInput, error) {
	return nil, in, nil
}

func handleCapture(_ context.Context, _ *mcp.CallToolRequest, in mcpCaptureInput) (*mcp.CallToolResult, mcpCaptureInput, error) {
	return nil, in, nil
}

func handleReplay(_ context.Context, _ *mcp.CallToolRequest, in mcpReplayInput) (*mcp.CallToolResult, mcpReplayInput, error) {
	return nil, in, nil
}

func handleDiff(_ context.Context, _ *mcp.CallToolRequest, in mcpDiffInput) (*mcp.CallToolResult, mcpDiffInput, error) {
	return nil, in, nil
}

func handleShare(_ context.Context, _ *mcp.CallToolRequest, in mcpShareInput) (*mcp.CallToolResult, mcpShareInput, error) {
	return nil, in, nil
}

// newTestServer builds an *mcp.Server with the same 5 tools, names, and
// input struct shapes dashdiag's runMCP registers (descriptions omitted --
// they don't affect the input schema or decode path).
func newTestServer() *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "dashdiag-fuzz-server", Version: "0.0.0"}, nil)
	mcp.AddTool(srv, &mcp.Tool{Name: toolNames[0], Description: "health"}, handleHealth)
	mcp.AddTool(srv, &mcp.Tool{Name: toolNames[1], Description: "capture"}, handleCapture)
	mcp.AddTool(srv, &mcp.Tool{Name: toolNames[2], Description: "replay"}, handleReplay)
	mcp.AddTool(srv, &mcp.Tool{Name: toolNames[3], Description: "diff"}, handleDiff)
	mcp.AddTool(srv, &mcp.Tool{Name: toolNames[4], Description: "share"}, handleShare)
	return srv
}

// connectedClient wires a fresh server and client together over
// mcp.NewInMemoryTransports() (net.Pipe-backed, no real sockets, no
// subprocess) and completes the real MCP initialize handshake. Callers must
// call the returned close func exactly once.
func connectedClient(ctx context.Context) (*mcp.ClientSession, func(), error) {
	srv := newTestServer()
	ct, st := mcp.NewInMemoryTransports()

	if _, err := srv.Connect(ctx, st, nil); err != nil {
		return nil, nil, err
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "dashdiag-fuzz-client", Version: "0.0.0"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		return nil, nil, err
	}
	closeFn := func() {
		_ = cs.Close()
	}
	return cs, closeFn, nil
}
