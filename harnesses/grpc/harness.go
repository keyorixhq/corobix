// Package fuzzgrpc stands up a real *grpc.Server, backed by the exact
// google.golang.org/grpc version Keyorix pins (v1.83.2, see
// /Users/abeshkov/proj/keyorix/go.mod), with an interceptor chain that
// mirrors the CHAIN ORDERING and message-size-limit configuration of
// Keyorix's real gRPC server (/Users/abeshkov/proj/keyorix/server/grpc/server.go).
//
// This package intentionally does NOT import Keyorix's server/grpc package
// (which requires unexported internal/core, internal/config, and generated
// pb types that are impractical to wire up standalone). Instead it hand-mirrors
// the two structural properties server.go actually establishes, citing exact
// lines:
//
//  1. grpc.MaxRecvMsgSize is always set (server.go:161-168, the
//     EffectiveMaxRequestBodyBytes() call, which wins over the earlier
//     DeriveMaxRequestBodySize call at server.go:42 since grpc.ServerOption
//     application is last-wins for repeated MaxRecvMsgSize options — verified
//     by reading grpc-go's server.go: each ServerOption.apply() mutates the
//     same field, so the later grpc.MaxRecvMsgSize(maxMsg) at line 166
//     unconditionally overwrites the effect of the earlier one at line 42).
//     Default value (no operator override): 10 MiB
//     (config_extra_test.go:515-518, TestEffectiveMaxRequestBodyBytes_Default).
//  2. grpc.ChainUnaryInterceptor lists RecoveryInterceptor FIRST (outermost),
//     then MetricsInterceptor, LoggingInterceptor, TimeoutInterceptor,
//     AuthInterceptor, GRPCRateLimitInterceptor (server.go:64-94). This harness
//     mirrors the Recovery-outermost / Auth-after-Logging-and-Timeout ordering
//     with two of the six (Recovery, Auth) — the two that matter for the
//     "does auth run before or after the message is parsed" adversarial
//     question in this pass. Metrics/Logging/Timeout/RateLimit are omitted as
//     immaterial to that question (none of them touch message content or
//     size, and none change what has already run by the time a message is
//     unmarshaled — see the doc comment on RecoveryInterceptor below for why
//     that determination doesn't actually depend on interceptor order at all).
//
// The harness max-recv-message-size is deliberately small (harnessMaxRecvMsgSize,
// 64 KiB) rather than Keyorix's real 10 MiB default, purely so a fuzzer-driven
// declared length that exceeds the limit is cheap to construct and the
// over-limit rejection path is exercised often. The size-check MECHANISM
// (parser.recvMsg checking the declared length against the configured limit
// BEFORE reading any message bytes — google.golang.org/grpc@v1.83.2/rpc_util.go:794-799)
// is identical regardless of what the limit's numeric value is.
package fuzzgrpc

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync/atomic"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// harnessMaxRecvMsgSize is this harness's configured MaxRecvMsgSize — see the
// package doc comment for why it's smaller than Keyorix's real default.
const harnessMaxRecvMsgSize = 64 * 1024

// fullMethod is the harness's single registered RPC's full method name, used
// both when registering the ServiceDesc and when crafting the gRPC ":path"
// pseudo-header for the raw HTTP/2 client in grpc_fuzz_test.go.
const fullMethod = "/fuzz.TestService/Echo"

// panicCount is incremented by recoveryInterceptor whenever it catches a
// panic that unwound out of the handler (or out of a later interceptor in
// the chain). A fuzz iteration checks this counter before and after each
// request round trip: an increase means a panic occurred and was merely
// recovered, not that "nothing went wrong" — the task's invariant is "the
// server never panics on malformed framing", not "the server never crashes
// the process", and RecoveryInterceptor existing is exactly why those two are
// different questions. See authenticateRequest / decodeBeforeInterceptor note
// below for the one class of panic RecoveryInterceptor structurally CANNOT
// catch.
var panicCount atomic.Int64

// lastPanic records the most recent panic's message for diagnostics.
var lastPanic atomic.Value // string

// injectPanicOnSentinel and panicSentinel exist ONLY for the positive-control
// test (TestPositiveControl_HarnessDetectsInjectedPanic in
// harness_positive_control_test.go). When injectPanicOnSentinel is false (the
// default, and the only state during real fuzzing) they are inert: no fuzz
// input can trigger them because the sentinel is 32 fixed bytes no mutation
// run in this pass happened to hit, and the flag itself must additionally be
// set to true, which only the positive-control test does, guarded by its own
// t.Cleanup to reset it. This is what lets one test file prove the recovery
// instrumentation actually fires on a real panic without that proof
// polluting the production-shaped fuzz path.
var injectPanicOnSentinel atomic.Bool

var panicSentinel = []byte("KEYORIX-FUZZ-POSITIVE-CONTROL-32")

// recoveryInterceptor mirrors Keyorix's RecoveryInterceptor
// (server/grpc/interceptors/recovery.go:13-28) exactly in behavior — recover,
// log, return a clean codes.Internal — with one addition: it also bumps
// panicCount so the fuzz target can detect that a panic happened at all,
// distinct from whether the client-visible outcome was clean.
func recoveryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp interface{}, err error) {
		defer func() {
			if r := recover(); r != nil {
				panicCount.Add(1)
				lastPanic.Store(fmt.Sprintf("%v", r))
				log.Printf("gRPC PANIC in %s: %v", info.FullMethod, r)
				err = status.Errorf(codes.Internal, "Internal server error")
			}
		}()
		return handler(ctx, req)
	}
}

// authInterceptor mirrors the load-bearing shape of Keyorix's AuthInterceptor
// (server/grpc/interceptors/auth.go:90-124): it runs INSIDE recoveryInterceptor
// in the chain (same relative order as the real chain's Recovery-then-...-then-Auth),
// and rejects any request lacking a specific bearer token before the handler
// (echo) runs. The real interceptor's actual token validation logic
// (authenticateRequest, auth.go:257-386) is irrelevant to this pass's transport
// question and is deliberately not reproduced — only the ordering property is.
func authInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, status.Errorf(codes.Unauthenticated, "Missing metadata")
		}
		auth := md.Get("authorization")
		if len(auth) == 0 || auth[0] != "Bearer valid-token" {
			return nil, status.Errorf(codes.Unauthenticated, "Invalid or expired token")
		}
		return handler(ctx, req)
	}
}

// echoHandler is a hand-written grpc.MethodDesc.Handler (the shape
// protoc-gen-go-grpc generates) rather than a generated one, since this
// harness has no .proto of its own. It decodes into wrapperspb.BytesValue —
// any well-formed protobuf message would do; BytesValue is used only because
// it is already a transitive dependency of google.golang.org/grpc and needs
// no code generation.
//
// Structurally, THIS is the load-bearing fact for the "does auth run before
// message parsing" adversarial question: dec(in) runs here, unconditionally,
// BEFORE `interceptor` (the chained Recovery->Auth interceptor) is ever
// invoked. This is not a Keyorix choice — it is how every
// protoc-gen-go-grpc-generated unary handler is shaped, and grpc-go's own
// server.go:1399-1443 (recvAndDecompress then md.Handler) confirms the
// pattern holds at the framework level too: the raw bytes are received IN
// FULL (subject to MaxRecvMsgSize) before md.Handler — and therefore before
// any interceptor, including the outermost Recovery one — ever runs. See
// grpc_fuzz_test.go's doc comment for what this means for the "auth before
// or after parsing" question.
func echoHandler(srv interface{}, ctx context.Context, dec func(interface{}) error, interceptor grpc.UnaryServerInterceptor) (interface{}, error) {
	in := new(wrapperspb.BytesValue)
	if err := dec(in); err != nil {
		return nil, err
	}

	if interceptor == nil {
		return in, nil
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethod}
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		// Positive-control hook — see injectPanicOnSentinel's doc comment.
		// Inert unless a test explicitly flips the flag. Deliberately placed
		// HERE, inside the innermost handler closure that
		// recoveryInterceptor's `defer recover()` wraps (recoveryInterceptor
		// is outermost in the chain but its deferred recover covers
		// everything handler(ctx, req) calls, including this closure) — this
		// simulates a panic inside an RPC METHOD BODY (e.g. a nil-pointer
		// bug in a real service.Method implementation), which is exactly the
		// class of panic RecoveryInterceptor exists to catch, and is the
		// safe, standing positive control
		// (TestPositiveControl_HarnessDetectsInjectedPanic).
		//
		// This is deliberately NOT placed before dec(in) above / before
		// interceptor is invoked: doing that once during this pass's
		// development reproduced the architectural gap documented in this
		// file's package doc comment and grpc_fuzz_test.go's package doc
		// comment — an UNCAUGHT panic that crashes the entire test process
		// (goroutine panic with no recover anywhere in grpc-go's server.go
		// call chain: processUnaryRPC -> handleStream -> serveStreams).
		// That is real, reproducible evidence (not merely inferred from
		// reading the source) but is not kept as a standing test here,
		// since a test that intentionally crashes the whole test binary
		// cannot coexist with other tests in the same `go test` invocation.
		if bv := req.(*wrapperspb.BytesValue).GetValue(); injectPanicOnSentinel.Load() && len(bv) >= len(panicSentinel) {
			match := true
			for i, b := range panicSentinel {
				if bv[i] != b {
					match = false
					break
				}
			}
			if match {
				panic("positive-control injected panic")
			}
		}
		return req, nil
	}
	return interceptor(ctx, in, info, handler)
}

var testServiceDesc = grpc.ServiceDesc{
	ServiceName: "fuzz.TestService",
	HandlerType: (*any)(nil),
	Methods: []grpc.MethodDesc{
		{MethodName: "Echo", Handler: echoHandler},
	},
	Streams:  []grpc.StreamDesc{},
	Metadata: "fuzz.proto",
}

// bufconnBufSize is the in-memory pipe's internal buffer size (per
// direction). Large enough to hold one fuzz-generated HEADERS+DATA burst
// without the synchronous pipe forcing extra read/write interleaving beyond
// what the protocol itself requires.
const bufconnBufSize = 4 << 20

// newHarnessServer builds the *grpc.Server described in the package doc
// comment and serves it over an IN-MEMORY listener
// (google.golang.org/grpc/test/bufconn — grpc-go's own bufconn package,
// already a transitive dependency, no new module needed). This
// deliberately makes ZERO real TCP connections and opens ZERO OS sockets or
// ephemeral ports: bufconn.Listener.Accept()/.Dial() hand back net.Conn
// values backed by an in-process buffered pipe, not a socket. This matters
// for THIS harness specifically because every fuzz iteration in
// grpc_fuzz_test.go opens a fresh "connection" (dial()) to drive one
// HTTP/2 stream — with a real net.Listener that would mean one real
// ephemeral TCP port per exec, which at go test -fuzz's iteration rate can
// exhaust the local ephemeral port range and disrupt OTHER processes on the
// same machine (confirmed as a real cross-pass hazard in this campaign — see
// the coordinator's mid-task note on this exact failure mode). bufconn's
// Accept()/Dial() calls are unlimited and free of that cost, since nothing
// touches the kernel's socket/port tables at all.
//
// The caller must call the returned stop func.
func newHarnessServer() (dial func() (net.Conn, error), stop func(), err error) {
	lis := bufconn.Listen(bufconnBufSize)

	opts := []grpc.ServerOption{
		grpc.MaxRecvMsgSize(harnessMaxRecvMsgSize),
		grpc.MaxSendMsgSize(harnessMaxRecvMsgSize),
		grpc.ChainUnaryInterceptor(
			recoveryInterceptor(),
			authInterceptor(),
		),
	}
	server := grpc.NewServer(opts...)
	server.RegisterService(&testServiceDesc, nil)

	go func() {
		_ = server.Serve(lis)
	}()

	return lis.Dial, server.Stop, nil
}
