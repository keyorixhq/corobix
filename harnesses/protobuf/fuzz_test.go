// Package protoresearch: fuzz + characterization harness for
// google.golang.org/protobuf v1.36.12 as consumed by Keyorix's OWN generated
// gRPC message types (github.com/keyorixhq/keyorix/server/proto/pb), plus
// two small synthetic types (OneofProbe, AnyProbe -- see probes.go) standing
// in for oneof/Any constructs Keyorix's real schema does not currently use.
//
// This is a deliberate methodology departure from every other library in
// this campaign (pkcs7, timestamp, WebAuthn, JWT, SAML/goxmldsig): protobuf
// is an already-mature target under continuous OSS-Fuzz coverage for years,
// so the question here is not "can raw fuzzing find a memory-safety bug in
// the wire decoder" (very unlikely -- that surface is heavily hardened) but
// "does structural/generator effort pay off on a mature target, or is the
// marginal value near zero". Unlike XML/JSON/PEM, protobuf's binary
// tag-length-value wire format is naturally mutation-tractable for a
// coverage-guided fuzzer even with NO structural generator at all -- a
// single random byte flip inside a length-prefixed submessage is much more
// likely to still parse as *something* than the equivalent flip in a
// syntactically brittle text format. So the fuzz target here intentionally
// feeds raw bytes (no generator), and the structural-generator effort is
// spent instead on the three DEMONSTRATION tests below, which characterize
// specific consumer-facing semantics no amount of blind fuzzing would
// usefully surface on its own (they need a designed wire layout, not a
// random one, to isolate the exact question being asked).
package protoresearch

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/server/proto/pb"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ---- hand-rolled wire-byte helpers (no protoc needed to craft raw TLV) ----

func varintField(num protowire.Number, v uint64) []byte {
	b := protowire.AppendTag(nil, num, protowire.VarintType)
	return protowire.AppendVarint(b, v)
}

func bytesField(num protowire.Number, v []byte) []byte {
	b := protowire.AppendTag(nil, num, protowire.BytesType)
	return protowire.AppendBytes(b, v)
}

func stringField(num protowire.Number, s string) []byte {
	return bytesField(num, []byte(s))
}

// ---- 1. Positive control -------------------------------------------------

// TestSecretRoundTrip marshals a fully-populated, realistic pb.Secret (real
// Keyorix generated type -- nested message, map, repeated scalar, two
// proto3-optional fields) and confirms Marshal->Unmarshal reproduces it
// exactly. This is the baseline: if this fails, nothing else in this file
// is trustworthy.
func TestSecretRoundTrip(t *testing.T) {
	maxReads := int32(5)
	now := timestamppb.New(time.Unix(1758700000, 0))
	exp := timestamppb.New(time.Unix(1790236000, 0))

	orig := &pb.Secret{
		Id:              42,
		Name:            "db-password",
		ProjectId:       7,
		EnvironmentId:   3,
		ProjectName:     "payments",
		EnvironmentName: "prod",
		Type:            "generic",
		MaxReads:        &maxReads,
		Expiration:      exp,
		Metadata:        map[string]string{"owner": "platform-team", "rotate": "true"},
		Tags:            []string{"pci", "rotate-90d"},
		Status:          "active",
		CreatedBy:       "alice",
		OwnerId:         1,
		CreatedAt:       now,
		UpdatedAt:       now,
		IsShared:        true,
		IsOwnedByUser:   false,
		UserPermission:  "read",
		ShareCount:      2,
	}

	b, err := proto.Marshal(orig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got := &pb.Secret{}
	if err := proto.Unmarshal(b, got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !proto.Equal(orig, got) {
		t.Fatalf("round-trip mismatch:\n orig=%v\n got=%v", orig, got)
	}
	t.Logf("positive control OK: pb.Secret round-tripped exactly, wire size=%d bytes", len(b))
}

// ---- 2. Finding (a): unknown-field round-tripping / smuggling ------------

// TestUnknownFieldSmuggling crafts wire bytes for a real pb.Secret with one
// known field (name, tag 2) and one field number pb.Secret's .proto never
// declares (tag 999). It asks: does an unknown field (1) decode without
// error, (2) stay invisible to a validator that only inspects known
// getters, and (3) survive a re-marshal so it could be forwarded downstream?
func TestUnknownFieldSmuggling(t *testing.T) {
	const unknownFieldNum = 999
	const payload = "EXFIL:internal-audit-log-dump"

	wire := append([]byte{}, stringField(2, "alice")...) // known: Secret.name
	wire = append(wire, bytesField(unknownFieldNum, []byte(payload))...)

	s := &pb.Secret{}
	if err := proto.Unmarshal(wire, s); err != nil {
		t.Fatalf("unmarshal of well-formed known+unknown-field bytes failed: %v", err)
	}
	if s.GetName() != "alice" {
		t.Fatalf("known field did not decode correctly: got %q", s.GetName())
	}

	// A validator that only inspects KNOWN fields/getters sees nothing wrong
	// -- this is the realistic shape of a "does this request look valid"
	// check in generated-code-consuming Go server code.
	validateKnownFieldsOnly := func(s *pb.Secret) error {
		if s.GetName() == "" {
			return fmt.Errorf("name required")
		}
		return nil // never inspects unknown fields; the pb API gives no
		// convenient typed accessor for them, which is exactly the point.
	}
	if err := validateKnownFieldsOnly(s); err != nil {
		t.Fatalf("expected known-fields-only validation to pass (demonstrating it is blind to the unknown field): %v", err)
	}

	// Re-marshal (e.g. as part of forwarding to a downstream sink/service).
	out, err := proto.Marshal(s)
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}
	if !bytes.Contains(out, []byte(payload)) {
		t.Fatalf("expected the unknown-field payload to survive re-marshal; it did not")
	}
	t.Logf("CONFIRMED: unknown field #%d (%d bytes) silently round-trips through pb.Secret "+
		"(decode -> known-fields-only validation PASSES -> re-marshal still carries the payload). "+
		"%d/%d re-marshaled bytes are the unknown-field payload.",
		unknownFieldNum, len(payload), len(payload), len(out))
}

// TestRealTypeLastWriteWinsOnRepeatedTag confirms the general protobuf wire
// rule ("for a non-repeated field, the LAST occurrence on the wire wins")
// holds for a real Keyorix proto3-optional field (Secret.max_reads, tag 8,
// codegen'd as its own synthetic one-field oneof). Two occurrences of the
// same tag is legal wire bytes even though no real encoder emits it.
func TestRealTypeLastWriteWinsOnRepeatedTag(t *testing.T) {
	wire := append([]byte{}, varintField(8, 5)...)
	wire = append(wire, varintField(8, 999)...)

	s := &pb.Secret{}
	if err := proto.Unmarshal(wire, s); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if s.MaxReads == nil || *s.MaxReads != 999 {
		t.Fatalf("expected last-write-wins (max_reads=999), got %v", s.MaxReads)
	}
	t.Logf("CONFIRMED: duplicate-tag wire bytes resolve deterministically to the LAST occurrence (max_reads=%d)", *s.MaxReads)
}

// ---- 3. Finding (c): oneof confusion under crafted multi-alternative wire bytes ----

// TestOneofMultipleAlternativesWireBehavior sets ALL THREE alternatives of a
// real multi-branch oneof on the wire (something the wire format has no
// opinion about -- oneof exclusivity is a codegen convention, not a wire
// guarantee) and checks whether the Go runtime resolves this to a single,
// consistent state under every accessor the reflection API exposes.
func TestOneofMultipleAlternativesWireBehavior(t *testing.T) {
	wire := append([]byte{}, stringField(1, "hello")...)      // text_value
	wire = append(wire, varintField(2, 99)...)                // int_value
	wire = append(wire, bytesField(3, []byte{0xDE, 0xAD})...) // bytes_value (last on the wire)

	op := NewOneofProbe()
	if err := proto.Unmarshal(wire, op); err != nil {
		t.Fatalf("unmarshal of multi-alternative oneof wire bytes failed: %v", err)
	}

	oneofDesc := op.Descriptor().Oneofs().Get(0)
	which := op.WhichOneof(oneofDesc)
	if which == nil {
		t.Fatalf("expected exactly one oneof case to be set, got none")
	}
	if which.Name() != "bytes_value" {
		t.Fatalf("expected the LAST field on the wire (bytes_value) to win, got %q", which.Name())
	}

	// Confirm every other alternative reads as unset via Has() -- the only
	// accessor pattern the reflection API exposes for "is this set". If two
	// different call sites checked via GetX()!=zero-value vs Has(), a
	// disagreement here would mean real inconsistent-read risk.
	fields := op.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		has := op.Has(fd)
		if fd.Name() == "bytes_value" {
			if !has {
				t.Fatalf("winning field bytes_value not marked as set")
			}
			continue
		}
		if has {
			t.Fatalf("losing oneof alternative %q still reads Has()==true -- inconsistent oneof state", fd.Name())
		}
	}

	// Re-marshal: only the winning alternative should reappear on the wire.
	out, err := proto.Marshal(op)
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}
	op2 := NewOneofProbe()
	if err := proto.Unmarshal(out, op2); err != nil {
		t.Fatalf("re-unmarshal: %v", err)
	}
	which2 := op2.WhichOneof(op2.Descriptor().Oneofs().Get(0))
	if which2 == nil || which2.Name() != "bytes_value" {
		t.Fatalf("re-marshal did not preserve the winning oneof case, got %v", which2)
	}
	t.Logf("CONFIRMED SAFE: multi-alternative oneof wire bytes resolve deterministically to a single "+
		"last-one-wins case (%q); every accessor (WhichOneof, Has, re-marshal round trip) agrees. "+
		"No inconsistent-read pattern found.", which.Name())
}

// ---- 4. Finding (b): google.protobuf.Any type confusion -------------------

// TestAnyTypeConfusion checks two things: (i) the SAFE, idiomatic path
// (Any.UnmarshalTo / Any.MessageIs) correctly rejects a mismatched TypeUrl
// even when the underlying bytes would otherwise decode validly as the
// target type; (ii) the REAL risk, which is not a library bug but a misuse
// pattern -- code that bypasses the type check entirely (proto.Unmarshal
// directly on Any.Value) can silently misinterpret bytes from one message
// type as another when their low field numbers happen to share wire types.
func TestAnyTypeConfusion(t *testing.T) {
	secret := &pb.Secret{Id: 7, Name: "s"}
	secretAny, err := anypb.New(secret)
	if err != nil {
		t.Fatalf("anypb.New: %v", err)
	}

	// (i) Attacker relabels TypeUrl to a different type while keeping the
	// ORIGINAL, valid pb.Secret-encoded bytes untouched.
	mislabeled := &anypb.Any{
		TypeUrl: "type.googleapis.com/keyorixresearch.AnyProbe", // false label
		Value:   secretAny.Value,                                // still valid pb.Secret wire bytes
	}
	var target pb.Secret
	err = mislabeled.UnmarshalTo(&target)
	if err == nil {
		t.Fatalf("SECURITY: UnmarshalTo accepted a mismatched TypeUrl and silently decoded "+
			"bytes as pb.Secret anyway (id=%d name=%q)", target.Id, target.Name)
	}
	if mislabeled.MessageIs(&target) {
		t.Fatalf("MessageIs reported a match for a deliberately mismatched TypeUrl")
	}
	t.Logf("CONFIRMED SAFE (idiomatic path): anypb.Any.UnmarshalTo/MessageIs correctly reject a "+
		"mismatched TypeUrl regardless of whether Value would otherwise decode validly: %v", err)

	// (ii) The bypass anti-pattern: skip the TypeUrl check entirely and
	// proto.Unmarshal the raw bytes straight into an unrelated type. This is
	// not a protobuf bug -- Any's TypeUrl is a self-declared, uncertified
	// label -- but it is the realistic way a real type-confusion bug would
	// enter a codebase that later adopts Any.
	ts := &timestamppb.Timestamp{Seconds: 4242, Nanos: 99}
	tsBytes, err := proto.Marshal(ts)
	if err != nil {
		t.Fatalf("marshal timestamp: %v", err)
	}
	var confused pb.Secret
	if err := proto.Unmarshal(tsBytes, &confused); err != nil {
		t.Logf("bypass path rejected outright: %v (these two types' wire shapes were not compatible enough to silently cross-decode)", err)
	} else {
		t.Logf("BYPASS-PATTERN RISK (misuse, not a library bug): Timestamp{seconds=4242} bytes "+
			"decoded WITHOUT ERROR as Secret{Id=%d, Name=%q} when the TypeUrl check is skipped -- "+
			"field 1 is a varint on both types (int64 seconds vs uint32 id), so it silently crosses over.",
			confused.Id, confused.Name)
	}
}

// ---- 5. Real fuzzing: raw bytes into the real type + both synthetic probes ----

// FuzzKeyorixMessageUnmarshal feeds raw fuzzer bytes into pb.Secret (real
// Keyorix generated type) and into the two synthetic probes, checking
// invariants a correct consumer implementation must uphold: no panic, a
// successful unmarshal must be re-marshalable, and re-marshal/re-unmarshal
// must be stable (idempotent under proto.Equal). This deliberately skips a
// structural generator -- see the package doc comment for why raw TLV bytes
// are the right choice for this specific target.
func FuzzKeyorixMessageUnmarshal(f *testing.F) {
	// Seed corpus: a valid encoding, the unknown-field-smuggling wire bytes,
	// the multi-alternative-oneof wire bytes, and edge cases.
	maxReads := int32(3)
	validSecret := &pb.Secret{
		Id:       1,
		Name:     "seed",
		Metadata: map[string]string{"k": "v"},
		Tags:     []string{"t1"},
		MaxReads: &maxReads,
	}
	validBytes, _ := proto.Marshal(validSecret)
	f.Add(validBytes)

	unknownFieldBytes := append([]byte{}, stringField(2, "alice")...)
	unknownFieldBytes = append(unknownFieldBytes, bytesField(999, []byte("EXFIL"))...)
	f.Add(unknownFieldBytes)

	oneofBytes := append([]byte{}, stringField(1, "hello")...)
	oneofBytes = append(oneofBytes, varintField(2, 99)...)
	oneofBytes = append(oneofBytes, bytesField(3, []byte{0xDE, 0xAD})...)
	f.Add(oneofBytes)

	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF})

	f.Fuzz(func(t *testing.T, data []byte) {
		// -- real Keyorix generated type --
		s := &pb.Secret{}
		if err := proto.Unmarshal(data, s); err == nil {
			b2, err2 := proto.Marshal(s)
			if err2 != nil {
				t.Fatalf("re-marshal of a successfully-unmarshaled pb.Secret failed: %v", err2)
			}
			s2 := &pb.Secret{}
			if err3 := proto.Unmarshal(b2, s2); err3 != nil {
				t.Fatalf("re-unmarshal of re-marshaled bytes failed: %v", err3)
			}
			if !proto.Equal(s, s2) {
				t.Fatalf("round-trip instability: unmarshal(marshal(x)) != x for pb.Secret")
			}
		}

		// -- synthetic oneof probe --
		op := NewOneofProbe()
		if err := proto.Unmarshal(data, op); err == nil {
			ob, err2 := proto.Marshal(op)
			if err2 != nil {
				t.Fatalf("re-marshal of a successfully-unmarshaled OneofProbe failed: %v", err2)
			}
			op2 := NewOneofProbe()
			if err3 := proto.Unmarshal(ob, op2); err3 != nil {
				t.Fatalf("re-unmarshal of re-marshaled OneofProbe bytes failed: %v", err3)
			}
			if !proto.Equal(op, op2) {
				t.Fatalf("round-trip instability: unmarshal(marshal(x)) != x for OneofProbe")
			}
			// invariant: at most one oneof case may read as set
			oneofDesc := op.Descriptor().Oneofs().Get(0)
			_ = op.WhichOneof(oneofDesc) // must not panic; presence alone is the check
		}

		// -- synthetic Any probe --
		ap := NewAnyProbe()
		_ = proto.Unmarshal(data, ap) // no panic is the only invariant here
	})
}
