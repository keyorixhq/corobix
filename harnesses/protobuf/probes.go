// Package protoresearch builds small synthetic protobuf message types that
// exercise field-shapes google.golang.org/protobuf/*.pb.go generated code
// does not need, but that Keyorix's own generated types
// (github.com/keyorixhq/keyorix/server/proto/pb) do not currently use:
// a real multi-alternative `oneof` and `google.protobuf.Any`. Keyorix's
// actual keyorix.proto (server/proto/keyorix.proto, checked 2026-09-24,
// v1.36.12) has zero `oneof` blocks and zero `google.protobuf.Any` fields —
// its "oneof" usage is limited to the synthetic single-field oneof the
// codegen emits for every `optional` scalar (see pb.Secret.MaxReads /
// .Expiration). These synthetic types exist purely to characterize the
// GENERAL wire-level behavior of those two constructs, since Keyorix cannot
// supply a real example of either.
//
// No protoc / protoc-gen-go is available in this environment, so the
// descriptors are built directly via descriptorpb and turned into live
// proto.Message values with dynamicpb — a standard, protoc-free way to get
// real, wire-compatible protobuf messages purely from Go code.
package protoresearch

import (
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	_ "google.golang.org/protobuf/types/known/anypb" // registers google/protobuf/any.proto in the global registry
)

var (
	probeFileDesc      protoreflect.FileDescriptor
	OneofProbeDesc     protoreflect.MessageDescriptor // oneof { text_value=1, int_value=2, bytes_value=3 }
	AnyProbeDesc       protoreflect.MessageDescriptor // expected_type_hint=1 (string), payload=2 (google.protobuf.Any)
	RecursiveProbeDesc protoreflect.MessageDescriptor // label=1 (string), children=2 (repeated RecursiveProbe) -- synthetic self-reference, NOT present anywhere in Keyorix's real schema
)

func init() {
	fdp := &descriptorpb.FileDescriptorProto{
		Name:       proto.String("keyorix_research_probe.proto"),
		Package:    proto.String("keyorixresearch"),
		Syntax:     proto.String("proto3"),
		Dependency: []string{"google/protobuf/any.proto"},
		MessageType: []*descriptorpb.DescriptorProto{
			{
				Name: proto.String("OneofProbe"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:       proto.String("text_value"),
						Number:     proto.Int32(1),
						Label:      descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:       descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						OneofIndex: proto.Int32(0),
					},
					{
						Name:       proto.String("int_value"),
						Number:     proto.Int32(2),
						Label:      descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:       descriptorpb.FieldDescriptorProto_TYPE_INT32.Enum(),
						OneofIndex: proto.Int32(0),
					},
					{
						Name:       proto.String("bytes_value"),
						Number:     proto.Int32(3),
						Label:      descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:       descriptorpb.FieldDescriptorProto_TYPE_BYTES.Enum(),
						OneofIndex: proto.Int32(0),
					},
				},
				OneofDecl: []*descriptorpb.OneofDescriptorProto{
					{Name: proto.String("payload")},
				},
			},
			{
				Name: proto.String("AnyProbe"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:   proto.String("expected_type_hint"),
						Number: proto.Int32(1),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
					},
					{
						Name:     proto.String("payload"),
						Number:   proto.Int32(2),
						Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
						TypeName: proto.String(".google.protobuf.Any"),
					},
				},
			},
			{
				Name: proto.String("RecursiveProbe"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:   proto.String("label"),
						Number: proto.Int32(1),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
					},
					{
						Name:     proto.String("children"),
						Number:   proto.Int32(2),
						Label:    descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum(),
						Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
						TypeName: proto.String(".keyorixresearch.RecursiveProbe"),
					},
				},
			},
		},
	}

	fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
	if err != nil {
		panic("protoresearch: building synthetic probe descriptor: " + err.Error())
	}
	probeFileDesc = fd
	OneofProbeDesc = fd.Messages().ByName("OneofProbe")
	AnyProbeDesc = fd.Messages().ByName("AnyProbe")
	RecursiveProbeDesc = fd.Messages().ByName("RecursiveProbe")
}

func NewOneofProbe() *dynamicpb.Message     { return dynamicpb.NewMessage(OneofProbeDesc) }
func NewAnyProbe() *dynamicpb.Message       { return dynamicpb.NewMessage(AnyProbeDesc) }
func NewRecursiveProbe() *dynamicpb.Message { return dynamicpb.NewMessage(RecursiveProbeDesc) }
