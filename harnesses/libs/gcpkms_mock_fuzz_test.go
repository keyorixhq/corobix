// gcpkms_mock_fuzz_test.go -- pure Go-struct-level response-validation fuzz
// targets, the fallback approach the task brief for this pass explicitly
// allows: "you can fuzz the response-field-validation logic directly by
// constructing kmspb.EncryptResponse/DecryptResponse Go structs with
// adversarial field values ... and calling Keyorix's real wrapper logic
// against a mock client interface."
//
// WHY THIS FILE EXISTS ALONGSIDE gcpkms_fuzz_test.go's real-gRPC targets:
// during this pass's own dogfooding, FuzzGCPKMSEncryptResponse/
// FuzzGCPKMSDecryptResponse (real bufconn-backed gRPC transport, see that
// file) reliably found the confirmed finding within the first handful of
// executions (<1s, see this pass's report), and a direct 5000-iteration
// sequential stress loop through the exact same gRPC/bufconn/mirror code path
// completed in 141ms with a flat goroutine count (11) and zero slowdown --
// proving the mirror logic and the fake gRPC server have no leak or hang of
// their own. But go test's native `-fuzz` COVERAGE-GUIDED engine, when
// driving that same gRPC/bufconn path, reproducibly stalled to 0 execs/sec
// after roughly 500-5000 executions in this sandboxed environment, with no
// panic or crash -- an execution-engine interaction (most likely coverage
// instrumentation overhead compounding across grpc's internal goroutines,
// or some sandbox-level constraint on this shared research host) rather than
// a defect in the code under test, but it makes the real-gRPC targets
// unsuitable for a sustained, multi-tens-of-thousands-of-execs live fuzzing
// run within this pass's time budget. This file provides equivalent
// response-validation coverage (the actual gcpkms.go mirror logic, unchanged)
// with the gRPC/network layer removed entirely, so the LIVE FUZZING metrics
// reported for this pass come from these targets, run to completion at full
// throughput. The real-gRPC targets in gcpkms_fuzz_test.go remain in place
// and are still valuable (PoC tests + short-burst discovery + `go test`
// replay all pass through the real wire format) -- this file is the
// sustained-throughput complement, not a replacement.
package libsfuzz

import (
	"context"
	"fmt"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	gax "github.com/googleapis/gax-go/v2"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// directFakeGCPKMS implements mirrorGCPKMSAPI (== gcpkms.go:29-32's gcpKMSAPI)
// as a plain in-process Go struct, no gRPC/network involved at all -- the
// fastest possible way to drive gcpkms.go's real Encrypt/Decrypt validation
// logic with an adversarial response.
type directFakeGCPKMS struct {
	encResp *kmspb.EncryptResponse
	encErr  error
	decResp *kmspb.DecryptResponse
	decErr  error
}

func (d *directFakeGCPKMS) Encrypt(_ context.Context, _ *kmspb.EncryptRequest, _ ...gax.CallOption) (*kmspb.EncryptResponse, error) {
	return d.encResp, d.encErr
}

func (d *directFakeGCPKMS) Decrypt(_ context.Context, _ *kmspb.DecryptRequest, _ ...gax.CallOption) (*kmspb.DecryptResponse, error) {
	return d.decResp, d.decErr
}

// ---------------------------------------------------------------------------
// FuzzGCPKMSEncryptResponseDirect -- Go-struct-level counterpart of
// FuzzGCPKMSEncryptResponse (gcpkms_fuzz_test.go). Same oracle, same finding,
// no gRPC transport.
// ---------------------------------------------------------------------------
func FuzzGCPKMSEncryptResponseDirect(f *testing.F) {
	f.Add([]byte("plaintext-seed"), []byte("ciphertext-bytes-seed"), true, true, false, false, false)
	// NOTE: the two known-failing seeds (empty/nil ciphertext with a
	// self-consistent checksum) are deliberately omitted -- see
	// gcpkms_fuzz_test.go's FuzzGCPKMSEncryptResponse comment for the
	// campaign-standard rationale. Recorded deterministically instead by
	// TestGCPKMSEncrypt_EmptyCiphertextWithValidChecksum_ReturnsSuccess_PoC.
	f.Add([]byte("plaintext-seed"), []byte("ct"), false, true, false, false, false)
	f.Add([]byte("plaintext-seed"), []byte("ct"), true, true, false, true, false)
	f.Add([]byte("plaintext-seed"), []byte("ct"), true, true, false, false, true)
	f.Add([]byte("plaintext-seed"), []byte("ct"), true, false, false, false, false)

	d := &directFakeGCPKMS{}
	aad := []byte("env=prod\n")
	mc := &mirrorGCPKMSClient{kms: d, keyName: fuzzKeyName, aad: aad}

	f.Fuzz(func(t *testing.T, plaintext, ciphertext []byte, verifiedPT, verifiedAAD, nilCiphertextField, corruptChecksum, rpcError bool) {
		if rpcError {
			d.encResp, d.encErr = nil, fmt.Errorf("fuzz-injected rpc error")
		} else {
			var ctField []byte
			if !nilCiphertextField {
				ctField = ciphertext
			}
			crc := int64(mirrorCrc32cSum(ctField))
			if corruptChecksum {
				crc++
			}
			d.encResp, d.encErr = &kmspb.EncryptResponse{
				Name:                    fuzzKeyName,
				Ciphertext:              ctField,
				CiphertextCrc32C:        wrapperspb.Int64(crc),
				VerifiedPlaintextCrc32C: verifiedPT,
				VerifiedAdditionalAuthenticatedDataCrc32C: verifiedAAD,
			}, nil
		}

		var got []byte
		var err error
		guardPanicGCP(t, "mirrorGCPKMSClient.mirrorEncrypt (direct)", func() {
			got, err = mc.mirrorEncrypt(context.Background(), plaintext)
		})

		if rpcError {
			if err == nil {
				t.Fatalf("BYPASS: rpc error from Encrypt was swallowed, got success ciphertext len=%d", len(got))
			}
			return
		}
		if !verifiedPT {
			if err == nil {
				t.Fatalf("BYPASS: unverified plaintext checksum accepted as success")
			}
			return
		}
		if !verifiedAAD {
			if err == nil {
				t.Fatalf("BYPASS: unverified AAD checksum (AAD is set) accepted as success")
			}
			return
		}
		if corruptChecksum {
			if err == nil {
				t.Fatalf("BYPASS: mismatched ciphertext checksum accepted as success")
			}
			return
		}
		effectiveCiphertext := ciphertext
		if nilCiphertextField {
			effectiveCiphertext = nil
		}
		if err == nil && len(effectiveCiphertext) == 0 {
			t.Fatalf("GAP CONFIRMED (direct/struct-level): gcpkms.go's Encrypt accepts a checksum-self-consistent EMPTY ciphertext as success (ciphertext=%q, err=%v)", effectiveCiphertext, err)
		}
		if err != nil && len(effectiveCiphertext) > 0 {
			t.Fatalf("unexpected error for well-formed non-empty response: %v", err)
		}
	})
}

// ---------------------------------------------------------------------------
// FuzzGCPKMSDecryptResponseDirect -- Go-struct-level counterpart of
// FuzzGCPKMSDecryptResponse.
// ---------------------------------------------------------------------------
func FuzzGCPKMSDecryptResponseDirect(f *testing.F) {
	f.Add([]byte("plaintext-seed"), true, false, false, false)
	// NOTE: known-failing seed (empty plaintext, self-consistent checksum)
	// omitted -- see FuzzGCPKMSDecryptResponse's comment.
	f.Add([]byte("plaintext-seed"), true, false, true, false)
	f.Add([]byte("plaintext-seed"), true, false, false, true)

	d := &directFakeGCPKMS{}
	aad := []byte("env=prod\n")
	mc := &mirrorGCPKMSClient{kms: d, keyName: fuzzKeyName, aad: aad}

	f.Fuzz(func(t *testing.T, plaintext []byte, allowFallback, nilPlaintextField, corruptChecksum, rpcError bool) {
		mc.allowFallback = allowFallback

		if rpcError {
			d.decResp, d.decErr = nil, fmt.Errorf("fuzz-injected rpc error")
		} else {
			var ptField []byte
			if !nilPlaintextField {
				ptField = plaintext
			}
			crc := int64(mirrorCrc32cSum(ptField))
			if corruptChecksum {
				crc++
			}
			d.decResp, d.decErr = &kmspb.DecryptResponse{
				Plaintext:       ptField,
				PlaintextCrc32C: wrapperspb.Int64(crc),
			}, nil
		}

		var got []byte
		var err error
		guardPanicGCP(t, "mirrorGCPKMSClient.mirrorDecrypt (direct)", func() {
			got, err = mc.mirrorDecrypt(context.Background(), []byte("some-wrapped-kek-ciphertext"))
		})

		if rpcError {
			if err == nil {
				t.Fatalf("BYPASS: rpc error from Decrypt (fallback=%v) was swallowed, got success plaintext len=%d", allowFallback, len(got))
			}
			return
		}
		if corruptChecksum {
			if err == nil {
				t.Fatalf("BYPASS: mismatched plaintext checksum accepted as success")
			}
			return
		}
		effectivePlaintext := plaintext
		if nilPlaintextField {
			effectivePlaintext = nil
		}
		if err == nil && len(effectivePlaintext) == 0 {
			t.Fatalf("GAP CONFIRMED (direct/struct-level): gcpkms.go's Decrypt accepts a checksum-self-consistent EMPTY plaintext as success (err=%v)", err)
		}
		if err != nil && len(effectivePlaintext) > 0 {
			t.Fatalf("unexpected error for well-formed non-empty response: %v", err)
		}
	})
}
