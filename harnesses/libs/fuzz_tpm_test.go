// Standalone fuzz targets for github.com/google/go-tpm (tpm2, tpm2/transport),
// pinned to keyorix's go.mod version (v0.9.8). Mirrors the house style in
// fuzz_test.go: real, structurally-valid seeds from the actual upstream API (a real
// in-process TPM 2.0 simulator, github.com/google/go-tpm-tools/simulator — also a
// direct keyorix dependency, wrapping Microsoft's ms-tpm-20-ref), not hand-forged
// bytes.
//
// SCOPING (see internal/crypto/tpm_provider.go in the main keyorix repo): keyorix
// uses go-tpm for LOCAL KEK seal/unseal only — a random KEK is sealed to the host's
// TPM storage hierarchy and unsealed on restart. There is no PCR-policy binding (the
// package's own doc comment calls this out as a known, deliberate limitation) and no
// remote-attestation-quote verification anywhere in the codebase — TPM2_Quote is
// never called, no PCR selection/digest comparison exists, no nonce is bound into a
// signature. That means the PCR-selection-confusion and nonce/freshness-binding
// vulnerability classes are N/A: there is no such logic in keyorix to be confused or
// unbound. The two classes that DO apply, matching keyorix's actual call sites in
// TPMKeyProvider.KEK()/seal()/unseal():
//
//  1. TPM2B-length-prefixed sealed-blob parsing (tpm2.Unmarshal[TPM2BPublic],
//     tpm2.Unmarshal[TPM2BPrivate]) — exercised on EVERY restart against whatever is
//     currently on disk at blobPath. The blob is written by keyorix itself, but the
//     unmarshal path must not panic if that file is corrupted (disk fault) or
//     tampered with by anything short of full compromise (an attacker who can
//     already write ITS own arbitrary file to the sealed-blob path is a much
//     narrower threat than "controls the TPM", but keyorix's own error handling in
//     KEK() explicitly anticipates and names "corrupt sealed blob" as a normal,
//     expected-to-be-handled failure mode, so it belongs in scope for a crash check).
//
//  2. TPM response parsing (tpm2.transport.TPM.Send()'s return bytes, consumed by
//     every *.Execute() call in seal()/unseal(): CreatePrimary, Create, Load,
//     FlushContext, Unseal) — models a compromised/malfunctioning TPM, or a MitM on
//     the local transport (/dev/tpmrm0), returning an arbitrary byte string instead
//     of a well-formed response. go-tpm's reflection-based response unmarshaller
//     must return an error, never panic, on truncated/oversized/malformed bytes.
package libsfuzz

import (
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// fixedRespTPM implements transport.TPM, returning the same fixed byte string for
// every command sent, regardless of what was actually sent — models an arbitrary
// (compromised, malfunctioning, or MitM'd) TPM response.
type fixedRespTPM struct{ resp []byte }

func (f fixedRespTPM) Send(_ []byte) ([]byte, error) { return f.resp, nil }

// recordingTPM wraps a real transport.TPM and records every response it returns, so
// genuine wire-format responses can be captured as fuzz seeds.
type recordingTPM struct {
	inner transport.TPM
	out   *[][]byte
}

func (r recordingTPM) Send(input []byte) ([]byte, error) {
	resp, err := r.inner.Send(input)
	if err == nil {
		*r.out = append(*r.out, append([]byte(nil), resp...))
	}
	return resp, err
}

// sealedObjectTemplate is the exact TPMTPublic keyorix's tpm_provider.go uses to seal
// the KEK: a keyed-hash object with no PCR policy (PasswordAuth(nil)).
func sealedObjectTemplate() tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgKeyedHash,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:     true,
			FixedParent:  true,
			UserWithAuth: true,
			NoDA:         true,
		},
	}
}

// realSealedBlob drives a real in-process TPM 2.0 simulator through keyorix's exact
// seal() flow (CreatePrimary against the TCG reference ECC-P256 SRK template, then
// Create a sealed keyed-hash object under it) and returns the genuine
// TPM2B_PUBLIC/TPM2B_PRIVATE wire bytes tpm_provider.go would persist to disk. Used
// as the structural base for FuzzTPMSealedBlobUnmarshal — a real positive control,
// not hand-forged bytes.
func realSealedBlob(seed int64) (pub, priv []byte, err error) {
	sim, err := simulator.GetWithFixedSeedInsecure(seed)
	if err != nil {
		return nil, nil, err
	}
	defer sim.Close()
	t := transport.FromReadWriter(sim)

	prim, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(t)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _, _ = tpm2.FlushContext{FlushHandle: prim.ObjectHandle}.Execute(t) }()

	created, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: prim.ObjectHandle, Name: prim.Name, Auth: tpm2.PasswordAuth(nil)},
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: []byte("fuzz-seed-secret-32-bytes-long!")}),
		}},
		InPublic: tpm2.New2B(sealedObjectTemplate()),
	}.Execute(t)
	if err != nil {
		return nil, nil, err
	}
	return tpm2.Marshal(created.OutPublic), tpm2.Marshal(created.OutPrivate), nil
}

// TestRealSealedBlobRoundTrips_PositiveControl is the positive control for
// FuzzTPMSealedBlobUnmarshal's seed corpus: a genuine sealed blob from a real
// simulator must decode cleanly (proving the seeds are structurally valid), while a
// truncated copy of that SAME genuine blob must be rejected with an error rather
// than silently accepted (proving the length-prefix check is real, not a no-op).
func TestRealSealedBlobRoundTrips_PositiveControl(t *testing.T) {
	pub, priv, err := realSealedBlob(42)
	if err != nil {
		t.Fatalf("building real sealed blob: %v", err)
	}
	if _, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pub); err != nil {
		t.Fatalf("genuine sealed public blob must decode cleanly, got: %v", err)
	}
	if _, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](priv); err != nil {
		t.Fatalf("genuine sealed private blob must decode cleanly, got: %v", err)
	}
	if _, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pub[:len(pub)-1]); err == nil {
		t.Fatal("truncated public blob (1 byte short) must be rejected, was silently accepted")
	}
	if _, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](priv[:len(priv)-1]); err == nil {
		t.Fatal("truncated private blob (1 byte short) must be rejected, was silently accepted")
	}
}

// FuzzTPMSealedBlobUnmarshal fuzzes the exact two Unmarshal calls
// TPMKeyProvider.unseal() makes on the on-disk sealed blob, seeded with a genuinely
// sealed blob from a real simulator. Class (a) from the campaign brief: does
// TPM2B-length-prefixed parsing bound-check a claimed length against actual
// remaining bytes.
func FuzzTPMSealedBlobUnmarshal(f *testing.F) {
	pub, priv, err := realSealedBlob(1)
	if err != nil {
		f.Fatalf("building real sealed blob seed: %v", err)
	}
	f.Add(pub, priv)
	f.Add([]byte{}, []byte{})
	f.Add([]byte{0xff, 0xff}, []byte{0xff, 0xff})             // claimed max uint16 length, zero data
	f.Add([]byte{0x00, 0x01, 0xaa}, []byte{0x00, 0x01, 0xaa}) // claimed 1 byte, has it
	f.Add(pub[:len(pub)/2], priv[:len(priv)/2])               // genuine blob, truncated mid-structure
	f.Fuzz(func(t *testing.T, pubBytes, privBytes []byte) {
		_, _ = tpm2.Unmarshal[tpm2.TPM2BPublic](pubBytes)
		_, _ = tpm2.Unmarshal[tpm2.TPM2BPrivate](privBytes)
	})
}

// FuzzTPMResponseParsing fuzzes go-tpm's response unmarshalling for the exact
// command sequence TPMKeyProvider.seal()/unseal() issues (CreatePrimary, Create,
// Load, Unseal, FlushContext), feeding each Execute() call an identical fuzzed byte
// string as if it came back from the transport. Seeded with genuine responses
// captured from a real simulator run of that same sequence. Class (d) from the
// campaign brief: response parsing from a compromised/malicious TPM or a MitM on the
// local transport must error, never panic, on truncated/oversized/malformed bytes.
func FuzzTPMResponseParsing(f *testing.F) {
	sim, err := simulator.GetWithFixedSeedInsecure(2)
	if err != nil {
		f.Fatalf("starting simulator: %v", err)
	}
	var captured [][]byte
	rec := recordingTPM{inner: transport.FromReadWriter(sim), out: &captured}

	prim, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(rec)
	if err != nil {
		sim.Close()
		f.Fatalf("create primary: %v", err)
	}
	created, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: prim.ObjectHandle, Name: prim.Name, Auth: tpm2.PasswordAuth(nil)},
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: []byte("fuzz-seed-secret-32-bytes-long!")}),
		}},
		InPublic: tpm2.New2B(sealedObjectTemplate()),
	}.Execute(rec)
	if err != nil {
		sim.Close()
		f.Fatalf("create: %v", err)
	}
	loaded, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: prim.ObjectHandle, Name: prim.Name, Auth: tpm2.PasswordAuth(nil)},
		InPrivate:    created.OutPrivate,
		InPublic:     created.OutPublic,
	}.Execute(rec)
	if err != nil {
		sim.Close()
		f.Fatalf("load: %v", err)
	}
	_, err = tpm2.Unseal{ItemHandle: tpm2.NamedHandle{Handle: loaded.ObjectHandle, Name: loaded.Name}}.Execute(rec)
	if err != nil {
		sim.Close()
		f.Fatalf("unseal: %v", err)
	}
	_, _ = tpm2.FlushContext{FlushHandle: loaded.ObjectHandle}.Execute(rec)
	_, _ = tpm2.FlushContext{FlushHandle: prim.ObjectHandle}.Execute(rec)
	sim.Close()

	for _, c := range captured {
		f.Add(c)
	}
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0}) // well-formed header, zero-length everything else

	f.Fuzz(func(t *testing.T, data []byte) {
		fake := fixedRespTPM{resp: data}
		_, _ = tpm2.CreatePrimary{
			PrimaryHandle: tpm2.TPMRHOwner,
			InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
		}.Execute(fake)
		_, _ = tpm2.Create{
			ParentHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(0x81000001), Auth: tpm2.PasswordAuth(nil)},
			InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
				Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: []byte("x")}),
			}},
			InPublic: tpm2.New2B(sealedObjectTemplate()),
		}.Execute(fake)
		_, _ = tpm2.Load{
			ParentHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(0x81000001), Auth: tpm2.PasswordAuth(nil)},
			InPrivate:    tpm2.TPM2BPrivate{},
			InPublic:     tpm2.TPM2BPublic{},
		}.Execute(fake)
		_, _ = tpm2.Unseal{ItemHandle: tpm2.NamedHandle{Handle: tpm2.TPMHandle(0x80000001)}}.Execute(fake)
		_, _ = tpm2.FlushContext{FlushHandle: tpm2.TPMHandle(0x80000001)}.Execute(fake)
	})
}
