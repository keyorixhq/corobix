package oraclekit

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func decodeAll(r io.Reader) (string, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	if !bytes.HasSuffix(b, []byte(";")) {
		return "", io.ErrUnexpectedEOF
	}
	return string(b), nil
}

// Plant: reads only the first Read call.
func decodeFirstRead(r io.Reader) (string, error) {
	buf := make([]byte, 64)
	n, err := r.Read(buf)
	if n == 0 && err != nil {
		return "", err
	}
	s := string(buf[:n])
	if !strings.HasSuffix(s, ";") {
		return "", io.ErrUnexpectedEOF
	}
	return s, nil
}

// Plant: swallows read errors and returns what it has.
func decodeIgnoreErr(r io.Reader) (string, error) {
	b, _ := io.ReadAll(r)
	return string(b), nil
}

func TestChunkInvarianceRedGreen(t *testing.T) {
	data := []byte("hello world, a longer input;")
	if err := ChunkInvariance(decodeAll, data, ChunkOpts[string]{RequireSentinel: true}); err != nil {
		t.Fatalf("green: %v", err)
	}
	if err := ChunkInvariance(decodeFirstRead, data, ChunkOpts[string]{}); err == nil || !strings.Contains(err.Error(), "reader") {
		t.Fatalf("red (first Read only) must fail, got %v", err)
	}
	err := ChunkInvariance(decodeIgnoreErr, data, ChunkOpts[string]{})
	if err == nil || !strings.Contains(err.Error(), "partial data") {
		t.Fatalf("red (ignores read errors) must report partial data, got %v", err)
	}
}

func TestChunkInvarianceSameFailure(t *testing.T) {
	// Same failure on every chunking: agreement.
	if err := ChunkInvariance(decodeAll, []byte("no terminator"), ChunkOpts[string]{}); err != nil {
		t.Fatal(err)
	}
}

func TestChunkClassMismatch(t *testing.T) {
	// Fails with EOF-class on whole buffer, with "error" class on one-byte reads.
	dec := func(r io.Reader) (int, error) {
		buf := make([]byte, 4)
		n, _ := r.Read(buf)
		if n == 4 {
			return 0, io.ErrUnexpectedEOF
		}
		return 0, errors.New("syntax")
	}
	if err := ChunkInvariance(dec, []byte("abcdefgh"), ChunkOpts[int]{}); err == nil || !strings.Contains(err.Error(), "error class") {
		t.Fatalf("want error class mismatch, got %v", err)
	}
}

func TestReadersHelpers(t *testing.T) {
	r := ErrorAfterReader([]byte("abcdef"), 3, nil)
	b, err := io.ReadAll(r)
	if string(b) != "abc" || !errors.Is(err, ErrInjected) {
		t.Fatalf("ErrorAfterReader: %q %v", b, err)
	}
	b, _ = io.ReadAll(RandomChunkReader(bytes.Repeat([]byte("z"), 100), 7))
	if len(b) != 100 {
		t.Fatalf("RandomChunkReader lost bytes: %d", len(b))
	}
}

func TestWriterFaultsRedGreen(t *testing.T) {
	payload := []byte("0123456789abcdef")
	good := func(w io.Writer) error {
		n, err := w.Write(payload)
		if err != nil {
			return err
		}
		if n < len(payload) {
			return io.ErrShortWrite
		}
		return nil
	}
	if err := WriterFaults(good); err != nil {
		t.Fatalf("green: %v", err)
	}
	looping := func(w io.Writer) error { _, err := io.Copy(w, bytes.NewReader(payload)); return err }
	if err := WriterFaults(looping); err != nil {
		t.Fatalf("a looping writer is fine: %v", err)
	}
	swallow := func(w io.Writer) error { _, _ = w.Write(payload); return nil }
	if err := WriterFaults(swallow); err == nil {
		t.Fatal("red: swallowed write error must be flagged")
	}
	// An encoder that ignores the byte count and trusts a nil error.
	ignoresCount := func(w io.Writer) error {
		_, err := w.Write(payload)
		return err
	}
	if err := WriterFaults(ignoresCount); err != nil {
		t.Fatalf("conforming short writer reports ErrShortWrite, which this encoder returns: %v", err)
	}
	err := WriterFaultsSilentShort(ignoresCount)
	if err == nil || !strings.Contains(err.Error(), "short-writing") {
		t.Fatalf("hardening probe must flag a caller that ignores the count, got %v", err)
	}
	if err := WriterFaultsSilentShort(good); err != nil {
		t.Fatalf("a caller that checks the count passes the probe: %v", err)
	}
	// Plant: ignores the error of a conforming short writer too.
	ignoresAll := func(w io.Writer) error { _, _ = w.Write(payload); return nil }
	if err := WriterFaults(ignoresAll); err == nil {
		t.Fatal("red: ignoring ErrShortWrite must be flagged by the required oracle")
	}
	if err := WriterFaults(func(w io.Writer) error { return errors.New("always") }); err != nil {
		t.Fatalf("encoder failing on a good writer is out of scope: %v", err)
	}
}
