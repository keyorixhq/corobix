package gomailwave1

import (
	"context"
	"net"
	"sync"
	"testing"

	"fuzzcorpus/fuzzguard"
	"fuzzcorpus/fuzzguard/cost"
)

// NET oracle for the hostile SMTP server: the client may dial only the one
// configured host:port, and the bytes it writes must stay bounded by what it
// read. The session is the same as FuzzGoMailHostileSMTPServer's.

func runSessionCost(mode int, extMask uint16, scriptBytes []byte, rec *cost.NetRecorder) error {
	st := &stub{sc: &script{data: scriptBytes}}
	for i, e := range extVocab {
		if extMask&(1<<i) != 0 {
			st.ext = append(st.ext, e)
		}
	}
	srvEnd, cliEnd := net.Pipe()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); st.serve(srvEnd) }()
	dialed := false
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		rec.Note(addr)
		if dialed {
			return nil, context.Canceled
		}
		dialed = true
		return rec.WrapConn(cliEnd), nil
	}
	c, err := newKeyorixClient(mode, dial)
	if err != nil {
		return err
	}
	m, err := keyorixMsg()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), sessionTimeout)
	defer cancel()
	_ = c.DialAndSendWithContext(ctx, m)
	_ = cliEnd.Close()
	wg.Wait()
	return nil
}

func FuzzGoMailNetCost(f *testing.F) {
	f.Add(uint8(modeNoTLSAuth), uint16(0b1000_1000_0001), []byte{})
	f.Add(uint8(modeNoTLSNoAuth), uint16(0b1000_0000), []byte{})
	f.Add(uint8(modeNoTLSNoAuth), uint16(0b1000_0000), []byte{0, 0, 0, 0, 0, 0, 5, 2, 0, 3, 4, 2, 9})
	f.Fuzz(func(t *testing.T, modeb uint8, extMask uint16, scriptBytes []byte) {
		if len(scriptBytes) > 2048 {
			return
		}
		rec := cost.NewNetRecorder("smtp.stub.example:2525")
		var err error
		fuzzguard.FuzzGuard(t.Fatalf, "go-mail net cost", func() { err = runSessionCost(int(modeb)%modeCount, extMask, scriptBytes, rec) })
		if err != nil {
			t.Fatalf("harness setup: %v", err)
		}
		// The message itself is ~700 bytes; allow 16 KiB plus 4 bytes per byte read.
		rec.AssertBoundedSend(t.Errorf, "go-mail client", 16<<10, 4)
		rec.AssertNoUnexpectedDial(t.Errorf, "go-mail client")
	})
}
