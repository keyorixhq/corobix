package mongoscramwave1

import (
	"context"
	"net/http"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/x/mongo/driver"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/auth"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/drivertest"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/mnet"

	"fuzzcorpus/fuzzguard"
	"fuzzcorpus/fuzzguard/cost"
)

// NET oracle for the hostile-server SCRAM conversation. The conversation runs
// on an in-process mnet connection, so "network" here is the bytes the client
// writes versus the bytes it read, plus any HTTP the driver might start.

type costConn struct {
	*scriptConn
	rec *cost.NetRecorder
}

func (c *costConn) Write(ctx context.Context, wm []byte) error {
	c.rec.AddOut(len(wm))
	return c.scriptConn.Write(ctx, wm)
}

func (c *costConn) Read(ctx context.Context) ([]byte, error) {
	out, err := c.scriptConn.Read(ctx)
	c.rec.AddIn(len(out))
	return out, err
}

func runAuthCost(p plan, rec *cost.NetRecorder) error {
	a, err := auth.CreateAuthenticator("SCRAM-SHA-256", &auth.Cred{
		Source: "admin", Username: scramUser, Password: scramPass, PasswordSet: true,
	}, nil)
	if err != nil {
		return err
	}
	srv := &hostileServer{p: p}
	conn := &costConn{scriptConn: &scriptConn{srv: srv}, rec: rec}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = a.Auth(ctx, &driver.AuthConfig{
		Description: drivertest.MockDescription,
		Connection:  mnet.NewConnection(conn),
	})
	return nil
}

func FuzzMongoSCRAMNetCost(f *testing.F) {
	salt := []byte("0123456789abcdef")
	f.Add(uint8(0), "srvnonce", salt, uint16(0), "", uint8(0), "", uint8(0))
	f.Add(uint8(0), "srvnonce", salt, uint16(3), "", uint8(3), "", uint8(flagExtraRound))
	f.Add(uint8(2), "", salt, uint16(0), "r=abc,s=c2FsdA==,i=4096", uint8(0), "", uint8(0))
	f.Fuzz(func(t *testing.T, s1Mode uint8, nonceSuffix string, salt []byte, iters uint16, s1Raw string, s2Mode uint8, s2Raw string, flags uint8) {
		p, ok := planFrom(s1Mode, nonceSuffix, salt, iters, s1Raw, s2Mode, s2Raw, flags)
		if !ok {
			return
		}
		rec := cost.NewNetRecorder()
		old := http.DefaultTransport
		http.DefaultTransport = rec
		defer func() { http.DefaultTransport = old }()
		var setupErr error
		fuzzguard.FuzzGuard(t.Fatalf, "mongo SCRAM net cost", func() { setupErr = runAuthCost(p, rec) })
		if setupErr != nil {
			t.Fatalf("harness setup: %v", setupErr)
		}
		// An honest first message plus proof is a few hundred bytes; a hostile
		// reply of n bytes may not make the client write much more than that.
		rec.AssertBoundedSend(t.Errorf, "mongo SCRAM client", 4096, 4)
		rec.AssertNoUnexpectedDial(t.Errorf, "mongo SCRAM client")
	})
}
