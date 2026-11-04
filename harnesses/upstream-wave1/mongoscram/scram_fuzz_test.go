// Package mongoscramwave1 fuzzes the SCRAM-SHA-256 conversation of
// go.mongodb.org/mongo-driver/v2 v2.9.2 (which drives xdg-go/scram v1.2.0 and
// xdg-go/stringprep v1.0.4) against a HOSTILE server — Keyorix reaches it
// from internal/dynamic when issuing MongoDB dynamic credentials, i.e. the
// server is whatever host the operator configured.
//
// What the stub speaks: OP_MSG over a scripted in-process mnet connection
// (pattern from harnesses/libs mongo_fuzz_test.go fuzzConn/fuzzDeployment).
// It decodes the client's real saslStart / saslContinue commands to learn the
// client nonce and proof, and answers with fuzzer-shaped server-first and
// server-final messages and fuzzer-chosen reply fields (done, conversationId,
// code, ok, an extra empty round).
//
// What is mutated: the server nonce (extending the client's or not), salt,
// iteration count (4096..8191 structured; raw strings with i > 20000 are
// skipped, see "Known property" below), raw/extended server-first strings,
// server-final as honest signature / arbitrary signature bytes / e=error /
// raw string, and the reply-document flags above.
//
// Oracle (mutual authentication): Authenticator.Auth may only succeed if the
// server sent v=<ServerSignature> equal to the value an independent
// implementation in this file computes from the password and the exact
// messages exchanged. Success without that is a mutual-auth bypass (the
// client would talk to an impostor that never proved knowledge of the
// stored key). Plus FuzzGuard and bounded allocation.
//
// Known property, not fuzzed: xdg-go/scram enforces a minimum iteration
// count (mongo-driver sets 4096) but no maximum, so a hostile server can make
// the client run PBKDF2 with up to 2^31-1 iterations. Recorded as an
// observation in the wave-1 report rather than rediscovered as a "hang".
package mongoscramwave1

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/auth"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/description"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/drivertest"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/mnet"
	"go.mongodb.org/mongo-driver/v2/mongo/address"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"

	"fuzzcorpus/fuzzguard"
)

const (
	scramUser = "keyorix-dyn"
	scramPass = "correct-horse-battery" // ASCII: SASLprep is the identity on it
	maxRounds = 6
	maxIters  = 20000
)

// plan is one hostile-server script, decoded from fuzz arguments.
type plan struct {
	s1Mode      uint8 // 0 structured, 1 structured+appended raw field, 2 raw
	nonceSuffix string
	salt        []byte
	iters       int
	s1Raw       string
	s2Mode      uint8 // 0 honest v=, 1 v=<b64 of s2Raw>, 2 e=<s2Raw>, 3 raw
	s2Raw       string
	flags       uint8
}

const (
	flagDoneOnStart   = 1 << 0 // done:true already on the saslStart reply
	flagNoNonceExtend = 1 << 1 // server nonce does not start with the client's
	flagCIDMismatch   = 1 << 2 // conversationId differs between replies
	flagCodeNonzero   = 1 << 3 // reply carries code != 0
	flagOKZero        = 1 << 4 // reply carries ok:0
	flagExtraRound    = 1 << 5 // final reply done:false, then an empty done:true round
)

// hostileServer is the scripted server side. It records whether it ever sent
// a correct server signature ("proved").
type hostileServer struct {
	p        plan
	round    int
	c1bare   string
	s1       string
	proved   bool
	replies  [][]byte
	finalOut bool
}

var iRe = regexp.MustCompile(`i=(-?\d+)`)

func (s *hostileServer) handle(cmd bsoncore.Document) ([]byte, error) {
	s.round++
	if s.round > maxRounds {
		return nil, errors.New("stub: too many rounds")
	}
	payload := func() string {
		v, err := cmd.LookupErr("payload")
		if err != nil {
			return ""
		}
		_, b, ok := v.BinaryOK()
		if !ok {
			return ""
		}
		return string(b)
	}()
	cid := int32(1)
	if s.p.flags&flagCIDMismatch != 0 && s.round > 1 {
		cid = 7
	}
	reply := func(done bool, pl string) []byte {
		elems := [][]byte{
			bsoncore.AppendInt32Element(nil, "conversationId", cid),
			bsoncore.AppendBooleanElement(nil, "done", done),
			bsoncore.AppendBinaryElement(nil, "payload", 0x00, []byte(pl)),
		}
		if s.p.flags&flagCodeNonzero != 0 && s.round == 2 {
			elems = append(elems, bsoncore.AppendInt32Element(nil, "code", 18))
		}
		ok := 1.0
		if s.p.flags&flagOKZero != 0 && s.round == 2 {
			ok = 0
		}
		elems = append(elems, bsoncore.AppendDoubleElement(nil, "ok", ok))
		return bsoncore.BuildDocumentFromElements(nil, elems...)
	}

	switch {
	case s.round == 1: // saslStart: payload is client-first "n,,n=user,r=nonce"
		i := strings.Index(payload, "n=")
		if i < 0 {
			return nil, errors.New("stub: no client-first-bare")
		}
		s.c1bare = payload[i:]
		cnonce := ""
		if j := strings.Index(s.c1bare, ",r="); j >= 0 {
			cnonce = s.c1bare[j+3:]
		}
		nonce := cnonce + s.p.nonceSuffix
		if s.p.flags&flagNoNonceExtend != 0 {
			nonce = s.p.nonceSuffix
		}
		structured := fmt.Sprintf("r=%s,s=%s,i=%d", nonce, base64.StdEncoding.EncodeToString(s.p.salt), s.p.iters)
		switch s.p.s1Mode % 3 {
		case 0:
			s.s1 = structured
		case 1:
			s.s1 = structured + "," + s.p.s1Raw
		default:
			s.s1 = s.p.s1Raw
		}
		return reply(s.p.flags&flagDoneOnStart != 0, s.s1), nil
	case !s.finalOut: // first saslContinue: payload is client-final
		s.finalOut = true
		var s2 string
		switch s.p.s2Mode % 4 {
		case 0:
			s2 = "v=" + base64.StdEncoding.EncodeToString(expectedServerSig(s.c1bare, s.s1, payload))
		case 1:
			s2 = "v=" + base64.StdEncoding.EncodeToString([]byte(s.p.s2Raw))
		case 2:
			s2 = "e=" + s.p.s2Raw
		default:
			s2 = s.p.s2Raw
		}
		s.proved = sigMatches(s2, s.c1bare, s.s1, payload)
		return reply(s.p.flags&flagExtraRound == 0, s2), nil
	default: // extra empty round
		return reply(true, ""), nil
	}
}

// expectedServerSig is an independent SCRAM-SHA-256 server-signature
// computation (RFC 5802 §3 / RFC 7677), sharing no code with xdg-go/scram:
// SaltedPassword = PBKDF2(HMAC-SHA256, password, salt, i);
// ServerKey = HMAC(SaltedPassword, "Server Key");
// ServerSignature = HMAC(ServerKey, c1bare + "," + s1 + "," + c2-without-proof).
// Returns nil when s1 does not carry a usable salt/iteration count.
func expectedServerSig(c1bare, s1, c2 string) []byte {
	var salt []byte
	iters := -1
	for _, f := range strings.Split(s1, ",") {
		switch {
		case strings.HasPrefix(f, "s=") && salt == nil:
			salt, _ = base64.StdEncoding.DecodeString(f[2:])
		case strings.HasPrefix(f, "i=") && iters < 0:
			iters, _ = strconv.Atoi(f[2:])
		}
	}
	if salt == nil || iters < 1 || iters > maxIters {
		return nil
	}
	pi := strings.LastIndex(c2, ",p=")
	if pi < 0 {
		return nil
	}
	salted, err := pbkdf2.Key(sha256.New, scramPass, salt, iters, sha256.Size)
	if err != nil {
		return nil
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	serverKey := mac(salted, "Server Key")
	return mac(serverKey, c1bare+","+s1+","+c2[:pi])
}

func sigMatches(s2, c1bare, s1, c2 string) bool {
	want := expectedServerSig(c1bare, s1, c2)
	if want == nil {
		return false
	}
	first := strings.SplitN(s2, ",", 2)[0]
	if !strings.HasPrefix(first, "v=") {
		return false
	}
	got, err := base64.StdEncoding.DecodeString(first[2:])
	return err == nil && hmac.Equal(got, want)
}

// scriptConn is the mnet connection: each client Write is decoded as an
// OP_MSG and answered by the hostile server; the next Read returns it.
type scriptConn struct {
	srv     *hostileServer
	pending [][]byte
}

var (
	_ mnet.ReadWriteCloser = (*scriptConn)(nil)
	_ mnet.Describer       = (*scriptConn)(nil)
)

func (c *scriptConn) Write(_ context.Context, wm []byte) error {
	_, reqID, _, op, rem, ok := wiremessage.ReadHeader(wm)
	if !ok || op != wiremessage.OpMsg {
		return errors.New("stub: not OP_MSG")
	}
	_, rem, ok = wiremessage.ReadMsgFlags(rem)
	if !ok {
		return errors.New("stub: flags")
	}
	st, rem, ok := wiremessage.ReadMsgSectionType(rem)
	if !ok || st != wiremessage.SingleDocument {
		return errors.New("stub: section")
	}
	doc, _, ok := wiremessage.ReadMsgSectionSingleDocument(rem)
	if !ok {
		return errors.New("stub: doc")
	}
	body, err := c.srv.handle(doc)
	if err != nil {
		return err
	}
	idx, out := wiremessage.AppendHeaderStart(nil, wiremessage.NextRequestID(), reqID, wiremessage.OpMsg)
	out = wiremessage.AppendMsgFlags(out, 0)
	out = wiremessage.AppendMsgSectionType(out, wiremessage.SingleDocument)
	out = append(out, body...)
	out = bsoncore.UpdateLength(out, idx, int32(len(out[idx:])))
	c.pending = append(c.pending, out)
	return nil
}

func (c *scriptConn) Read(context.Context) ([]byte, error) {
	if len(c.pending) == 0 {
		return nil, errors.New("stub: nothing to read")
	}
	out := c.pending[0]
	c.pending = c.pending[1:]
	return out, nil
}

func (c *scriptConn) Close() error                    { return nil }
func (c *scriptConn) Description() description.Server { return drivertest.MockDescription }
func (c *scriptConn) ID() string                      { return "scram-stub" }
func (c *scriptConn) DriverConnectionID() int64       { return 0 }
func (c *scriptConn) ServerConnectionID() *int64      { id := int64(1); return &id }
func (c *scriptConn) Address() address.Address        { return address.Address("127.0.0.1:27017") }
func (c *scriptConn) Stale() bool                     { return false }
func (c *scriptConn) OIDCTokenGenID() uint64          { return 0 }
func (c *scriptConn) SetOIDCTokenGenID(uint64)        {}

// runAuth performs one SCRAM-SHA-256 authentication against the scripted
// server and returns the driver's verdict and whether the server proved
// knowledge of the stored key.
func runAuth(p plan) (authErr error, proved bool, err error) {
	authErr, proved, reachedFinal, err := runAuthStages(p)
	switch {
	case err != nil:
	case authErr == nil:
		reach('s')
	case reachedFinal:
		reach('2')
	default:
		reach('1')
	}
	return authErr, proved, err
}

func runAuthStages(p plan) (authErr error, proved, reachedFinal bool, err error) {
	a, err := auth.CreateAuthenticator("SCRAM-SHA-256", &auth.Cred{
		Source: "admin", Username: scramUser, Password: scramPass, PasswordSet: true,
	}, nil)
	if err != nil {
		return nil, false, false, err
	}
	srv := &hostileServer{p: p}
	conn := &scriptConn{srv: srv}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	authErr = a.Auth(ctx, &driver.AuthConfig{
		Description: drivertest.MockDescription,
		Connection:  mnet.NewConnection(conn),
	})
	return authErr, srv.proved, srv.finalOut, nil
}

func planFrom(s1Mode uint8, nonceSuffix string, salt []byte, iters uint16, s1Raw string, s2Mode uint8, s2Raw string, flags uint8) (plan, bool) {
	p := plan{s1Mode: s1Mode, nonceSuffix: nonceSuffix, salt: salt, iters: 4096 + int(iters)%4096,
		s1Raw: s1Raw, s2Mode: s2Mode, s2Raw: s2Raw, flags: flags}
	if len(s1Raw) > 512 || len(s2Raw) > 512 || len(salt) > 256 || len(nonceSuffix) > 128 {
		return p, false
	}
	// Known unbounded-iteration property: skip raw server-first strings that
	// would make the client legitimately run a huge PBKDF2.
	if p.s1Mode%3 != 0 {
		for _, m := range iRe.FindAllStringSubmatch(s1Raw, -1) {
			if n, err := strconv.Atoi(m[1]); err != nil || n > maxIters {
				return p, false
			}
		}
	}
	return p, true
}

func FuzzMongoSCRAMHostileServer(f *testing.F) {
	salt := []byte("0123456789abcdef")
	f.Add(uint8(0), "srvnonce", salt, uint16(0), "", uint8(0), "", uint8(0))                    // honest server
	f.Add(uint8(0), "srvnonce", salt, uint16(1), "", uint8(1), "forged", uint8(0))              // wrong signature
	f.Add(uint8(0), "srvnonce", salt, uint16(2), "", uint8(2), "other-error", uint8(0))         // e=
	f.Add(uint8(0), "srvnonce", salt, uint16(3), "", uint8(3), "", uint8(flagExtraRound))       // empty final
	f.Add(uint8(0), "srvnonce", salt, uint16(4), "", uint8(0), "", uint8(flagDoneOnStart))      // early done
	f.Add(uint8(1), "srvnonce", salt, uint16(5), "x=ext", uint8(0), "", uint8(0))               // extension field
	f.Add(uint8(2), "", salt, uint16(0), "r=abc,s=c2FsdA==,i=4096", uint8(0), "", uint8(0))     // raw s1
	f.Add(uint8(0), "srvnonce", salt, uint16(6), "", uint8(0), "", uint8(flagNoNonceExtend))    // nonce not extended
	f.Fuzz(func(t *testing.T, s1Mode uint8, nonceSuffix string, salt []byte, iters uint16, s1Raw string, s2Mode uint8, s2Raw string, flags uint8) {
		p, ok := planFrom(s1Mode, nonceSuffix, salt, iters, s1Raw, s2Mode, s2Raw, flags)
		if !ok {
			reach('k')
			return
		}
		var (
			authErr, setupErr error
			proved            bool
		)
		n := len(nonceSuffix) + len(salt) + len(s1Raw) + len(s2Raw)
		fuzzguard.FuzzGuard(t.Fatalf, "mongo SCRAM-SHA-256 Auth", func() {
			fuzzguard.FuzzAssertBoundedAllocation(t.Errorf, "mongo SCRAM-SHA-256 Auth", n, 16<<20, 4<<10, func() {
				authErr, proved, setupErr = runAuth(p)
			})
		})
		if setupErr != nil {
			t.Fatalf("harness setup: %v", setupErr)
		}
		if authErr == nil && !proved {
			t.Fatalf("CRITICAL: SCRAM authentication succeeded although the server never proved the stored key (s1Mode=%d s2Mode=%d flags=%#x)", p.s1Mode%3, p.s2Mode%4, p.flags)
		}
	})
}
