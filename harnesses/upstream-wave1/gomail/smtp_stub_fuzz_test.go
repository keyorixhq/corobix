// Package gomailwave1 fuzzes github.com/wneessen/go-mail v0.8.1 (Keyorix's pin)
// against a hostile SMTP server, configured exactly as Keyorix's
// internal/delivery/smtp.go newClient() configures it.
//
// Why it matters for Keyorix: SMTPDelivery treats DialAndSendWithContext
// returning nil as Delivered=true, and in that case does NOT hand the setup
// link to the admin. A false "success" therefore silently loses a principal's
// only setup link. A false "failure" is benign (the admin gets the link).
//
// What the stub speaks: SMTP over net.Pipe. It reads the client's command
// lines (and the DATA body up to the terminating dot) and answers each one
// from a fuzzer-driven reply script: usually the honest reply, sometimes a
// wrong code, a multi-line reply with inconsistent codes or separators, raw
// fuzzer bytes, or a premature close. The EHLO extension list (AUTH
// mechanisms, STARTTLS, 8BITMIME, SIZE, PIPELINING, ...) is fuzzer-chosen.
// The stub cannot complete TLS: after replying to STARTTLS it closes.
//
// Oracles:
//
//	LOSS       DialAndSendWithContext returned nil, but the reply the stub sent
//	           to end-of-data does not mean 2xx. "Means" is decided by stdlib
//	           net/textproto ReadResponse (expectCode 2) on the exact bytes the
//	           stub wrote: the reference reading of an SMTP reply, used so the
//	           oracle does not invent its own SMTP grammar.
//	PLAINTEXT  (TLSMandatory, Keyorix's default) the stub received AUTH or MAIL
//	           although TLS never started, or the send succeeded at all.
//
// Plus FuzzGuard (hang) and bounded allocation.
package gomailwave1

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	mail "github.com/wneessen/go-mail"

	"fuzzcorpus/fuzzguard"
)

const (
	modeNoTLSAuth    = 0 // cfg.TLS="none", credentials set -> SMTPAuthAutoDiscover
	modeNoTLSNoAuth  = 1 // cfg.TLS="none", no credentials (network-authenticated relay)
	modeTLSMandatory = 2 // cfg.TLS="" / "starttls" (Keyorix default), credentials set
	modeCount        = 3

	// sessionTimeout bounds one SMTP session on both ends. Short on purpose:
	// a reply without a line terminator correctly leaves the client waiting
	// for the rest, and a long timeout would spend the fuzz budget waiting.
	// FuzzGuard's 3s still catches a client that ignores its own timeout.
	sessionTimeout = 250 * time.Millisecond
)

var extVocab = []string{
	"AUTH PLAIN LOGIN", "AUTH CRAM-MD5", "AUTH XOAUTH2", "AUTH SCRAM-SHA-256", "AUTH LOGIN",
	"STARTTLS", "8BITMIME", "SIZE 1000000", "SIZE 10", "PIPELINING", "SMTPUTF8",
	"ENHANCEDSTATUSCODES", "DSN", "CHUNKING", "AUTH",
}

var altCodes = []string{"220", "221", "235", "250", "251", "334", "354", "421", "450", "454", "500", "501", "502", "503", "530", "535", "550", "552", "554", "999", "25", "2500"}

type script struct {
	data []byte
	pos  int
}

func (s *script) next() byte {
	if s.pos >= len(s.data) {
		return 0 // exhausted script: honest from here on
	}
	b := s.data[s.pos]
	s.pos++
	return b
}

func (s *script) text(max int) string {
	n := int(s.next()) % (max + 1)
	var b strings.Builder
	for i := 0; i < n; i++ {
		c := s.next()
		if c == '\r' || c == '\n' {
			c = '_'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// stub is the hostile server's state, inspected by the oracles afterwards.
type stub struct {
	sc            *script
	ext           []string
	sawAuth       bool
	sawMail       bool
	finalReply    []byte // exact bytes sent in reply to end-of-data
	reachedFinal  bool
	lastVerb      string // diagnostics only
	greetKind     string // diagnostics only: which reply variant the greeting used
	lastKind      string // diagnostics only

	// calibration-only: force the end-of-data reply (or a close) regardless
	// of the script, so the red case is deterministic
	finalOverride string
	finalClose    bool
}

func (st *stub) honest(verb string) string {
	switch verb {
	case "GREETING":
		return "220 stub.example ESMTP\r\n"
	case "EHLO":
		lines := []string{"stub.example"}
		lines = append(lines, st.ext...)
		var b strings.Builder
		for i, l := range lines {
			sep := "-"
			if i == len(lines)-1 {
				sep = " "
			}
			b.WriteString("250" + sep + l + "\r\n")
		}
		return b.String()
	case "HELO", "MAIL", "RCPT", "RSET", "NOOP":
		return "250 2.0.0 ok\r\n"
	case "STARTTLS":
		return "220 2.0.0 ready\r\n"
	case "AUTH":
		return "235 2.7.0 ok\r\n"
	case "DATA":
		return "354 go ahead\r\n"
	case "QUIT":
		return "221 bye\r\n"
	case ".":
		return "250 2.0.0 queued\r\n"
	}
	return "502 5.5.2 unknown\r\n"
}

// reply picks the reply for verb from the script. close=true ends the session.
func (st *stub) reply(verb string) (out string, close bool) {
	h := st.honest(verb)
	choice := st.sc.next() % 10
	st.lastKind = [10]string{"honest", "honest", "honest", "honest", "altcode", "multiline", "raw", "close", "lfonly", "honest"}[choice]
	switch choice {
	case 4:
		return altCodes[int(st.sc.next())%len(altCodes)] + " " + st.sc.text(16) + "\r\n", false
	case 5: // multi-line, codes/separators fuzzed per line
		n := 1 + int(st.sc.next()%4)
		var b strings.Builder
		for i := 0; i < n; i++ {
			code := h[:3]
			if st.sc.next()%3 == 0 {
				code = altCodes[int(st.sc.next())%len(altCodes)]
			}
			sep := "-"
			if i == n-1 {
				sep = " "
			}
			if st.sc.next()%5 == 0 {
				sep = string([]byte{"- x\t"[st.sc.next()%4]})
			}
			b.WriteString(code + sep + st.sc.text(12) + "\r\n")
		}
		return b.String(), false
	case 6: // raw bytes, line ending not guaranteed
		return st.sc.text(48), false
	case 7:
		return "", true
	case 8: // honest but LF-only line endings
		return strings.ReplaceAll(h, "\r\n", "\n"), false
	}
	return h, false
}

// replyState reads a reply the way the client will (net/textproto):
// incomplete means the client would block waiting for more bytes. A reply
// whose last line lacks "\n" is incomplete on a live connection even though
// textproto, reading an in-memory string, accepts the partial line at EOF
// (measured: ~10% of sessions waited out the timeout because of that).
func replyState(out string) (code int, incomplete bool) {
	if !strings.HasSuffix(out, "\n") {
		return 0, true
	}
	code, _, err := textproto.NewReader(bufio.NewReader(strings.NewReader(out))).ReadResponse(0)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return 0, true
	}
	return code, false
}

// serve runs the hostile server. Two design points keep sessions ending on a
// definite event instead of a timeout (timeouts made the fuzzer's input
// minimisation crawl): replies go through a buffered writer goroutine, so
// the stub keeps reading while net.Pipe's unbuffered write waits for the
// client; and after a reply the client would read as incomplete, the stub
// closes, so the client sees EOF instead of waiting.
func (st *stub) serve(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(sessionTimeout))
	out := make(chan string, 64)
	written := make(chan struct{})
	go func() {
		defer close(written)
		for s := range out {
			if _, err := conn.Write([]byte(s)); err != nil {
				for range out {
				}
				return
			}
		}
	}()
	defer func() {
		close(out)
		<-written
		conn.Close()
	}()
	r := bufio.NewReaderSize(conn, 4096)
	send := func(s string) bool {
		out <- s
		_, incomplete := replyState(s)
		return !incomplete
	}
	greet, closeNow := st.reply("GREETING")
	gcode, ginc := replyState(greet)
	st.greetKind = fmt.Sprintf("%s/code%d/incomplete=%v", st.lastKind, gcode, ginc)
	if closeNow || !send(greet) {
		return
	}
	inData := false
	for {
		line, err := r.ReadString('\n')
		if err != nil || len(line) > 4096 {
			return
		}
		if inData {
			if line == ".\r\n" || line == ".\n" {
				inData = false
				rep, c := st.reply(".")
				if st.finalOverride != "" {
					rep, c = st.finalOverride, false
				}
				if st.finalClose {
					rep, c = "", true
				}
				st.reachedFinal = true
				st.finalReply = []byte(rep)
				if c || !send(rep) {
					return
				}
			}
			continue
		}
		verb := strings.ToUpper(strings.TrimRight(strings.SplitN(line, " ", 2)[0], "\r\n"))
		st.lastVerb = verb
		switch verb {
		case "AUTH":
			st.sawAuth = true
		case "MAIL":
			st.sawMail = true
		}
		rep, c := st.reply(verb)
		if c || !send(rep) {
			return
		}
		code, _ := replyState(rep)
		switch {
		case verb == "STARTTLS":
			return // cannot complete TLS; the client must not continue in plaintext
		case verb == "DATA" && code == 354: // the client reads it as 354 too
			inData = true
		case verb == "QUIT":
			return
		}
	}
}

// meansSuccess reads the stub's end-of-data reply the way an SMTP client
// should: net/textproto ReadResponse with expectCode 2 (any 2xx).
func meansSuccess(reply []byte) bool {
	_, _, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(reply))).ReadResponse(2)
	return err == nil
}

func newKeyorixClient(mode int, dial mail.DialContextFunc) (*mail.Client, error) {
	// Mirrors internal/delivery/smtp.go newClient().
	opts := []mail.Option{
		mail.WithTimeout(sessionTimeout),
		mail.WithPort(2525),
		mail.WithDialContextFunc(dial),
	}
	switch mode {
	case modeNoTLSAuth, modeNoTLSNoAuth:
		opts = append(opts, mail.WithTLSPolicy(mail.NoTLS))
	default:
		opts = append(opts, mail.WithTLSPolicy(mail.TLSMandatory))
	}
	if mode != modeNoTLSNoAuth {
		opts = append(opts,
			mail.WithSMTPAuth(mail.SMTPAuthAutoDiscover),
			mail.WithUsername("keyorix"),
			mail.WithPassword("s3cret-smtp-pass"),
		)
	}
	return mail.NewClient("smtp.stub.example", opts...)
}

func keyorixMsg() (*mail.Msg, error) {
	// Same shape as SMTPDelivery.buildMessage.
	m := mail.NewMsg()
	if err := m.From("keyorix@example.com"); err != nil {
		return nil, err
	}
	if err := m.To("alice@example.com"); err != nil {
		return nil, err
	}
	m.Subject("Your Keyorix setup link")
	m.SetBodyString(mail.TypeTextPlain, "Open https://keyorix.example/setup/abc to finish setup.")
	m.AddAlternativeString(mail.TypeTextHTML, "<p>Open <a href=\"https://keyorix.example/setup/abc\">this link</a>.</p>")
	return m, nil
}

type outcome struct {
	sendErr error
	st      *stub
}

func runSession(mode int, extMask uint16, scriptBytes []byte) (outcome, error) {
	return runSessionWith(&stub{sc: &script{data: scriptBytes}}, mode, extMask)
}

func runSessionWith(st *stub, mode int, extMask uint16) (outcome, error) {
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
	dial := func(context.Context, string, string) (net.Conn, error) {
		if dialed {
			return nil, fmt.Errorf("stub: single connection only")
		}
		dialed = true
		return cliEnd, nil
	}
	c, err := newKeyorixClient(mode, dial)
	if err != nil {
		return outcome{}, err
	}
	m, err := keyorixMsg()
	if err != nil {
		return outcome{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), sessionTimeout)
	defer cancel()
	sendErr := c.DialAndSendWithContext(ctx, m)
	_ = cliEnd.Close()
	wg.Wait()
	return outcome{sendErr: sendErr, st: st}, nil
}

func FuzzGoMailHostileSMTPServer(f *testing.F) {
	f.Add(uint8(modeNoTLSAuth), uint16(0b1000_1000_0001), []byte{})                 // honest, AUTH PLAIN LOGIN + 8BITMIME + ESC
	f.Add(uint8(modeNoTLSNoAuth), uint16(0b1000_0000), []byte{})                    // honest relay
	f.Add(uint8(modeTLSMandatory), uint16(0b0010_0001), []byte{})                   // STARTTLS offered, stub can't do TLS
	f.Add(uint8(modeTLSMandatory), uint16(0b0000_0001), []byte{})                   // STARTTLS not offered
	f.Add(uint8(modeNoTLSNoAuth), uint16(0b1000_0000), []byte{0, 0, 0, 0, 0, 0, 7}) // close at end-of-data
	f.Add(uint8(modeNoTLSNoAuth), uint16(0b1000_0000), []byte{0, 0, 0, 0, 0, 0, 5, 2, 0, 3, 4, 2, 9})
	f.Fuzz(func(t *testing.T, modeb uint8, extMask uint16, scriptBytes []byte) {
		if len(scriptBytes) > 2048 {
			return
		}
		mode := int(modeb) % modeCount
		var (
			out    outcome
			runErr error
		)
		fuzzguard.FuzzGuard(t.Fatalf, "go-mail DialAndSendWithContext", func() {
			fuzzguard.FuzzAssertBoundedAllocation(t.Errorf, "go-mail DialAndSendWithContext", len(scriptBytes), 16<<20, 4<<10, func() {
				out, runErr = runSession(mode, extMask, scriptBytes)
			})
		})
		if runErr != nil {
			t.Fatalf("harness setup: %v", runErr)
		}
		if mode == modeTLSMandatory {
			if out.st.sawAuth || out.st.sawMail {
				t.Fatalf("PLAINTEXT: TLSMandatory client sent AUTH=%v MAIL=%v without TLS", out.st.sawAuth, out.st.sawMail)
			}
			if out.sendErr == nil {
				t.Fatalf("PLAINTEXT: TLSMandatory client reported success although TLS never started")
			}
		}
		if out.sendErr == nil && (!out.st.reachedFinal || !meansSuccess(out.st.finalReply)) {
			t.Fatalf("LOSS: send reported success but the server's end-of-data reply did not mean 2xx (reachedFinal=%v mode=%d)", out.st.reachedFinal, mode)
		}
	})
}
