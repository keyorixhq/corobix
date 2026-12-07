// Package rediswave1 fuzzes github.com/redis/go-redis/v9 v9.23.0 (Keyorix's
// pin) over RESP3 — the protocol Keyorix actually negotiates, since
// internal/dynamic/redis.go and internal/rotation/redis.go never set
// Options.Protocol and v9 defaults to 3. The existing harnesses/libs redis
// targets force RESP2 (HELLO answered with -ERR) and stay on the generic
// Do() path; they also pin v9.22.0.
//
// What the stub speaks: RESP3 over net.Pipe, one stub per dialed connection.
// It answers by command name, so it is independent of go-redis's init
// sequence: HELLO gets a RESP3 server map, ECHO <sentinel> gets the sentinel,
// the command under test gets ONE fuzzer-built RESP3 frame (optionally
// preceded by RESP3 push frames), anything else (CLIENT SETINFO, CLIENT
// MAINT_NOTIFICATIONS, ...) gets +OK.
//
// What is mutated: the frame's type tree (all RESP3 type markers, nesting
// <= 3, counts <= 6, strings <= 32 bytes), declared-vs-provided mismatches
// (stub closes right after an incomplete frame), interleaved push frames,
// and which typed helper consumes it (menu below). Declared counts stay
// small on purpose: huge declared counts already have a confirmed panic
// recorded by harnesses/libs FuzzRedisDeclaredCountNoPanic.
//
// Oracles:
//
//	DESYNC  after the command under test, two follow-up commands
//	        (ECHO sentinel, then ECHO sentinel2) must each either fail or
//	        return exactly their own sentinel. Anything else means a reply
//	        was delivered to the wrong command (a connection reused after a
//	        protocol error, or push frames mis-consumed). Two follow-ups
//	        catch a shift that spans more than one command.
//	AFTER-ERROR  the same check, reported separately when the command under
//	        test returned an error: after any reply error, the next commands
//	        must get their own replies, not leftovers of the failed one.
//	VALUE   when the fuzzer chose the honest, well-typed frame for the
//	        command (INCR integer, GET bulk string, LRANGE array of bulk
//	        strings, HGETALL map), the typed helper must return exactly the
//	        value sent.
//	plus FuzzGuard (hang) and bounded allocation.
//
// Keyorix's own call sites use only Do(...).Err(); the typed helpers are in
// the binary but not on Keyorix's call path. Findings in them are upstream
// findings and are labelled that way.
package rediswave1

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"fuzzcorpus/fuzzguard"
)

const (
	sentinel   = "wave1-sentinel-7f3a"
	sentinel2  = "wave1-sentinel-c41e"
	opTimeout  = 200 * time.Millisecond
	maxDepth   = 3
	maxCount   = 6
	maxStrLen  = 32
	maxDials   = 4
	maxCommand = 64
)

type gen struct {
	data []byte
	pos  int
}

func (g *gen) next() byte {
	if g.pos >= len(g.data) {
		return 0
	}
	b := g.data[g.pos]
	g.pos++
	return b
}

func (g *gen) str() string {
	n := int(g.next()) % (maxStrLen + 1)
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(g.next())
	}
	return b.String()
}

// frame builds one RESP3 frame. incomplete reports that a declared length or
// count exceeds what was written (the stub then closes after sending).
func (g *gen) frame(depth int) (out string, incomplete bool) {
	types := "+-:$*%~>_,#(=!|"
	t := types[int(g.next())%len(types)]
	if depth >= maxDepth && strings.IndexByte("*%~>|", t) >= 0 {
		t = ':'
	}
	short := g.next()%16 == 0 // declare more than we provide
	switch t {
	case '+', '-':
		s := strings.NewReplacer("\r", "", "\n", "").Replace(g.str())
		return string(t) + s + "\r\n", false
	case ':':
		return ":" + strconv.FormatInt(int64(int8(g.next()))*int64(g.next()), 10) + "\r\n", false
	case '(':
		return "(" + strconv.Itoa(int(g.next())) + strconv.Itoa(int(g.next())) + "\r\n", false
	case ',':
		vals := []string{"1.5", "-0", "inf", "-inf", "nan", "1e308", "x"}
		return "," + vals[int(g.next())%len(vals)] + "\r\n", false
	case '#':
		return "#" + string("tfx"[int(g.next())%3]) + "\r\n", false
	case '_':
		return "_\r\n", false
	case '$', '=', '!':
		s := g.str()
		if t == '=' {
			s = "txt:" + s
		}
		n := len(s)
		if short {
			return string(t) + strconv.Itoa(n+1+int(g.next()%8)) + "\r\n" + s, true
		}
		return string(t) + strconv.Itoa(n) + "\r\n" + s + "\r\n", false
	default: // aggregates * % ~ > |
		n := int(g.next()) % (maxCount + 1)
		per := 1
		if t == '%' || t == '|' {
			per = 2
		}
		var b strings.Builder
		declared := n
		if short {
			declared = n + 1 + int(g.next()%4)
		}
		b.WriteString(string(t) + strconv.Itoa(declared) + "\r\n")
		for i := 0; i < n*per; i++ {
			s, inc := g.frame(depth + 1)
			b.WriteString(s)
			if inc {
				return b.String(), true
			}
		}
		if t == '|' { // an attribute is followed by the value it annotates
			s, inc := g.frame(depth + 1)
			b.WriteString(s)
			return b.String(), inc || short
		}
		return b.String(), short
	}
}

func (g *gen) push() string {
	n := 1 + int(g.next()%3)
	var b strings.Builder
	b.WriteString(">" + strconv.Itoa(n+1) + "\r\n")
	// Pub/sub event names (message, pmessage, subscribe, ...) are excluded:
	// on a non-subscribed connection go-redis leaves them for the reply
	// reader, a known finding (go-redis-1, recorded separately). Excluding
	// them keeps this target from rediscovering it on every run.
	names := []string{"invalidate", "MOVING", "MIGRATING", "FAILING_OVER", "x"}
	nm := names[int(g.next())%len(names)]
	b.WriteString("$" + strconv.Itoa(len(nm)) + "\r\n" + nm + "\r\n")
	for i := 0; i < n; i++ {
		s := g.str()
		b.WriteString("$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n")
	}
	return b.String()
}

func bulk(s string) string { return "$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n" }

const helloReply = "%7\r\n+server\r\n+redis\r\n+version\r\n+7.4.0\r\n+proto\r\n:3\r\n+id\r\n:1\r\n+mode\r\n+standalone\r\n+role\r\n+master\r\n+modules\r\n*0\r\n"

// op is one menu entry: the command verb the stub watches for, how to issue
// it, the honest frame, and how to read the typed result for VALUE.
type op struct {
	verb   string
	honest func(g *gen) (frame string, want any)
	run    func(ctx context.Context, c *redis.Client) (got any, err error)
}

var menu = []op{
	{"INCR", func(g *gen) (string, any) { v := int64(int16(uint16(g.next())<<8 | uint16(g.next()))); return ":" + strconv.FormatInt(v, 10) + "\r\n", v },
		func(ctx context.Context, c *redis.Client) (any, error) { return c.Incr(ctx, "k").Result() }},
	{"GET", func(g *gen) (string, any) { s := g.str(); return bulk(s), s },
		func(ctx context.Context, c *redis.Client) (any, error) {
			cmd := c.Get(ctx, "k")
			_, _ = cmd.Int()
			_, _ = cmd.Float64()
			_, _ = cmd.Bool()
			return cmd.Result()
		}},
	{"LRANGE", func(g *gen) (string, any) {
		n := int(g.next() % 5)
		want := make([]string, n)
		var b strings.Builder
		b.WriteString("*" + strconv.Itoa(n) + "\r\n")
		for i := range want {
			want[i] = g.str()
			b.WriteString(bulk(want[i]))
		}
		return b.String(), want
	}, func(ctx context.Context, c *redis.Client) (any, error) { return c.LRange(ctx, "k", 0, -1).Result() }},
	{"HGETALL", func(g *gen) (string, any) {
		n := int(g.next() % 4)
		want := map[string]string{}
		var b strings.Builder
		var body strings.Builder
		for i := 0; i < n; i++ {
			k, v := fmt.Sprintf("f%d", i), g.str()
			want[k] = v
			body.WriteString(bulk(k) + bulk(v))
		}
		b.WriteString("%" + strconv.Itoa(n) + "\r\n" + body.String())
		return b.String(), want
	}, func(ctx context.Context, c *redis.Client) (any, error) {
		cmd := c.HGetAll(ctx, "k")
		var dst struct {
			F0 string `redis:"f0"`
			F1 int    `redis:"f1"`
			F2 bool   `redis:"f2"`
		}
		_ = cmd.Scan(&dst)
		return cmd.Result()
	}},
	{"SMEMBERS", nil, func(ctx context.Context, c *redis.Client) (any, error) { return c.SMembers(ctx, "k").Result() }},
	{"ZRANGE", nil, func(ctx context.Context, c *redis.Client) (any, error) { return c.ZRangeWithScores(ctx, "k", 0, -1).Result() }},
	{"XRANGE", nil, func(ctx context.Context, c *redis.Client) (any, error) { return c.XRange(ctx, "k", "-", "+").Result() }},
	{"CLUSTER", nil, func(ctx context.Context, c *redis.Client) (any, error) { return c.ClusterSlots(ctx).Result() }},
	{"ACL", nil, func(ctx context.Context, c *redis.Client) (any, error) {
		// Keyorix's exact call shape, plus the generic typed accessors.
		cmd := c.Do(ctx, "ACL", "SETUSER", "u", "resetpass", ">p")
		_, _ = cmd.Slice()
		_, _ = cmd.Int64()
		_, _ = cmd.Text()
		_, _ = cmd.StringSlice()
		_, _ = cmd.BoolSlice()
		return nil, cmd.Err()
	}},
	{"HGET", nil, func(ctx context.Context, c *redis.Client) (any, error) {
		cmd := c.HGet(ctx, "k", "f")
		_, _ = cmd.Float64()
		_, _ = cmd.Uint64()
		var s struct{ A string }
		_ = cmd.Scan(&s)
		return cmd.Result()
	}},
	{"HMGET", nil, func(ctx context.Context, c *redis.Client) (any, error) {
		cmd := c.HMGet(ctx, "k", "f0", "f1")
		var dst struct {
			F0 string `redis:"f0"`
			F1 int    `redis:"f1"`
		}
		_ = cmd.Scan(&dst)
		return cmd.Result()
	}},
}

// stub serves one connection.
type stub struct {
	verb      string
	reply     string // pushes + frame for the command under test
	closeLast bool   // reply ends with an incomplete frame
	served    *bool  // shared across connections: test reply is sent once
	mu        *sync.Mutex
	strayEcho string // calibration only: frame sent ahead of the ECHO reply
}

func readCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "*") {
		return nil, errors.New("stub: not an array")
	}
	n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
	if err != nil || n < 0 || n > maxCommand {
		return nil, errors.New("stub: bad count")
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil || !strings.HasPrefix(hdr, "$") {
			return nil, errors.New("stub: bad bulk header")
		}
		l, err := strconv.Atoi(strings.TrimSpace(hdr[1:]))
		if err != nil || l < 0 || l > 1<<16 {
			return nil, errors.New("stub: bad bulk len")
		}
		buf := make([]byte, l+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:l]))
	}
	return args, nil
}

func (s *stub) serve(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * opTimeout))
	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)
	out := func(str string) bool {
		_, err := w.WriteString(str)
		return err == nil && w.Flush() == nil
	}
	for {
		args, err := readCommand(r)
		if err != nil || len(args) == 0 {
			return
		}
		verb := strings.ToUpper(args[0])
		switch {
		case verb == "HELLO":
			if !out(helloReply) {
				return
			}
		case verb == "ECHO" && len(args) == 2:
			stray := s.strayEcho
			s.strayEcho = ""
			if !out(stray + bulk(args[1])) {
				return
			}
		case verb == s.verb:
			s.mu.Lock()
			first := !*s.served
			*s.served = true
			s.mu.Unlock()
			if !first {
				if !out("-ERR stub: test reply already served\r\n") {
					return
				}
				continue
			}
			if !out(s.reply) || s.closeLast {
				return
			}
		default:
			if !out("+OK\r\n") {
				return
			}
		}
	}
}

type result struct {
	got      any
	opErr    error
	echo     string
	echoErr  error
	echo2    string
	echo2Err error
	honest   bool
	want     any
	opName   string
}

func runCase(opIdx uint8, flags uint8, script []byte) result {
	o := menu[int(opIdx)%len(menu)]
	g := &gen{data: script}
	var reply string
	var incomplete bool
	res := result{opName: o.verb}
	for i, n := 0, int(flags>>4)%3; i < n; i++ {
		reply += g.push()
	}
	if o.honest != nil && flags&1 == 1 {
		f, want := o.honest(g)
		reply += f
		res.honest, res.want = true, want
	} else {
		f, inc := g.frame(0)
		reply += f
		incomplete = inc
	}
	raw := runCaseRaw(opIdx, reply, incomplete, "")
	raw.honest, raw.want = res.honest, res.want
	return raw
}

// runCaseRaw runs the menu command opIdx against stubs that answer it with
// reply verbatim, then ECHO.
func runCaseRaw(opIdx uint8, reply string, incomplete bool, strayEcho string) result {
	o := menu[int(opIdx)%len(menu)]
	res := result{opName: o.verb}
	served := false
	var mu sync.Mutex
	dials := 0
	var wg sync.WaitGroup
	opt := &redis.Options{
		Addr:         "stub:6379",
		Protocol:     3, // Keyorix leaves it unset; 3 is the v9 default, set explicitly for clarity
		PoolSize:     1,
		MaxRetries:   -1, // no retries: a retry would mask which reply went where
		DialTimeout:  opTimeout,
		ReadTimeout:  opTimeout,
		WriteTimeout: opTimeout,
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			if dials >= maxDials {
				return nil, errors.New("stub: dial limit")
			}
			dials++
			srv, cli := net.Pipe()
			s := &stub{verb: o.verb, reply: reply, closeLast: incomplete, served: &served, mu: &mu, strayEcho: strayEcho}
			wg.Add(1)
			go func() { defer wg.Done(); s.serve(srv) }()
			return cli, nil
		},
	}
	c := redis.NewClient(opt)
	ctx, cancel := context.WithTimeout(context.Background(), 4*opTimeout)
	res.got, res.opErr = o.run(ctx, c)
	res.echo, res.echoErr = c.Echo(ctx, sentinel).Result()
	res.echo2, res.echo2Err = c.Echo(ctx, sentinel2).Result()
	cancel()
	_ = c.Close()
	wg.Wait()
	return res
}

func FuzzRedisRESP3TypedHelpers(f *testing.F) {
	for i := range menu {
		f.Add(uint8(i), uint8(1), []byte{3, 7, 1, 2, 3, 4, 5, 6, 7, 8})    // honest
		f.Add(uint8(i), uint8(0), []byte{byte(i), 2, 3, 4, 5, 6, 7, 8, 9}) // generated frame
		f.Add(uint8(i), uint8(0x11), []byte{0, 1, 2, 3, 4})                 // push + honest
	}
	f.Fuzz(func(t *testing.T, opIdx, flags uint8, script []byte) {
		if len(script) > 1024 {
			return
		}
		var res result
		fuzzguard.FuzzGuard(t.Fatalf, "go-redis RESP3 typed helper", func() {
			fuzzguard.FuzzAssertBoundedAllocation(t.Errorf, "go-redis RESP3 typed helper", len(script), 16<<20, 4<<10, func() {
				res = runCase(opIdx, flags, script)
			})
		})
		shifted := (res.echoErr == nil && res.echo != sentinel) || (res.echo2Err == nil && res.echo2 != sentinel2)
		if shifted && res.opErr != nil {
			t.Fatalf("AFTER-ERROR: a follow-up command got a reply that is not its own after %s failed (echo1 own=%v echo2 own=%v)",
				res.opName, res.echo == sentinel, res.echo2 == sentinel2)
		}
		if shifted {
			t.Fatalf("DESYNC: a follow-up command got a reply that is not its own after %s (echo1 own=%v echo2 own=%v)",
				res.opName, res.echo == sentinel, res.echo2 == sentinel2)
		}
		if res.honest {
			if res.opErr != nil {
				t.Fatalf("VALUE: %s rejected a well-typed honest reply: %v", res.opName, res.opErr)
			}
			if !deepEqualNorm(res.got, res.want) {
				t.Fatalf("VALUE: %s returned a value different from the one sent", res.opName)
			}
		}
	})
}

func deepEqualNorm(a, b any) bool { return reflect.DeepEqual(normalize(a), normalize(b)) }

// normalize maps nil and empty slices/maps together: go-redis returns an
// empty, non-nil slice/map for a zero-length aggregate, and the honest
// builders produce the same; nil vs empty is not a defect.
func normalize(v any) any {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() {
		return nil
	}
	if (rv.Kind() == reflect.Slice || rv.Kind() == reflect.Map) && rv.Len() == 0 {
		return reflect.Zero(rv.Type()).Interface()
	}
	return v
}
