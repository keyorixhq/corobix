# go-redis/v9 (Redis RESP2/RESP3 wire protocol) — review notes

Library: `github.com/redis/go-redis/v9` v9.22.0 (pinned in keyorix's go.mod).
Format: Redis Serialization Protocol (RESP2/RESP3), parsed by go-redis's
`internal/proto` sub-package (`reader.go`) and consumed by the generic
`redis.Cmd` type above it.

## 1. Trust-model determination

**Question:** does keyorix ever connect to a Redis server it does not fully
control, such that a malicious/compromised server's wire-protocol responses
become a real attacker-controlled input surface?

**Answer: yes**, mirroring the sibling pgx/v5 pass (see
`postgres-review-notes.md`) almost exactly.

- `internal/dynamic/redis.go` (`RedisEngine`): `Issue`/`Revoke` connect to
  `adminDSN` — an **operator-configured target Redis server** for the
  dynamic-secrets feature, minting/dropping short-lived `kx_dyn_*` ACL users
  via `ACL SETUSER`/`ACL DELUSER`. `connectRedis`'s own G48 dial-time
  re-validation (`netutil.Guard`, `RefuseScheme(..., "unix", ...)`,
  `IsPrivateOrLinkLocal`) is direct evidence keyorix's engineers do not treat
  the resolved target as trusted network infrastructure — the whole point of
  the feature is to hand out credentials against a target that is
  realistically a customer's own Redis instance, not keyorix's control plane.
- `internal/rotation/redis.go` (`RedisExecutor`): same shape — an admin DSN
  naming a target whose ACL user password gets rotated via
  `ACL SETUSER ... resetpass ...`.

**Both real call sites use the exact same generic call shape:**
`client.Do(ctx, "ACL", ...).Err()` (`RedisEngine.Issue`/`Revoke`,
`redisClientConn.SetUserPassword`) and `client.Ping(ctx).Err()`
(`connectRedis`). `client.Do` returns a `*redis.Cmd`, whose `readReply`
(`command.go:893`) is:

```go
func (cmd *Cmd) readReply(rd *proto.Reader) (err error) {
	cmd.val, err = rd.ReadReply()
	return err
}
```

— i.e. it imposes **no expectation whatsoever on the reply's RESP type**. A
well-behaved Redis server answers `ACL SETUSER` with a `+OK` status line, but
nothing on the wire enforces that; a malicious server can answer with any
RESP type — including an aggregate (array/map/set/push) or a bulk string —
and `Cmd.readReply` will dispatch into whichever of `proto.Reader`'s
type-specific decoders that type selects, exactly as this harness fuzzes.

## 2. How valid messages were constructed / how the client was driven

Go-redis ships no server-side test helper analogous to pgx's
`pgproto3.Backend`, so this harness hand-rolls the minimal amount of server
logic needed:

- `readRESPCommand` parses (and discards the contents of) one client-sent
  RESP2 command. Every command go-redis ever writes is an array of bulk
  strings (`internal/proto/writer.go`'s `WriteArgs`/`bytes`), so the fake
  server never needs to understand what the client actually said — only skip
  past it.
- `runFakeRedisServer` plays exactly the two round trips a real
  `redis.NewClient` connection-init needs to complete before the real command
  under test is sent: it answers the client's mandatory `HELLO` with a real
  `-ERR ...` line (a genuine `proto.RedisError`, confirmed via
  `isRedisError`), which `baseClient.initConn` (`redis.go:642`) treats as "no
  HELLO support" and falls back to legacy RESP2 with no follow-up `AUTH`
  (the client under test carries no password). With `DisableIdentity: true`
  and no `DB`/`ClientName`/`ReadOnly`/tracking configured, the subsequent
  init pipeline is empty, so exactly two requests cross the wire: `HELLO`,
  then the real `ACL SETUSER` call — matching `internal/dynamic/redis.go`'s
  and `internal/rotation/redis.go`'s exact call shape.
- The fake server then answers that second command with the fuzzed bytes and
  closes the connection, so any read blocked waiting for more bytes than are
  actually supplied unblocks promptly with `io.EOF` rather than hanging.
- Both fuzz targets drive a **real `*redis.Client`** (`redis.NewClient`,
  `Options.Dialer` rewired to a `net.Pipe()` pair) through this handshake and
  a real `client.Do(ctx, "ACL", "SETUSER", "kx_dyn_x", "on", ">pw").Err()`
  call — the code under test is the actual production client path, not a
  decoder called in isolation (mirroring the pgx harness's own justification
  for driving a real `pgx.Conn` rather than fuzzing `pgproto3` message types
  standalone).

## 3. Findings

### 3.1 CONFIRMED, DEMONSTRATED: `proto.Reader.readSlice` / `readStringReply` panic on an extreme declared count/length

`internal/proto/reader.go`:

```go
func (r *Reader) readSlice(line []byte) ([]interface{}, error) {
	n, err := replyLen(line)
	if err != nil {
		return nil, err
	}
	val := make([]interface{}, n)   // <-- n is trusted at face value
	...
```

```go
func (r *Reader) readStringReply(line []byte) (string, error) {
	n, err := replyLen(line)
	if err != nil {
		return "", err
	}
	b := make([]byte, n+2)          // <-- same: n is trusted at face value
	...
```

`replyLen` (`reader.go:837`) rejects only `n < -1`; it applies **no upper
bound whatsoever**. `n` comes straight from `util.Atoi` (`strconv.Atoi`,
i.e. the platform's 64-bit `int` on every platform this client ships for),
so a server can declare any count/length up to `math.MaxInt64` and it reaches
`make([]interface{}, n)` / `make([]byte, n+2)` unmodified.

**Reachability, precisely:** `readSlice` is reached for RESP types
`RespArray('*')`, `RespSet('~')`, and `RespPush('>')` — all three share one
call site (`ReadReply`'s `case RespArray, RespSet, RespPush`). `readStringReply`
is reached for `RespString('$')` directly, and indirectly for
`RespVerbatim('=')` and `RespBlobError('!')` (both call it internally). Five
of the reader's type tags, one shared root cause.

**Effect, precisely, and why it is safe to reproduce without OOMing a real
machine:** for `[]interface{}` (16 bytes/element on 64-bit) or `[]byte` (1
byte/element), Go's `runtime.makeslice` computes `mem = elemSize * n` via an
overflow-checked multiply and panics with `"runtime error: makeslice: len out
of range"` **before calling into the allocator** whenever that multiply
overflows a `uintptr` or exceeds `runtime.maxAlloc` (itself far below the
64-bit address space, but still enormous — roughly 2^44 elements for a
16-byte element type). A count near `math.MaxInt64` reliably lands in this
"reject before touching a single byte of real memory" zone. **A merely large
— not extreme — count** (say, in the billions, enough to demand tens of GB)
would fall into the genuinely dangerous middle ground: past what's
practical, but under `maxAlloc`, so `makeslice` actually attempts a real
allocation, which can either succeed (consuming real host memory — a memory
exhaustion DoS) or fail via the Go runtime's fatal, **unrecoverable**
`throw("out of memory")` (which `recover()` cannot catch and which crashes
the whole process). This harness deliberately never drives fuzzed counts
into that middle zone (see `deriveSafeCount`'s doc comment in
`redis_fuzz_test.go`) — not because the bug doesn't apply there (it does,
and worse: an unrecoverable process crash instead of a catchable panic), but
because reproducing it live would itself DoS the fuzzing host. The extreme
end of the range is both a strictly weaker demonstration requirement
(triggers the same missing-bound defect) and the only end that is safe to
fuzz.

**Deterministic reproduction:**
`TestRedisClientPanicsOnExtremeDeclaredCount` (`redis_debug_test.go`) drives
a real `*redis.Client` against a fake server that answers `ACL SETUSER` with
`"*4611686018427400249\r\n"` (array) and separately with
`"$4611686018427388903\r\n"` (bulk string) — no trailing bytes at all, i.e.
the server never even claims to send that much data, just the header.
Both panic with `runtime error: makeslice: len out of range`, recovered and
asserted so the test documents the finding without crashing `go test ./...`:

```
CONFIRMED: array declares near-MaxInt64 elements -> panic: runtime error: makeslice: len out of range
CONFIRMED: bulk string declares near-MaxInt64 bytes -> panic: runtime error: makeslice: len out of range
```

**By contrast, `readMap` is accidentally safe** — `make(map[interface{}]interface{}, n)`
with an extreme `n` does **not** panic. This is Go's own `runtime.makemap`
behavior, not anything go-redis does deliberately: `makemap` performs the
same overflow-checked size computation as `makeslice`, but on overflow it
silently **resets the size hint to 0** and proceeds with an ordinary
lazily-grown empty map, rather than panicking. Verified directly: driving
the same extreme count through a `%<n>\r\n` (RespMap) response produces no
panic at all — confirmed both via a standalone check and via the fact that
`FuzzRedisDeclaredCountNoPanic`'s seed corpus (which includes a map case)
never flagged it. This is a genuine asymmetry worth recording precisely
because it means go-redis's apparent "safety" on the map path is an
un-asserted implementation detail of the Go runtime's map allocator, not a
guarantee — a future Go runtime change to `makemap`'s overflow handling
could silently reintroduce the same failure mode there too, with nothing in
go-redis itself to catch it.

**Reachability from keyorix (the part that matters for prioritization):
YES, directly, through both real call sites.** `RedisEngine.Issue`/`Revoke`
and `RedisExecutor.Rotate` (via `redisClientConn.SetUserPassword`) all call
`client.Do(ctx, "ACL", ...).Err()` — the exact generic `Cmd` path this
finding lives in. There is no keyorix-side response-type check anywhere on
either path: whatever RESP type byte a target server sends back is
dispatched into `proto.Reader.ReadReply` unmodified. A compromised or
malicious target Redis server (the operator's own database, or an
interposed DNS-rebinding target that gets past keyorix's G48 hardening) can
crash the keyorix process performing dynamic-secret issuance/revocation or
credential rotation by returning a single crafted line instead of the
expected `+OK`.

This has not been reported upstream as part of this exercise (private,
pre-disclosure research per this campaign's standing scope).

### 3.2 Methodological note: the 90-second live fuzz run of the SAME target did not organically rediscover 3.1

`FuzzRedisDeclaredCountNoPanic` fuzzes exactly the shape that produces the
3.1 finding (RESP type byte + declared count + trailing bytes), with the
declared count deliberately left as a full, unmasked `int64` so the fuzzer
could in principle explore the entire attacker-controllable magnitude range.
A 90-second run (177,607 execs, ~1,830/exec/sec average, 64 new
coverage-interesting inputs found) reported **zero crashes** — i.e., a
"clean" run of a target that is, by direct construction, not clean.

This was investigated rather than reported at face value (per this
repo's own "sweep clean-verdicts need positive-control validation"
discipline): a forced-positive-control variant of the identical harness
(any nonzero raw input routed into the same dangerous bucket
`deriveSafeCount` produces) crashed on its very first execution — during
seed-corpus replay, before any mutation ran at all — confirming the
detection mechanism (`recover()` + `t.Errorf` inside `go test -fuzz`) is
sound and sensitive. The conclusion is more striking than a simple coverage
gap: **under a uniform-random 8-byte draw, magnitude > `2^20` is not a rare
target — it is essentially the entire int64 space** (values with
`|raw| <= 2^20` are only about 1 part in 2^43 of all possible int64s). A
mutator doing anything close to uniform random sampling of this field would
land in the "dangerous" (large-magnitude) bucket on nearly its very first
try, every time. That it did not — across 177k executions — means Go's
native fuzzer is doing something structured and seed-anchored for this
parameter (small arithmetic deltas from the existing corpus values 0, 3, -1;
occasional fixed "interesting values" that evidently were not tried, or were
tried but coincidentally paired with the one safe type selector, `%`, in
this run), not wide-byte randomization. This is a genuine exploration-depth
limitation of the specific fuzz run and a useful calibration data point for
this campaign's methodology, **not** evidence the underlying bug is hard to
trigger for a real attacker: crafting `"*99999999999999999999\r\n"` requires
no search at all, coverage-guided or otherwise — it is a single, obvious,
easy-to-construct malicious reply. The bug is reported as CONFIRMED on the
strength of the deterministic reproduction in 3.1, not on the strength of
the fuzzer having found it unassisted; the 90s run is reported honestly as
clean-for-that-run, with this explanation, rather than silently omitted or
mischaracterized as a genuine rediscovery.

### 3.3 CONFIRMED CLEAN: bounded declared-count / actual-bytes mismatch (`FuzzRedisBoundedMismatchNoPanic`)

A complementary target restricts the same declared-count-vs-actual-bytes
mismatch shape to a real-world-plausible magnitude (count always in
`[-100000, 100000)`, up to 4096 bytes of fuzzed trailing data, across
array/map/set/push/bulk-string/attr types) and ran for a genuine 90 seconds:
129,856 execs, ~1,425 execs/sec average, 66 new coverage-interesting inputs,
**0 crashes**. This exercises the actual mismatch-handling logic — a server
claiming N array elements or M bytes of bulk-string payload but supplying
fewer than that before closing the connection — at scales where a real
allocation genuinely happens (up to ~100,000 × 16 bytes ≈ 1.6 MB, or a 4KB
trailing buffer), not merely the extreme-magnitude short-circuit case from
3.1. Reading `readSlice`'s per-element loop confirms why this is clean: each
iteration calls `r.ReadReply()` for the next element/pair; when the
connection has fewer bytes than the declared count implies, that call
eventually returns a plain `io.EOF`-derived error (not a panic), which
`readSlice`/`readMap` propagate as an ordinary `error` return. There is no
indexing of a pre-sized buffer using the ACTUAL count against the DECLARED
count (unlike pgx's `rows.Values()` bug, which indexed a shorter slice using
a longer declared length) — go-redis's element loop is declared-length-driven
throughout, so a short actual supply surfaces as a clean read error, never an
out-of-bounds access.

### 3.4 CONFIRMED CLEAN (by code reading): `Discard`, `readRawReplyBuf`/`readRawReplyWriteTo`, and the RESP3 map/attr key-count overflow guard

Read directly (not independently fuzzed in a dedicated target here, given
the time budget — flagged for a future pass):

- `Discard` (`reader.go:784`) and both raw-reply helpers deliberately
  iterate map/attribute pairs as `for i := 0; i < n; i++ { two DiscardNext
  calls }` rather than looping `n*2` times — the code comment explains this
  is specifically to avoid an `n*2` integer overflow (for `n` above
  `MaxInt/2`) silently wrapping to a negative loop bound and skipping the
  body entirely, which would desync the stream for whatever reply follows.
  This is exactly the class of defect this campaign looks for, and here it
  is already defended against explicitly and correctly.
- `PeekPushNotificationName`'s bounded-peek parser
  (`parsePushNotificationName`) explicitly computes `nameLen > len(buf)-next`
  rather than `next+nameLen > len(buf)`, with a comment noting the latter
  can overflow for a hugely advertised length — another instance of the
  same defect class, already closed.
- go-redis ships its own `FuzzReadReply` (`internal/proto/reader_fuzz_test.go`,
  upstream, not written by this harness) which already fuzzes raw bytes
  directly against `Reader.ReadReply()` in isolation, including an explicit
  regression (`TestReadMapRejectsUnhashableKey`) for a RESP3 map/set used as
  a map key panicking with "hash of unhashable type" — already fixed
  upstream with a `switch k.(type)` guard in `readMap` before this campaign's
  pass began.

## 3.5 FOLLOW-UP PASS, CONFIRMED: allocation-size disproportion in the "large-but-under-maxAlloc" middle ground named in Section 4 (original)

Closes the gap the original pass left open in Section 4 ("not empirically
measured"). New files: `redis_alloc_fuzz_test.go` (fuzz target +
`computeGoRedisAllocBytes`/`deriveBigSafeAllocBytes` mirror helpers,
`runOneDoRoundTripMeasured`), `redis_alloc_debug_test.go` (deterministic PoC).

**The exact boundary, precisely located** (v9.22.0's pinned `go-redis`, plus
the Go runtime it links against — checked at `go1.27.1`, but `heapAddrBits`'s
formula is identical on every Go release with the current arena design):

- `replyLen` (`internal/proto/reader.go:837-855`) enforces exactly one check:
  `n < -1` is rejected (`reader.go:843`). No upper bound exists in go-redis's
  own code — `readStringReply` (`reader.go:400-413`) does
  `b := make([]byte, n+2)` and `readSlice` (`reader.go:426-449`) does
  `val := make([]interface{}, n)` for whatever `n` `replyLen` returns.
- The ONLY rejection is Go's own `runtime.makeslice`
  (`$GOROOT/src/runtime/slice.go:102-118`): rejects only if
  `math.MulUintptr(elemSize, n)` overflows a `uintptr` or the resulting `mem`
  exceeds `runtime.maxAlloc`.
- `maxAlloc` (`$GOROOT/src/runtime/malloc.go:215-220`) is `1<<heapAddrBits`,
  and `heapAddrBits` (`malloc.go:213`) is 48 for every 64-bit, non-iOS,
  non-wasm platform — i.e. every real keyorix deployment target
  (linux/amd64, linux/arm64, darwin/arm64, ...). **`maxAlloc == 1<<48 == 256
  TiB`.** This is the real boundary — not the "hundreds of MB to a few GB"
  this follow-up pass started from. It is enormous: nothing between a
  handful of bytes and a quarter-petabyte gets any check at all.

**Disproportion found, exact numbers** (from `TestRedisAllocationDisproportion_PoC`,
`go test -run TestRedisAllocationDisproportion_PoC -v`):

- Real, actually-performed allocation: a 31-byte wire response (11-byte RESP
  header `"$52428798\r\n"` + 20 body bytes, then EOF) made the real
  `*redis.Client` (driven through `client.Do("ACL","SETUSER",...)`, the exact
  real call shape) attempt a measured **52,604,488-byte** allocation
  (`runtime.MemStats.TotalAlloc` delta) — a **1,696,919x** disproportion.
  Baseline round-trip overhead (client construction + handshake + a `n=0`
  reply) measured separately at ~88 KB fresh-connection / ~150-170 KB once
  any nonzero `n` is involved — negligible next to the disproportion above,
  and the reason `FuzzRedisAllocationDisproportion`'s envelope uses a 1 MiB
  floor rather than a tighter one.
- Computed-only (never allocated, mirrors go-redis's own arithmetic exactly):
  a 20-byte wire response declaring a 2 GiB bulk string implies a
  2,147,483,650-byte real allocation attempt (107,374,182x disproportion,
  0.000763% of `maxAlloc`). At the true edge, an 18-byte RESP header alone
  (`"$281474976710653\r\n"`) implies a 281,474,976,710,655-byte (256.0000
  TiB, i.e. `maxAlloc-1`) allocation attempt — 3 bytes short of the point
  where the runtime itself would finally intervene.

**Sustained live fuzz run** (`FuzzRedisAllocationDisproportion`,
`-parallel=2 -fuzztime=90s`, same convention as Section 3.2's original run):
2 workers, 10,786 real executions in 91.4s wall time, corpus grew to 22
"interesting" entries, **0 crashers / 0 envelope violations found
organically**. Consistent with Section 3.2's own finding for the sibling
panic target (native mutation did not rediscover that bug either): this
target's `readStringReply`/`readSlice` call sites take the exact same code
branches for `n=100` and `n=100,000,000` — no NEW COVERAGE rewards the
coverage-guided mutator for growing the declared count once basic branch
coverage is achieved, so it has no structural incentive to explore magnitude
within an already-covered branch. Manually verified the assertion logic
itself is sound and would correctly fire for exactly this shape of input
(`raw=100_000_000` → `delta=100,157,424` vs `limit=1,048,576`, `violates=true`,
confirmed via a throwaway harness-internal check before removal). As with
the sibling panic finding, this pass's proof rests on the deterministic PoC
above, not on organic fuzzer discovery — recorded honestly per this
campaign's established convention rather than implied.

**Severity framing**: this is a DIFFERENT, and in one respect WORSE, failure
mode than Section 3.1's panic. The panic (`makeslice: len out of range`) is a
same-instant, zero-real-allocation, *recoverable* `panic` — `recover()` stops
it before any memory pressure exists. A declared count in the 3.5 middle
range causes a REAL `mallocgc` attempt: if it succeeds, it is a genuine
memory-pressure DoS (transient or, if the client holds a reference through an
error path, potentially retained); if it fails (address-space exhaustion,
`vm.overcommit_memory=2`-style strict accounting, or a 32-bit/constrained
target), `mallocgc`'s failure path is `throw("out of memory")` — a **fatal,
unrecoverable runtime error that `recover()` cannot catch**, killing the
entire process outright. Both endpoints of this range are worse for an
operator than the already-confirmed panic in exactly the dimension that
matters for availability.

**Socket safety**: identical to the original pass — zero real sockets.
`redis_alloc_fuzz_test.go`/`redis_alloc_debug_test.go` reuse
`redis_fuzz_test.go`'s `runFakeRedisServer` over the same `net.Pipe`
in-memory mirror; grepped both new files for `net.Listen`/`net.Dial` (none).
Every declared count the sustained fuzz target actually drives through the
real client is bounded to `[0, 128 MiB]` (`deriveBigSafeAllocBytes`) — three
orders of magnitude below `maxAlloc`, chosen specifically so this target can
call the real `make()` every iteration without threatening the fuzzing host;
the PoC's one intentionally-large real allocation (50 MiB) and its two
computed-only extreme cases (2 GiB, `maxAlloc-1`) are the only places this
pass ever reasons about anything past that ceiling, and the latter two are
never actually allocated.

## 4. What this harness did not cover

- ~~The genuinely dangerous "large-but-under-maxAlloc" allocation-size middle
  ground (Section 3.1) — deliberately never driven live, for the fuzzing
  host's own safety. Static analysis is confident this range triggers either
  a large-but-tolerable allocation or an unrecoverable `throw("out of
  memory")` depending on exact magnitude and host free memory, but this was
  not empirically measured.~~ **Closed by Section 3.5** (follow-up pass):
  empirically measured via `TestRedisAllocationDisproportion_PoC`, both a
  real 50 MiB allocation and computed-only extreme cases up to `maxAlloc-1`.
- RESP3-specific types not exercised by either fuzz target: `RespBigInt('(')`,
  `RespFloat(',')`, `RespBool('#')`, `RespAttr('|')`'s trailing-reply
  continuation (attr key/value pairs are exercised, the reply-after-attribute
  recursion is not). None showed an obvious declared-length/count hazard on
  code reading (bigint/float/bool all parse from the already-length-bounded
  header line itself, no secondary allocation from an attacker-chosen size).
- Pub/sub push-notification parsing beyond `PeekPushNotificationName`'s
  already-reviewed bounded peek loop (Section 3.4) — the full push-message
  consumption path (`internal/pubsub` or wherever RESP3 push frames are
  finally read) was not traced.
- Cluster-mode `MOVED`/`ASK` redirect parsing, Sentinel protocol handling —
  out of scope: neither real keyorix call site uses cluster or sentinel
  clients.
- Coverage-instrumented baseline: as with the sibling pgx pass, no prior
  fuzzing corpus exists for this exact harness to diff against —
  `baseline_coverage_pct` is N/A for the same reason. Upstream's own
  `FuzzReadReply` (Section 3.4) is a prior, narrower, independently-existing
  target this harness's own numbers should not be conflated with.
