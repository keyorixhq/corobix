# upstream-wave1/redis

**Library under test:** `github.com/redis/go-redis/v9` v9.23.0 (Keyorix origin/main
87586ad0e pin; indirect versions enforced by `../check-pins.sh`).

**Why RESP3:** Keyorix (`internal/dynamic/redis.go`, `internal/rotation/redis.go`)
never sets `Options.Protocol`, so it gets the v9 default, RESP3. The existing
`harnesses/libs` redis targets force RESP2 and stay on the generic `Do()` path
(and pin v9.22.0).

**What the stub speaks:** RESP3 over `net.Pipe`, one stub per dialed connection,
answering by command name:
- HELLO gets a RESP3 server map;
- ECHO is echoed;
- the command under test gets one fuzzer-built RESP3 frame, optionally preceded
  by push frames;
- anything else gets `+OK`.

This keeps the stub independent of go-redis's init sequence.

**What is mutated:**
- the frame's type tree: every RESP3 type marker, nesting up to 3, counts up to 6,
  strings up to 32 bytes;
- declared-versus-provided mismatches (the stub closes after an incomplete frame);
- interleaved push frames;
- which typed helper consumes the reply: INCR, GET (Int, Float64, Bool), LRANGE,
  HGETALL (+Scan), SMEMBERS, ZRANGE WITHSCORES, XRANGE, CLUSTER SLOTS, generic
  `Do` with typed accessors (Keyorix's ACL call shape), HGET, HMGET (+Scan).

Declared counts stay small: huge counts already have a confirmed panic in
`harnesses/libs` `FuzzRedisDeclaredCountNoPanic`. Push names that are pub/sub
events are not generated, because their handling on non-subscribed connections is
a recorded finding (go-redis-1) that this target would otherwise refind on every
run. `known_test.go` guards the exclusion: `TestKnownFindingGoRedis1Canary` replays
the finding through the stub and fails when it stops reproducing (then drop the
exclusion), and `TestGoRedis1ExclusionNarrow` checks the generator drops exactly
the pub/sub names.

| Oracle | Property |
|---|---|
| DESYNC | after the command under test, two follow-up ECHOs with distinct sentinels each fail or return their own sentinel |
| AFTER-ERROR | the same property, reported separately when the command under test returned an error: after any reply error, the next commands get their own replies, not the failed one's |
| VALUE | with the honest, well-typed frame for INCR / GET / LRANGE / HGETALL, the typed helper returns exactly the value sent |
| guard | FuzzGuard (hang) and bounded allocation |

**Calibration:** `TestRESP3StubCalibration` checks four things:
- every honest builder round-trips, and both follow-ups get their own replies;
- a stray frame slipped in ahead of the first follow-up's reply trips DESYNC, and,
  with a failed command under test, AFTER-ERROR;
- a plain `-ERR` followed by clean follow-ups stays green;
- an eager second frame sent with the first reply is caught by go-redis itself (its
  pool retires connections with unread data). That check also documents the
  library defence.

**Throughput (Mac, 2 workers, 45 s):** about 210 execs/s average, with pauses
while slow inputs are minimized. Use `-fuzzminimizetime=10s`.

**Reach note:** Keyorix itself only calls `Do(...).Err()`. The typed helpers are
linked but not on Keyorix's call path; findings in them are upstream findings.
