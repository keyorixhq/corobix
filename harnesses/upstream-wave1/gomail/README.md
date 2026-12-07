# upstream-wave1/gomail

**Library under test:** `github.com/wneessen/go-mail` v0.8.1 (Keyorix origin/main
87586ad0e pin, with indirect versions enforced by `../check-pins.sh`), configured
exactly as Keyorix's `internal/delivery/smtp.go` `newClient()` configures it.

**Why it matters for Keyorix:** `SMTPDelivery` treats a nil return from
`DialAndSendWithContext` as `Delivered=true`, and in that case does **not** give
the admin the setup link. A false "success" silently loses a principal's only
setup link. A false "failure" is benign.

**What the stub speaks:** SMTP over `net.Pipe`. It reads command lines (and the
DATA body up to the dot) and answers each one from a fuzzer-driven script:
honest, wrong code, multi-line with inconsistent codes or separators, raw bytes,
LF-only line endings, or a premature close. The EHLO extension list is
fuzzer-chosen. The stub cannot complete TLS: after replying to STARTTLS it closes.

**Modes:** `TLS=none` with credentials (AutoDiscover); `TLS=none` without
credentials; `TLSMandatory` with credentials (Keyorix's default).

| Oracle | Fires when |
|---|---|
| LOSS | send returned nil, but the stub's end-of-data reply does not mean 2xx (the reference reading is stdlib `net/textproto` `ReadResponse(2)` on the exact bytes sent) |
| PLAINTEXT | under TLSMandatory, the stub received AUTH or MAIL, or the send succeeded at all |

**Calibration:** `TestSMTPStubCalibration` covers four cases:
- an honest server delivers (in both no-TLS modes);
- a 550 at end-of-data must fail, and the oracle reads it as not-2xx;
- a close at end-of-data must fail, and the oracle reads it as not-2xx;
- under TLSMandatory, with or without STARTTLS offered, the stub never sees AUTH
  or MAIL.

**Throughput notes (Mac, 2 workers):** about 600 execs/s on average, with pauses
while the fuzzer minimizes slow inputs; use `-fuzzminimizetime=10s` on long runs.
Two stub design points came out of `TestDiagSessionDurations`
(`WAVE1_DIAG=1`):
- replies go through a buffered writer, because `net.Pipe` is unbuffered;
- the stub closes after any reply the client would read as incomplete, including
  a last line with no `\n`.

Before these, 20% of sessions waited out the timeout; after, 0.85%.

**Keyorix configuration observation (not an upstream defect):** with `TLS=none`
plus credentials, go-mail's AutoDiscover refuses PLAIN and LOGIN. Such a
deployment can only deliver through servers that offer CRAM-MD5 or SCRAM.
