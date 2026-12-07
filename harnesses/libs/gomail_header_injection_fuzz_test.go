// go-mail (github.com/wneessen/go-mail, pinned to keyorix's go.mod at v0.8.1)
// composes OUTBOUND email — it is not a parser of untrusted inbound bytes like
// the other targets in fuzz_test.go. The untrusted-input angle here is
// different: keyorix embeds USER-SUPPLIED STRINGS (a display name, a
// notification title/body, a recipient address chosen from user data) into
// RFC 5322 headers and MIME bodies via this library. The vulnerability class
// under test is classic email/SMTP header injection (the email analogue of
// HTTP response splitting): can an attacker-controlled string carrying a CRLF
// sequence smuggle a fake additional header (Bcc, a second body, etc.) past
// go-mail's own header assembly and into the raw serialized message that
// actually gets handed to the SMTP relay?
//
// Real keyorix call sites exercised here (see also gomailmanual/main.go for
// the manual, non-fuzz investigation that established the baseline result):
//   - internal/delivery/smtp.go:144 msg.To(req.RecipientEmail)
//   - internal/delivery/smtp.go:148 msg.Subject(subjectFor(req))  (req.InstallName)
//   - internal/delivery/smtp.go:149-150 msg.SetBodyString/AddAlternativeString
//     (renderBody: req.DisplayName, req.AssignmentSummary, req.Message, req.Link)
//   - internal/notifychan/email.go:122 msg.To(ev.Email)
//   - internal/notifychan/email.go:125 msg.Subject(subject)  (ev.Title)
//   - internal/notifychan/email.go:126 msg.SetBodyString(body) (ev.Message, ev.Link)
//
// Manual investigation (gomailmanual/main.go) already established: Subject()
// routes every value through Msg.encodeString -> mime.WordEncoder.Encode,
// which RFC-2047-encodes the ENTIRE value the instant it contains any byte
// outside %x20-%x7E (this includes CR 0x0D and LF 0x0A) -- so a literal CRLF
// can never survive into a raw Subject header line. To()/AddrHeader routes
// through net/mail.ParseAddress, which rejects a CR/LF/NUL anywhere in the
// address outright. Body content (SetBodyString/AddAlternativeString) is
// written after the header/body blank line entirely, so no body content can
// ever surface as a NEW top-level header regardless of its own CRLF content.
//
// This fuzz target turns that same claim into a self-checking invariant so it
// keeps holding under CI/regression as go-mail (or keyorix's usage of it)
// changes, rather than resting solely on the one-shot manual investigation.
package libsfuzz

import (
	"bytes"
	"strings"
	"testing"

	mail "github.com/wneessen/go-mail"
)

// gmInjectionMarker is the header NAME the fuzz target tries to smuggle in.
// Kept distinct from any real header go-mail itself sets (Date, Subject,
// From, To, MIME-Version, Message-ID, User-Agent, X-Mailer, Content-Type).
const gmInjectionMarker = "X-Injected-Marker"

// gmTerminator enumerates the line-ending forms a real attacker could try;
// RFC 5322 mandates CRLF but many parsers/libraries historically also
// mis-handle a bare LF or bare CR.
func gmTerminator(sel uint8) string {
	switch sel % 3 {
	case 0:
		return "\r\n"
	case 1:
		return "\n"
	default:
		return "\r"
	}
}

// gmPayload builds the attacker-controlled string: fuzzer-chosen prefix and
// suffix context, surrounding a CRLF/LF/CR-delimited fake header line, with
// an optional obfuscation layer (a folding-whitespace-mimicking blank
// continuation, meant to probe whether go-mail's own unfolding/decoding path
// could be tricked into treating the injected sequence as legitimate framing
// rather than opaque header VALUE content).
func gmPayload(prefix, suffix string, termSel uint8, obfuscate bool) string {
	// Cap attacker-controlled context length -- this is a header/body content
	// fuzzer, not an OOM fuzzer; go-mail's own long-string folding behavior is
	// covered by the manual investigation's dedicated 10KB case.
	if len(prefix) > 256 {
		prefix = prefix[:256]
	}
	if len(suffix) > 256 {
		suffix = suffix[:256]
	}
	term := gmTerminator(termSel)
	fake := term + gmInjectionMarker + ": injected" + term + "Bcc: attacker@evil.example"
	if obfuscate {
		// A blank folding-whitespace continuation line before the fake header --
		// legitimate RFC 5322 folding is CRLF followed by SP/TAB, which is
		// supposed to mean "still the same header's value," not "new header."
		fake = term + " " + fake
	}
	return prefix + fake + suffix
}

// gmTopLevelInjectedHeaders returns any UNFOLDED logical header line, from the
// rendered message's top-level header block only (before the first blank
// line), whose header NAME is gmInjectionMarker -- i.e. a genuinely separate
// injected header, as opposed to the marker text merely appearing readable
// inside the VALUE of a legitimate folded/RFC2047-encoded header (Subject's
// own continuation lines start with whitespace and belong to Subject, not a
// new header -- an earlier, naive substring-only version of this check
// produced false positives on exactly that shape during the manual
// investigation; this is the corrected version).
func gmTopLevelInjectedHeaders(raw []byte) []string {
	s := string(raw)
	idx := strings.Index(s, "\r\n\r\n")
	headerSection := s
	if idx >= 0 {
		headerSection = s[:idx]
	}
	lines := strings.Split(headerSection, "\r\n")
	var logical []string
	for _, line := range lines {
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') && len(logical) > 0 {
			logical[len(logical)-1] += " " + strings.TrimSpace(line)
			continue
		}
		logical = append(logical, line)
	}
	var hits []string
	for _, line := range logical {
		if strings.HasPrefix(line, gmInjectionMarker+":") {
			hits = append(hits, line)
		}
	}
	return hits
}

// gmField selects which real keyorix call site's untrusted-data field the
// payload is injected into, covering every injection point identified in
// internal/delivery/smtp.go and internal/notifychan/email.go.
type gmField uint8

const (
	gmFieldSubject gmField = iota // smtp.go subjectFor / notifychan renderEmail subject
	gmFieldTo                     // smtp.go/email.go msg.To(...)
	gmFieldBodyDisplayName
	gmFieldBodyAssignmentSummary
	gmFieldBodyMessage
	gmFieldBodyLink
	gmFieldCount
)

// FuzzGoMailHeaderInjection is the structured, self-checking header-injection
// invariant: for every untrusted-data field keyorix feeds to go-mail, a
// fuzzer-chosen CRLF/LF/CR-delimited fake header must NEVER surface as a
// genuinely separate top-level header in the rendered RFC 5322 message. A
// violation (Fatalf) is a demonstrated header-injection bug in go-mail's
// header/address assembly, reachable from real keyorix input.
func FuzzGoMailHeaderInjection(f *testing.F) {
	f.Add("Set up your Keyorix access", "", uint8(0), false, uint8(gmFieldSubject))
	f.Add("victim@example.com", "", uint8(0), false, uint8(gmFieldTo))
	f.Add("Alice", "", uint8(0), false, uint8(gmFieldBodyDisplayName))
	f.Add("Owner", "", uint8(1), true, uint8(gmFieldBodyAssignmentSummary))
	f.Add("hello", "", uint8(2), false, uint8(gmFieldBodyMessage))
	f.Add("https://example.com/setup/abc", "", uint8(0), true, uint8(gmFieldBodyLink))
	f.Add("", "", uint8(0), false, uint8(gmFieldSubject))
	f.Add("Sujet accentué日本語", "trailer", uint8(0), true, uint8(gmFieldSubject))

	f.Fuzz(func(t *testing.T, prefix, suffix string, termSel uint8, obfuscate bool, fieldSel uint8) {
		field := gmField(fieldSel % uint8(gmFieldCount))
		payload := gmPayload(prefix, suffix, termSel, obfuscate)

		msg := mail.NewMsg()

		// From is always the operator-configured address, never attacker data,
		// matching both real call sites (cfg.From). Keep it fixed and valid so a
		// From() error never masks the field under test.
		if err := msg.From("noreply@keyorix.example"); err != nil {
			t.Fatalf("fixed valid From address rejected: %v", err)
		}

		recipient := "victim@example.com"
		if field == gmFieldTo {
			recipient = payload
		}
		toErr := msg.To(recipient)

		subject := "Set up your Keyorix access"
		if field == gmFieldSubject {
			subject = payload
		}
		msg.Subject(subject)

		displayName := "Alice"
		if field == gmFieldBodyDisplayName {
			displayName = payload
		}
		assignmentSummary := ""
		if field == gmFieldBodyAssignmentSummary {
			assignmentSummary = payload
		}
		message := ""
		if field == gmFieldBodyMessage {
			message = payload
		}
		link := "https://example.com/setup/abc"
		if field == gmFieldBodyLink {
			link = payload
		}

		var body strings.Builder
		body.WriteString("Hi " + displayName + ",\n\n")
		body.WriteString("You've been given access to Keyorix.\n\n")
		if assignmentSummary != "" {
			body.WriteString("Your access: " + assignmentSummary + "\n\n")
		}
		if message != "" {
			body.WriteString("Note from the sender:\n" + message + "\n\n")
		}
		body.WriteString("To set your password and finish setup, open this single-use link:\n")
		body.WriteString(link + "\n\n")
		msg.SetBodyString(mail.TypeTextPlain, body.String())

		if toErr != nil {
			// A rejected recipient address means go-mail refused to build the
			// message at all for this field -- the injection point is closed by
			// construction (no message is ever produced to check). This is the
			// documented, expected outcome for gmFieldTo payloads containing
			// CR/LF/NUL, confirmed by the manual investigation.
			return
		}

		var buf bytes.Buffer
		if _, err := msg.WriteTo(&buf); err != nil {
			// WriteTo itself failing is not the invariant under test here.
			return
		}

		hits := gmTopLevelInjectedHeaders(buf.Bytes())
		if len(hits) > 0 {
			t.Fatalf("HEADER INJECTION: field=%d payload=%q produced a genuine top-level %q header: %v\nfull raw message:\n%s",
				field, payload, gmInjectionMarker, hits, buf.String())
		}
	})
}

// TestGoMailHeaderInjectionDetectorMutationKill validates
// gmTopLevelInjectedHeaders itself against both a known-true and a
// known-false case, so a green FuzzGoMailHeaderInjection run means "no
// injection occurred," not "the detector never fires." Per this repo's
// standing rule (a check validated only against the failure its author
// imagined is not validated): the false case below reproduces an actual bug
// found while building this target -- a first version of the detector
// flagged any header-section line CONTAINING the marker substring, which
// produced false positives on Subject's own RFC2047-encoded continuation
// lines (marker text is readable inside a Q-encoded value even though it is
// not a separate header). The true case reproduces go-mail's own documented
// unsafe escape hatch, SetGenHeaderPreformatted, which explicitly skips
// encoding and is confirmed (gomailmanual/main.go) to genuinely inject a
// top-level header when fed a raw CRLF value -- keyorix itself never calls
// this method; it exists solely to prove the detector can fire true.
func TestGoMailHeaderInjectionDetectorMutationKill(t *testing.T) {
	t.Run("true positive: SetGenHeaderPreformatted raw CRLF actually injects a header", func(t *testing.T) {
		msg := mail.NewMsg()
		if err := msg.From("noreply@keyorix.example"); err != nil {
			t.Fatalf("From: %v", err)
		}
		if err := msg.To("victim@example.com"); err != nil {
			t.Fatalf("To: %v", err)
		}
		msg.SetGenHeaderPreformatted(mail.HeaderSubject,
			"Set up your Keyorix access\r\n"+gmInjectionMarker+": injected\r\nBcc: attacker@evil.example")
		msg.SetBodyString(mail.TypeTextPlain, "plain body\n")

		var buf bytes.Buffer
		if _, err := msg.WriteTo(&buf); err != nil {
			t.Fatalf("WriteTo: %v", err)
		}
		hits := gmTopLevelInjectedHeaders(buf.Bytes())
		if len(hits) == 0 {
			t.Fatalf("detector failed to catch a genuine injection via SetGenHeaderPreformatted; raw:\n%s", buf.String())
		}
	})

	t.Run("false positive regression: marker text inside an RFC2047-encoded Subject continuation line is not a real header", func(t *testing.T) {
		msg := mail.NewMsg()
		if err := msg.From("noreply@keyorix.example"); err != nil {
			t.Fatalf("From: %v", err)
		}
		if err := msg.To("victim@example.com"); err != nil {
			t.Fatalf("To: %v", err)
		}
		// Subject() goes through the normal, safe encodeString path -- this is
		// the exact payload shape the manual investigation ran and which an
		// earlier, naive version of this detector wrongly flagged.
		msg.Subject("Set up your Keyorix access\r\n" + gmInjectionMarker + ": injected\r\nBcc: attacker@evil.example")
		msg.SetBodyString(mail.TypeTextPlain, "plain body\n")

		var buf bytes.Buffer
		if _, err := msg.WriteTo(&buf); err != nil {
			t.Fatalf("WriteTo: %v", err)
		}
		if !bytes.Contains(buf.Bytes(), []byte(gmInjectionMarker)) {
			t.Fatalf("test premise broken: marker text should still be present (RFC2047-encoded) in output:\n%s", buf.String())
		}
		hits := gmTopLevelInjectedHeaders(buf.Bytes())
		if len(hits) != 0 {
			t.Fatalf("detector false-positived on an RFC2047-encoded Subject continuation line: %v\nraw:\n%s", hits, buf.String())
		}
	})
}
