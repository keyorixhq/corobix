// Package groupdwave1 fuzzes two DashDiag group-D dependencies (DashDiag
// origin/main 590a11b8 pins), both of which parse LOCAL input:
//
//	github.com/subosito/gotenv          v1.6.0  dotenv parser; dsd reaches it via
//	                                            internal/config -> spf13/viper -> dotenv codec
//	                                            (only for .env-format config files)
//	github.com/xo/terminfo  v0.0.0-20220910002029-abceb7e1c41e
//	                                            binary terminfo decoder; dsd reaches
//	                                            terminfo.Load($TERM) -> Decode -> ExtBoolCapsShort
//	                                            via lipgloss -> cellbuf -> colorprofile
//
// The terminfo parameter interpreter (Printf: %p1%d-style programs in string
// capabilities) is NOT on DashDiag's path (colorprofile only reads extended
// booleans); findings there are upstream findings.
//
// Oracles:
//
//	gotenv   STRICT-SUPERSET  StrictParse ok  =>  Parse returns the same Env
//	         ROUNDTRIP        Unmarshal ok  =>  Unmarshal(Marshal(env)) ok and == env
//	terminfo DECODE           Decode, then every accessor, never panics; determinism
//	         PRINTF           Printf of every decoded string capability with small
//	                          integer arguments never panics or hangs
//	all      FuzzGuard (hang) and bounded allocation (terminfo's header declares
//	         section sizes and counts: the classic declared-size allocation shape)
package groupdwave1

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/subosito/gotenv"
	"github.com/xo/terminfo"

	"fuzzcorpus/fuzzguard"
)

func guarded(t *testing.T, label string, n int, fn func()) {
	t.Helper()
	fuzzguard.FuzzGuard(t.Fatalf, label, func() {
		fuzzguard.FuzzAssertBoundedAllocation(t.Errorf, label, n, 16<<20, 8<<10, fn)
	})
}

func FuzzGotenv(f *testing.F) {
	for _, s := range []string{
		"A=1\nB=two\n",
		"export A=\"quoted\\nvalue\"\n",
		"# comment\nA=1 # trailing\n",
		"A=${B}\nB=${A}\n",
		"A=\"multi\nline\"\n",
		"A: yaml-ish\n",
		"=novalue\nA\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			return
		}
		var (
			strict, loose, again gotenv.Env
			serr, rerr           error
			marshalled           string
		)
		guarded(t, "gotenv", len(s), func() {
			strict, serr = gotenv.StrictParse(strings.NewReader(s))
			loose = gotenv.Parse(strings.NewReader(s))
			if serr == nil {
				marshalled, _ = gotenv.Marshal(strict)
				again, rerr = gotenv.Unmarshal(marshalled)
			}
		})
		if serr != nil {
			return
		}
		if !reflect.DeepEqual(strict, loose) {
			t.Fatalf("STRICT-SUPERSET: StrictParse succeeded but Parse returned a different Env (%d vs %d keys)", len(strict), len(loose))
		}
		if os.Getenv("WAVE1_GOTENV_ROUNDTRIP") != "1" {
			// ROUNDTRIP is PARKED (time-box decision 2026-11-04): after
			// gotenv-1 ($ expansion, possible low security angle), gotenv-2
			// (escape mismatch) and gotenv-3 (numeric normalisation), new
			// lossy classes kept appearing within seconds, all from the same
			// fact: Marshal is not the inverse of the parser. Canaries for all
			// three still run. Re-enable with WAVE1_GOTENV_ROUNDTRIP=1.
			gotenvReach('P')
			return
		}
		if !waiversOff() && envHasDollar(strict) {
			gotenvReach('D') // ROUNDTRIP waived: known finding gotenv-1
			return
		}
		if !waiversOff() && envHasUnquotableRune(strict) {
			gotenvReach('Q') // ROUNDTRIP waived: known finding gotenv-2
			return
		}
		gotenvReach('R')
		if rerr != nil {
			t.Fatalf("ROUNDTRIP: Unmarshal rejects gotenv's own Marshal output: %v", rerr)
		}
		if !reflect.DeepEqual(normEnv(strict), normEnv(again)) {
			t.Fatalf("ROUNDTRIP: Unmarshal(Marshal(env)) != env (%d vs %d keys)", len(strict), len(again))
		}
	})
}

// KNOWN-FINDING SKIP: gotenv-1 (subosito/gotenv v1.6.0; still present on
// default branch d24eb16e). Marshal/Write emit double-quoted values without
// escaping '$', and the parser expands $NAME / ${NAME} in double-quoted
// values on load, so a value containing such a reference does not survive
// Unmarshal(Marshal(env)). A known, separately recorded finding (defect with
// a possible low security angle). ONLY the ROUNDTRIP oracle is waived, and
// only when some parsed value contains '$'; STRICT-SUPERSET and the guards
// still run on every input. TestKnownFindingGotenv1Canary turns red when a
// fixed version is pinned: then delete this waiver and the canary.
func envHasDollar(e gotenv.Env) bool {
	for _, v := range e {
		if strings.ContainsRune(v, '$') {
			return true
		}
	}
	return false
}

// gotenv-1 canary input: the hand-written seed that first exposed the
// finding, kept inline at the user's explicit instruction (2026-11-04).
const gotenv1CanaryInput = "A='single $NOEXP'\nB=\"double ${A}\"\n"

// TestKnownFindingGotenv1Canary: on the PINNED gotenv the recorded input must
// still fail the round trip, and must be covered by the waiver.
func TestKnownFindingGotenv1Canary(t *testing.T) {
	env, err := gotenv.StrictParse(strings.NewReader(gotenv1CanaryInput))
	if err != nil {
		t.Fatal(err)
	}
	if !envHasDollar(env) {
		t.Fatal("gotenv-1 canary input is not covered by the envHasDollar waiver")
	}
	m, _ := gotenv.Marshal(env)
	back, err := gotenv.Unmarshal(m)
	if err == nil && reflect.DeepEqual(normEnv(env), normEnv(back)) {
		t.Fatal("gotenv-1 no longer reproduces on the pinned gotenv. If a fixed version is pinned, delete the gotenv-1 ROUNDTRIP waiver and this canary.")
	}
}

// KNOWN-FINDING SKIP: gotenv-2 (same pin). Marshal uses Go %q, which writes
// tab, C0 controls, DEL, non-printable Unicode and invalid UTF-8 as escape
// sequences (\t, \x01, ​, ...) that gotenv's parser does not decode, so
// such values change on reload; and a backslash in some positions (e.g.
// trailing) becomes "\\" whose unescape swallows the closing quote, so
// Unmarshal rejects Marshal's own output ("missing quotes"). Same root cause:
// Marshal's escaping and the parser's unescaping do not match. Data-integrity
// defect, no security angle; a known, separately recorded finding. ONLY
// ROUNDTRIP is waived, and only when a value has invalid UTF-8, a backslash,
// or a non-printable rune other than '\n' / '\r' (both round-trip
// correctly). Independent of the gotenv-1 waiver.
func envHasUnquotableRune(e gotenv.Env) bool {
	for _, v := range e {
		if !utf8.ValidString(v) || strings.ContainsRune(v, '\\') {
			return true
		}
		for _, r := range v {
			if r != '\n' && r != '\r' && !strconv.IsPrint(r) {
				return true
			}
		}
	}
	return false
}

// TestKnownFindingGotenv2Canary: a value containing a tab must still fail
// the round trip on the pinned gotenv, and be covered by gotenv-2's waiver
// (not gotenv-1's).
func TestKnownFindingGotenv2Canary(t *testing.T) {
	env := gotenv.Env{"K": "a\tb"}
	if envHasDollar(env) || !envHasUnquotableRune(env) {
		t.Fatal("gotenv-2 canary input not covered by (only) the gotenv-2 waiver")
	}
	m, _ := gotenv.Marshal(env)
	back, err := gotenv.Unmarshal(m)
	if err == nil && reflect.DeepEqual(normEnv(env), normEnv(back)) {
		t.Fatal("gotenv-2 no longer reproduces on the pinned gotenv. If fixed, delete the gotenv-2 waiver and this canary.")
	}
}

// TestKnownFindingGotenv3Canary: gotenv-3, Marshal writes any value that
// strconv.Atoi accepts with %d, so leading zeros (and a '+' sign) are lost.
// Green while the pinned gotenv still normalises; red when fixed.
func TestKnownFindingGotenv3Canary(t *testing.T) {
	env := gotenv.Env{"ZIP": "007"}
	m, _ := gotenv.Marshal(env)
	back, err := gotenv.Unmarshal(m)
	if err == nil && back["ZIP"] == "007" {
		t.Fatal("gotenv-3 no longer reproduces on the pinned gotenv (leading zeros preserved). If fixed, delete this canary.")
	}
}

// TestEnvHasUnquotableRuneNarrow: values that round-trip correctly
// (newline, CR, quotes, printable non-ASCII) are not waived.
func TestEnvHasUnquotableRuneNarrow(t *testing.T) {
	for _, e := range []gotenv.Env{{"A": "a\nb"}, {"A": "a\rb"}, {"A": `q"'b`}, {"A": "aéb"}, {"A": "plain"}} {
		if envHasUnquotableRune(e) {
			t.Errorf("gotenv-2 waiver over-broad on %q", e["A"])
		}
	}
}

// TestEnvHasDollarNarrow: envs without '$' in any value are not waived.
func TestEnvHasDollarNarrow(t *testing.T) {
	for _, e := range []gotenv.Env{{}, {"A": "1"}, {"A": "x y", "B": "quoted\nnewline"}} {
		if envHasDollar(e) {
			t.Errorf("gotenv-1 waiver over-broad on %v", e)
		}
	}
}

// Skip accounting, off by default: with WAVE1_REACH=<file> each FuzzGotenv
// execution that reaches the round trip appends 'D' (waived, gotenv-1) or
// 'R' (checked).
var reachFile *os.File

func init() {
	if p := os.Getenv("WAVE1_REACH"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			reachFile = f
		}
	}
}

func gotenvReach(b byte) {
	if reachFile != nil {
		_, _ = reachFile.Write([]byte{b})
	}
}

// normEnv treats a nil and an empty Env alike.
func normEnv(e gotenv.Env) map[string]string {
	if len(e) == 0 {
		return map[string]string{}
	}
	return e
}

// terminfoSeeds reads a few real compiled entries from the system database
// at runtime (nothing binary is committed). Missing files are skipped.
func terminfoSeeds() [][]byte {
	var out [][]byte
	for _, rel := range []string{"78/xterm-256color", "76/vt100", "73/screen", "74/tmux-256color", "64/dumb", "x/xterm-256color", "v/vt100"} {
		for _, root := range []string{"/usr/share/terminfo", "/lib/terminfo", "/etc/terminfo"} {
			if b, err := os.ReadFile(filepath.Join(root, rel)); err == nil {
				out = append(out, b)
				break
			}
		}
	}
	// minimal legacy header (magic 0432) with empty sections, so the target
	// always has at least one structurally valid seed
	out = append(out, []byte{0x1a, 0x01, 0x02, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 'x', 0})
	return out
}

func FuzzTerminfoDecode(f *testing.F) {
	for _, s := range terminfoSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, buf []byte) {
		if len(buf) > 8192 {
			return
		}
		var ti, ti2 *terminfo.Terminfo
		var err, err2 error
		var waived byte
		guarded(t, "terminfo.Decode+accessors", len(buf), func() {
			ti, err, waived = decodeWaivingKnown(buf)
			if waived != 0 {
				return
			}
			ti2, err2 = terminfo.Decode(buf)
			if err == nil {
				// DashDiag's call (colorprofile) plus every other accessor
				_ = ti.ExtBoolCapsShort()
				_ = ti.BoolCaps()
				_ = ti.BoolCapsShort()
				_ = ti.ExtBoolCaps()
				_ = ti.NumCaps()
				_ = ti.NumCapsShort()
				_ = ti.ExtNumCaps()
				_ = ti.ExtNumCapsShort()
				_ = ti.StringCaps()
				_ = ti.StringCapsShort()
				_ = ti.ExtStringCaps()
				_ = ti.ExtStringCapsShort()
			}
		})
		if waived != 0 {
			terminfoReach(waived) // 'A' terminfo-1, 'N' terminfo-3
			return
		}
		if (err == nil) != (err2 == nil) || (err == nil && !reflect.DeepEqual(ti, ti2)) {
			t.Fatalf("DECODE: nondeterministic result for the same buffer")
		}
		if err != nil {
			return
		}
		guarded(t, "terminfo.Printf", len(buf), func() {
			for i, s := range ti.Strings {
				if !waiversOff() && dsVarOutOfRange(s) {
					terminfoReach('V') // known finding terminfo-2 (stale pin)
					continue
				}
				_ = ti.Printf(i, 1, 2, 3)
				_ = ti.Printf(i)
				_ = ti.Printf(i, -1, 0, 1<<20, "s")
			}
			if waiversOff() || !dsVarOutOfRange(ti.Strings[terminfo.SetAForeground]) && !dsVarOutOfRange(ti.Strings[terminfo.SetABackground]) &&
				!dsVarOutOfRange(ti.Strings[terminfo.ExitAttributeMode]) {
				_ = ti.Colorf(1, 2, "x")
			}
			if waiversOff() || !dsVarOutOfRange(ti.Strings[terminfo.CursorAddress]) {
				_ = ti.Goto(3, 4)
			}
		})
	})
}

// FuzzTerminfoPrintf drives the parameter interpreter directly with
// arbitrary capability programs (the decoder caps string length, this does
// not depend on it). Upstream-only: not on DashDiag's path.
func FuzzTerminfoPrintf(f *testing.F) {
	for _, s := range []string{"\x1b[%i%p1%d;%p2%dH", "%p1%{8}%<%t3%p1%d%e%p1%{16}%<%t9%p1%{8}%-%d%e38;5;%p1%d%;", "%?%p1%t;%p1%d%;", "%p9%p8%p7%c%s%x", "%{1}%{0}%/", "%'a'%'b'%=", "%gA%PA%p1%Pa%ga%d"} {
		f.Add([]byte(s), int16(1), int16(2))
	}
	f.Fuzz(func(t *testing.T, prog []byte, a, b int16) {
		if len(prog) > 1024 {
			return
		}
		if !waiversOff() && dsVarOutOfRange(prog) {
			terminfoReach('V') // known finding terminfo-2 (stale pin)
			return
		}
		if !waiversOff() && hugeWidthDirective(prog) {
			terminfoReach('W') // known finding terminfo-4 (width amplification)
			return
		}
		guarded(t, "terminfo.Printf(program)", len(prog), func() {
			_ = terminfo.Printf(prog, int(a), int(b), "str")
			_ = terminfo.Printf(prog)
		})
	})
}
