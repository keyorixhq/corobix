package pkcs8wave1

import (
	"fmt"
	"go/ast"
	"go/parser"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"

	"github.com/youmark/pkcs8"
)

// KNOWN-FINDING SKIP: pkcs8-1 (pin a2c0da244d78 = default-branch head).
// ParsePrivateKey hands the DER's IV and ciphertext to cbcDecrypt without
// checking their lengths, so crypto/cipher panics: "input not full blocks"
// (CryptBlocks) or "IV length must equal block size" (NewCBCDecrypter).
// Exact-site waiver: only those two crypto/cipher messages, only with
// pkcs8.cbcDecrypt on the stack; anything else re-panics.
// Decryption state is per call, so recovering is safe.
// TestKnownFindingPKCS8_1Canary turns red when a fixed version is pinned.
func parseWaivingKnown(der, pwd []byte) (key interface{}, err error, waived bool) {
	defer func() {
		if r := recover(); r != nil {
			if !waiversOff() && isKnownCBCPanic(fmt.Sprint(r), string(debug.Stack())) {
				waived = true
				return
			}
			panic(r)
		}
	}()
	key, err = pkcs8.ParsePKCS8PrivateKey(der, pwd)
	return key, err, false
}

func isKnownCBCPanic(msg, stack string) bool {
	known := msg == "crypto/cipher: input not full blocks" ||
		msg == "cipher.NewCBCDecrypter: IV length must equal block size"
	return known && strings.Contains(stack, "youmark/pkcs8.cbcDecrypt")
}

func TestKnownCBCPanicNarrow(t *testing.T) {
	cbc := "github.com/youmark/pkcs8.cbcDecrypt(...)"
	for _, c := range []struct {
		msg, stack string
		want       bool
	}{
		{"crypto/cipher: input not full blocks", cbc, true},
		{"cipher.NewCBCDecrypter: IV length must equal block size", cbc, true},
		{"crypto/cipher: input not full blocks", "github.com/youmark/pkcs8.cbcEncrypt(...)", false},
		{"crypto/cipher: output smaller than input", cbc, false},
		{"runtime error: index out of range [3] with length 3", cbc, false},
		{"runtime error: invalid memory address or nil pointer dereference", cbc, false},
	} {
		if got := isKnownCBCPanic(c.msg, c.stack); got != c.want {
			t.Errorf("isKnownCBCPanic(%q, %q) = %v", c.msg, c.stack, got)
		}
	}
}

func knownInput(t *testing.T, ts string) (der, pwd []byte) {
	t.Helper()
	dir := os.Getenv("WAVE1_KNOWN_FINDINGS_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "crashers", "upstream-wave1", "youmark-pkcs8-20240726163527-a2c0da244d78")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "FuzzPKCS8", ts, "*"))
	if len(files) == 0 {
		t.Skipf("pkcs8 known input not present under %s (private crashers path)", dir)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n")[1:] {
		e, err := parser.ParseExpr(l)
		if err != nil {
			t.Fatal(err)
		}
		v, err := strconv.Unquote(e.(*ast.CallExpr).Args[0].(*ast.BasicLit).Value)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, []byte(v))
	}
	return out[0], out[1]
}

func TestKnownFindingPKCS8_1Canary(t *testing.T) {
	der, pwd := knownInput(t, "20261104T100000Z")
	if _, _, waived := parseWaivingKnown(der, pwd); !waived {
		t.Fatal("pkcs8-1 input is not covered by the waiver (or no longer panics in-process)")
	}
	dir := t.TempDir()
	df, pf := filepath.Join(dir, "der"), filepath.Join(dir, "pwd")
	_ = os.WriteFile(df, der, 0o600)
	_ = os.WriteFile(pf, pwd, 0o600)
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "WAVE1_PKCS8_CHILD=1", "WAVE1_PKCS8_DER="+df, "WAVE1_PKCS8_PWD="+pf)
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "crypto/cipher") || !strings.Contains(string(out), "pkcs8.cbcDecrypt") {
		t.Fatal("pkcs8-1 no longer reproduces on the pinned youmark/pkcs8. If a fixed version is pinned, delete the waiver and this canary.")
	}
}

func TestMain(m *testing.M) {
	if os.Getenv("WAVE1_PKCS8_CHILD") != "" {
		der, _ := os.ReadFile(os.Getenv("WAVE1_PKCS8_DER"))
		pwd, _ := os.ReadFile(os.Getenv("WAVE1_PKCS8_PWD"))
		_, _ = pkcs8.ParsePKCS8PrivateKey(der, pwd)
		os.Exit(0)
	}
	os.Exit(m.Run())
}
