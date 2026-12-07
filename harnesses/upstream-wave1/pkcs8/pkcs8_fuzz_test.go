// Package pkcs8wave1 fuzzes github.com/youmark/pkcs8 (Keyorix origin/main
// 87586ad0e pin, indirect via go.mongodb.org/mongo-driver/v2 v2.9.2).
//
// Reach: mongo-driver's options.(*ClientOptions).ApplyURI ->
// addClientCertFromBytes calls pkcs8.ParsePKCS8PrivateKey on a PEM block of
// type "ENCRYPTED PRIVATE KEY" read from the file named by the URI's
// tlsCertificateKeyFile, with tlsCertificateKeyFilePassword. Keyorix calls
// ApplyURI on dynamic-secret / rotation admin DSNs. The DER therefore comes
// from a server-local file whose PATH (not content) the DSN chooses.
//
// Oracles:
//
//	PARSE      ParsePKCS8PrivateKey(der, pwd) never panics (FuzzGuard runs it in a
//	           goroutine, so a panic fails the target)
//	ROUNDTRIP  a key that parses re-marshals (cheap PBKDF2) and parses back
//	           to the identical PKCS#8 encoding
//	all        FuzzGuard (hang) and bounded allocation
//
// KDF cost is taken from the DER by design (PBKDF2 iterations, scrypt N/r/p,
// no caps; observation O10, same shape as O1). kdfTooCostly pre-parses with
// the library's own ASN.1 shapes and skips inputs above a small cap so the
// fuzzer spends its time on the parser rather than on the KDF.
package pkcs8wave1

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"os"
	"testing"

	"github.com/youmark/pkcs8"

	"fuzzcorpus/fuzzguard"
)

func guarded(t *testing.T, label string, n int, fn func()) {
	t.Helper()
	fuzzguard.FuzzGuard(t.Fatalf, label, func() {
		fuzzguard.FuzzAssertBoundedAllocation(t.Errorf, label, n, 16<<20, 8<<10, fn)
	})
}

var (
	oidPBES2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidScrypt = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}
)

const (
	maxPBKDF2Iter  = 4096
	maxScryptBytes = 4 << 20 // 128 * N * r, plus 128 * r * p
)

// kdfTooCostly mirrors pkcs8.ParsePrivateKey's own decoding (same structs,
// same asn1.Unmarshal calls) far enough to read the KDF parameters.
// Anything it cannot decode is NOT skipped: the library will reject it too,
// and the fuzzer should see that path.
func kdfTooCostly(der []byte) bool {
	var info struct {
		EncryptionAlgorithm pkix.AlgorithmIdentifier
		EncryptedData       []byte
	}
	if _, err := asn1.Unmarshal(der, &info); err != nil || !info.EncryptionAlgorithm.Algorithm.Equal(oidPBES2) {
		return false
	}
	var p struct {
		KeyDerivationFunc pkix.AlgorithmIdentifier
		EncryptionScheme  pkix.AlgorithmIdentifier
	}
	if _, err := asn1.Unmarshal(info.EncryptionAlgorithm.Parameters.FullBytes, &p); err != nil {
		return false
	}
	switch kdf := p.KeyDerivationFunc; {
	case kdf.Algorithm.Equal(oidPBKDF2):
		var k struct {
			Salt           []byte
			IterationCount int
			PRF            pkix.AlgorithmIdentifier `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(kdf.Parameters.FullBytes, &k); err != nil {
			return false
		}
		return k.IterationCount > maxPBKDF2Iter
	case kdf.Algorithm.Equal(oidScrypt):
		var k struct {
			Salt                     []byte
			CostParameter            int
			BlockSize                int
			ParallelizationParameter int
		}
		if _, err := asn1.Unmarshal(kdf.Parameters.FullBytes, &k); err != nil {
			return false
		}
		n, r, pp := int64(k.CostParameter), int64(k.BlockSize), int64(k.ParallelizationParameter)
		if n <= 0 || r <= 0 || pp <= 0 {
			return false // scrypt.Key rejects these itself
		}
		if r > maxScryptBytes || n > maxScryptBytes || pp > maxScryptBytes {
			return true
		}
		return 128*n*r > maxScryptBytes || 128*r*pp > maxScryptBytes || n*r*pp > 1<<20
	}
	return false
}

// Skip accounting (WAVE1_REACH): 'K' = KDF over the cost cap (O10),
// 'W' = pkcs8-1 panic waived, 'P' = parsed and checked.
var reachFile *os.File

func init() {
	if p := os.Getenv("WAVE1_REACH"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			reachFile = f
		}
	}
}

func reach(b byte) {
	if reachFile != nil {
		_, _ = reachFile.Write([]byte{b})
	}
}

// roundTrip re-encrypts a parsed key with cheap options and parses it back.
// Returns "" or the name of the violated property.
func roundTrip(key interface{}, pwd []byte) string {
	want, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "" // a key type x509 cannot marshal: nothing to compare
	}
	opts := &pkcs8.Opts{
		Cipher:  pkcs8.AES128CBC,
		KDFOpts: pkcs8.PBKDF2Opts{SaltSize: 8, IterationCount: 2, HMACHash: 5 /* crypto.SHA256 */},
	}
	enc, err := pkcs8.MarshalPrivateKey(key, pwd, opts)
	if err != nil {
		return "ROUNDTRIP-MARSHAL"
	}
	back, err := pkcs8.ParsePKCS8PrivateKey(enc, pwd)
	if err != nil {
		return "ROUNDTRIP-PARSE"
	}
	got, err := x509.MarshalPKCS8PrivateKey(back)
	if err != nil || !bytes.Equal(got, want) {
		return "ROUNDTRIP-DIFF"
	}
	return ""
}

func FuzzPKCS8(f *testing.F) {
	for _, s := range seeds(f) {
		f.Add(s.der, s.pwd)
	}
	f.Fuzz(func(t *testing.T, der, pwd []byte) {
		if len(der) > 8192 || len(pwd) > 64 {
			return
		}
		if kdfTooCostly(der) {
			reach('K')
			return
		}
		var key interface{}
		var perr error
		var waived bool
		guarded(t, "pkcs8.Parse", len(der)+len(pwd), func() {
			key, perr, waived = parseWaivingKnown(der, pwd)
		})
		if waived {
			reach('W') // known finding pkcs8-1
			return
		}
		if perr != nil {
			return
		}
		reach('P')
		var v string
		guarded(t, "pkcs8.RoundTrip", len(der)+len(pwd), func() {
			v = roundTrip(key, pwd)
		})
		if v != "" {
			t.Fatalf("%s: der len %d, password len %d", v, len(der), len(pwd))
		}
	})
}
