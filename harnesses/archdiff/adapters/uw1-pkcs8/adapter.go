package adapter

import (
	"crypto/x509"
	"fmt"
	"testing"
)

func init() {
	AdxRegister("pkcs8", func(tb testing.TB) [][]byte {
		var out [][]byte
		for _, s := range seeds(tb) {
			out = append(out, adxFrame([][]byte{s.der, s.pwd}))
		}
		return out
	}, func(in []byte, d *AdxD) {
		fr := AdxFrames(in)
		for len(fr) < 2 {
			fr = append(fr, nil)
		}
		der, pwd := fr[0], fr[1]
		if len(der) > 8192 || len(pwd) > 64 {
			d.Str("skip", "size")
			return
		}
		if kdfTooCostly(der) {
			d.Str("skip", "kdf")
			return
		}
		key, perr, waived := parseWaivingKnown(der, pwd)
		d.Bool("waived", waived)
		d.Err("parse", perr)
		if perr == nil {
			d.Deep()
		}
		if perr == nil && !waived {
			d.Str("type", fmt.Sprintf("%T", key))
			mk, e := x509.MarshalPKCS8PrivateKey(key)
			d.Err("marshal", e)
			d.Bytes("der", mk)
		}
	})
	AdxFramed("pkcs8")
}
