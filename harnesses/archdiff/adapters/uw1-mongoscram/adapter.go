package adapter

import (
	"testing"

	"github.com/xdg-go/stringprep"
)

func init() {
	AdxRegister("saslprep", func(tb testing.TB) [][]byte {
		return [][]byte{[]byte("user"), []byte("I­X"), []byte("Ⅸ"), []byte("ا1"), []byte("á"), []byte("ﬁ"), []byte(" "), []byte(" x")}
	}, func(in []byte, d *AdxD) {
		if len(in) > 1024 {
			d.Str("skip", "size")
			return
		}
		out, err := stringprep.SASLprep.Prepare(string(in))
		d.Err("prep", err)
		if err == nil {
			d.Deep()
		}
		d.Str("out", out)
	})
	AdxRegister("scram-hostile", func(tb testing.TB) [][]byte {
		salt := []byte("0123456789abcdef")
		mk := func(s1m byte, nonce string, iters uint16, s1raw string, s2m byte, s2raw string, flags byte) []byte {
			return adxFrame([][]byte{{s1m}, []byte(nonce), salt, {byte(iters), byte(iters >> 8)}, []byte(s1raw), {s2m}, []byte(s2raw), {flags}})
		}
		return [][]byte{mk(0, "srvnonce", 0, "", 0, "", 0), mk(0, "srvnonce", 1, "", 1, "forged", 0), mk(0, "srvnonce", 2, "", 2, "other-error", 0),
			mk(2, "", 0, "r=abc,s=c2FsdA==,i=4096", 0, "", 0)}
	}, func(in []byte, d *AdxD) {
		fr := AdxFrames(in)
		for len(fr) < 8 {
			fr = append(fr, nil)
		}
		b0 := func(b []byte) uint8 {
			if len(b) > 0 {
				return b[0]
			}
			return 0
		}
		iters := uint16(0)
		if len(fr[3]) >= 2 {
			iters = uint16(fr[3][0]) | uint16(fr[3][1])<<8
		}
		p, ok := planFrom(b0(fr[0]), string(fr[1]), fr[2], iters, string(fr[4]), b0(fr[5]), string(fr[6]), b0(fr[7]))
		d.Bool("plan", ok)
		if !ok {
			return
		}
		d.Deep()
		authErr, proved, final, err := runAuthStages(p)
		d.Err("auth", authErr)
		d.Bool("proved", proved)
		d.Bool("final", final)
		d.Err("setup", err)
	})
	AdxFramed("scram-hostile")
}
