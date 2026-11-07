package adapter

import "testing"

func init() {
	AdxRegister("uritemplate", func(tb testing.TB) [][]byte {
		var o [][]byte
		for _, t := range []string{"/users/{id}", "{+path}/here{?x,y}", "{/list*}", "{#frag}", "x{.a,b}{;p*}", "{var:3}", "{?q,lang}", "{&a}"} {
			o = append(o, adxFrame([][]byte{[]byte(t), []byte("val"), []byte("/users/val")}))
		}
		return o
	}, func(in []byte, d *AdxD) {
		fr := AdxFrames(in)
		for len(fr) < 3 {
			fr = append(fr, nil)
		}
		if len(fr[0]) > 200 || len(fr[1]) > 200 || len(fr[2]) > 200 {
			d.Str("skip", "size")
			return
		}
		o, ok := run(string(fr[0]), string(fr[1]), string(fr[2]))
		d.Bool("ok", ok)
		if ok {
			d.Deep()
		}
		d.Any("o", o)
	})
	AdxFramed("uritemplate")
}
