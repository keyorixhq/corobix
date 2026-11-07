package adapter

import "testing"

func init() {
	AdxRegister("redis-resp3", func(tb testing.TB) [][]byte {
		var o [][]byte
		for i := range menu {
			o = append(o, adxFrame([][]byte{{byte(i)}, {1}, {3, 7, 1, 2, 3, 4, 5, 6, 7, 8}}),
				adxFrame([][]byte{{byte(i)}, {0}, {byte(i), 2, 3, 4, 5, 6, 7, 8, 9}}),
				adxFrame([][]byte{{byte(i)}, {0x11}, {0, 1, 2, 3, 4}}))
		}
		return o
	}, func(in []byte, d *AdxD) {
		f := AdxFrames(in)
		for len(f) < 3 {
			f = append(f, nil)
		}
		b0 := func(b []byte) uint8 {
			if len(b) > 0 {
				return b[0]
			}
			return 0
		}
		if len(f[2]) > 1024 {
			d.Str("skip", "size")
			return
		}
		res := runCase(b0(f[0]), b0(f[1]), f[2])
		d.Deep()
		d.Any("got", res.got)
		d.Err("op", res.opErr)
		d.Str("echo", res.echo)
		d.Err("echoErr", res.echoErr)
		d.Str("echo2", res.echo2)
		d.Err("echo2Err", res.echo2Err)
		d.Bool("honest", res.honest)
		d.Str("opName", res.opName)
	})
	AdxFramed("redis-resp3")
}
