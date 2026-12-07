package adapter

import (
	"regexp"
	"testing"
)

var adxMsgID = regexp.MustCompile(`<[^<>\s]+@[^<>\s]*>`)

func init() {
	AdxRegister("gomail-smtp", func(tb testing.TB) [][]byte {
		mk := func(mode byte, ext uint16, script []byte) []byte {
			return adxFrame([][]byte{{mode}, {byte(ext), byte(ext >> 8)}, script})
		}
		return [][]byte{mk(byte(modeNoTLSAuth), 0b1000_1000_0001, nil), mk(byte(modeNoTLSNoAuth), 0b1000_0000, nil),
			mk(byte(modeTLSMandatory), 0b0010_0001, nil), mk(byte(modeTLSMandatory), 1, nil),
			mk(byte(modeNoTLSNoAuth), 0b1000_0000, []byte{0, 0, 0, 0, 0, 0, 7}),
			mk(byte(modeNoTLSNoAuth), 0b1000_0000, []byte{0, 0, 0, 0, 0, 0, 5, 2, 0, 3, 4, 2, 9})}
	}, func(in []byte, d *AdxD) {
		f := AdxFrames(in)
		for len(f) < 3 {
			f = append(f, nil)
		}
		if len(f[2]) > 2048 {
			d.Str("skip", "size")
			return
		}
		var mode int
		var ext uint16
		if len(f[0]) > 0 {
			mode = int(f[0][0]) % modeCount
		}
		if len(f[1]) >= 2 {
			ext = uint16(f[1][0]) | uint16(f[1][1])<<8
		}
		out, err := runSession(mode, ext, f[2])
		d.Err("setup", err)
		if err != nil {
			return
		}
		d.Deep()
		if out.sendErr != nil {
			d.Str("send", adxMsgID.ReplaceAllString(out.sendErr.Error(), "<MSGID>"))
		} else {
			d.Str("send", "")
		}
		d.Bool("sawAuth", out.st.sawAuth)
		d.Bool("sawMail", out.st.sawMail)
	})
	AdxFramed("gomail-smtp")
}
