package adapter

import (
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

func init() {
	AdxRegister("cbor-any", func(tb testing.TB) [][]byte { return seeds() }, func(in []byte, d *AdxD) {
		if len(in) > 8192 {
			d.Str("skip", "size")
			return
		}
		var v any
		err := webauthncbor.Unmarshal(in, &v)
		d.Err("unmarshal", err)
		if err == nil {
			d.Deep()
			d.Any("v", v)
			b, e := webauthncbor.Marshal(v)
			d.Err("marshal", e)
			d.Bytes("canon", b)
		}
		var w any
		n, e2 := webauthncbor.UnmarshalFirst(in, &w)
		d.Err("first", e2)
		d.Int("n", int64(n))
		d.Any("w", w)
	})
}
