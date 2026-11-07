package adapter

import (
	"bytes"
	"testing"
)

func adxKey(i int) []byte { return bytes.Repeat([]byte{byte(0x11 * (i + 1))}, 32) }

func init() {
	AdxRegister("aead-decrypt", func(tb testing.TB) [][]byte {
		var o [][]byte
		for i, pt := range [][]byte{nil, []byte("secret"), bytes.Repeat([]byte("0123456789abcdef"), 70)} {
			es, err := NewEncryptionService(adxKey(i))
			if err != nil {
				tb.Fatal(err)
			}
			ed, err := es.EncryptWithAAD(pt, "v1", []byte("aad"))
			if err != nil {
				tb.Fatal(err)
			}
			ser, err := SerializeEncryptedData(ed)
			if err != nil {
				tb.Fatal(err)
			}
			o = append(o, adxFrame([][]byte{adxKey(i), ser, []byte("aad")}))
		}
		return o
	}, func(in []byte, d *AdxD) {
		fr := AdxFrames(in)
		for len(fr) < 3 {
			fr = append(fr, nil)
		}
		if len(fr[1]) > 32768 {
			d.Str("skip", "size")
			return
		}
		key := fr[0]
		if len(key) != 32 {
			key = adxKey(0)
		}
		es, err := NewEncryptionService(key)
		d.Err("new", err)
		if err != nil {
			return
		}
		ed, err := DeserializeEncryptedData(fr[1])
		d.Err("deser", err)
		if err != nil || ed == nil {
			return
		}
		d.Deep()
		pt, err := es.DecryptWithAAD(ed, fr[2])
		d.Err("dec-aad", err)
		d.Bytes("pt-aad", pt)
		pt2, err := es.Decrypt(ed)
		d.Err("dec", err)
		d.Bytes("pt", pt2)
		fp, err := es.Fingerprint()
		d.Err("fp", err)
		d.Str("fp", fp)
	})
	AdxFramed("aead-decrypt")
}
