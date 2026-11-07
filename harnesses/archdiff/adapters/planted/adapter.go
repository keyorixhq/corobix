package adapter

// Injected into harnesses/archdiff/planted (package clause rewritten by the driver).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"math"
	"math/bits"
	"testing"
)

func f3(in []byte) (a, b, c float64) {
	var buf [24]byte
	copy(buf[:], in)
	return math.Float64frombits(binary.LittleEndian.Uint64(buf[0:])),
		math.Float64frombits(binary.LittleEndian.Uint64(buf[8:])),
		math.Float64frombits(binary.LittleEndian.Uint64(buf[16:]))
}

func enc3(a, b, c float64) []byte {
	out := make([]byte, 24)
	binary.LittleEndian.PutUint64(out[0:], math.Float64bits(a))
	binary.LittleEndian.PutUint64(out[8:], math.Float64bits(b))
	binary.LittleEndian.PutUint64(out[16:], math.Float64bits(c))
	return out
}

func fseeds(_ testing.TB) [][]byte {
	return [][]byte{
		enc3(1+math.Ldexp(1, -30), 1+math.Ldexp(1, -30), -(1 + math.Ldexp(1, -29))),
		enc3(0.1, 0.2, 0.3),
		enc3(1.5, 2.5, 3.5),
		enc3(3, 7, 1),
		enc3(1e308, 10, -1e308),
		enc3(math.Pi, math.E, -8.5),
		enc3(1.0000001, 1.0000002, -1.0000003),
	}
}

func bseeds(_ testing.TB) [][]byte {
	var out [][]byte
	for _, s := range []string{"", "a", "abcde", "hello world", "12345678", "0123456789abc", "the quick brown fox", "\x00\x01\x02\x03\x04", "aaaaaaaaaaaaa", "zz9plural z alpha"} {
		out = append(out, []byte(s))
	}
	return out
}

func jseeds(_ testing.TB) [][]byte {
	var out [][]byte
	for _, s := range []string{`{"a":1,"b":[1,2,3],"c":{"d":null}}`, `[1.5,2e10,-0.0,"x"]`, `{"z":1,"y":2,"x":3}`, `"str"`, `{"k":1e400}`} {
		out = append(out, []byte(s))
	}
	return out
}

func init() {
	// planted defects
	AdxRegister("p1-fma", fseeds, func(in []byte, d *AdxD) {
		a, b, c := f3(in)
		d.F64("r", FMA(a, b, c))
	})
	AdxRegister("p2-maporder", bseeds, func(in []byte, d *AdxD) {
		s, f := MapOrder(in)
		d.Str("join", s)
		d.F64("sum", f)
	})
	AdxRegister("p3-race", bseeds, func(in []byte, d *AdxD) { d.Int("count", int64(Racy(in))) })
	AdxRegister("p4-uninit", bseeds, func(in []byte, d *AdxD) { d.Bytes("tail", Uninit(in)) })
	AdxRegister("p5-asm", bseeds, func(in []byte, d *AdxD) { d.Int("sum", int64(Sum8(in))) })

	// controls
	AdxRegister("ctl-a-int", bseeds, func(in []byte, d *AdxD) {
		h, s, x := CtlInt(in)
		d.Int("h", int64(h))
		d.Int("s", s)
		d.Int("x", int64(x))
	})
	AdxRegister("ctl-b-fma-explicit", fseeds, func(in []byte, d *AdxD) {
		a, b, c := f3(in)
		d.F64("fma", math.FMA(a, b, c))
		d.F64("nofuse", float64(a*b)+c)
	})
	AdxRegister("ctl-c-sortedmap", bseeds, func(in []byte, d *AdxD) { d.Str("m", CtlSortedMap(in)) })
	AdxRegister("ctl-d-mutex", bseeds, func(in []byte, d *AdxD) { d.Int("count", int64(CtlMutex(in))) })
	AdxRegister("ctl-e-hash", bseeds, func(in []byte, d *AdxD) {
		s256 := sha256.Sum256(in)
		s512 := sha512.Sum512(in)
		s1 := sha1.Sum(in)
		m5 := md5.Sum(in)
		d.Bytes("sha256", s256[:])
		d.Bytes("sha512", s512[:])
		d.Bytes("sha1", s1[:])
		d.Bytes("md5", m5[:])
		d.Int("crc32", int64(crc32.ChecksumIEEE(in)))
		mac := hmac.New(sha256.New, []byte("key"))
		mac.Write(in)
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 0; i < 50; i++ {
			mac = hmac.New(sha256.New, []byte("key"))
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		d.Bytes("pbkdf2like", t)
		blk, _ := aes.NewCipher(make([]byte, 32))
		gcm, _ := cipher.NewGCM(blk)
		d.Bytes("gcm", gcm.Seal(nil, make([]byte, 12), in, []byte("aad")))
		var ctr [16]byte
		stream := cipher.NewCTR(blk, ctr[:])
		ks := make([]byte, len(in))
		stream.XORKeyStream(ks, in)
		d.Bytes("ctr", ks)
	})
	AdxRegister("ctl-f-json", jseeds, func(in []byte, d *AdxD) {
		var v any
		err := json.Unmarshal(in, &v)
		d.Err("unmarshal", err)
		d.Any("v", v)
		b, err := json.Marshal(v)
		d.Err("marshal", err)
		d.Bytes("out", b)
	})
	AdxRegister("ctl-g-zeroed", bseeds, func(in []byte, d *AdxD) { d.Bytes("buf", CtlZeroed(in)) })
	AdxRegister("ctl-h-bits", fseeds, func(in []byte, d *AdxD) {
		x := binary.LittleEndian.Uint64(append(in, make([]byte, 16)...)[0:])
		y := binary.LittleEndian.Uint64(append(in, make([]byte, 16)...)[8:])
		hi, lo := bits.Mul64(x, y)
		sum, carry := bits.Add64(x, y, 0)
		d.Int("lz", int64(bits.LeadingZeros64(x)))
		d.Int("hi", int64(hi))
		d.Int("lo", int64(lo))
		d.Int("sum", int64(sum))
		d.Int("carry", int64(carry))
		d.Int("rot", int64(bits.RotateLeft64(x, int(y&63))))
		d.Int("rev", int64(bits.Reverse64(x)))
		d.Int("pop", int64(bits.OnesCount64(y)))
	})
}
