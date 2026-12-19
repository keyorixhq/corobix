# Seed candidates for fuzz target FuzzXASN1Differential

You are helping a coverage-guided Go fuzzer that has stopped finding new
coverage ("plateau"). Below is the code under test, the branches no existing
input has reached, and the exact condition that guards each one. Write a small
set of new seed inputs that are likely to reach those branches.

You are not running anything. Your files are untrusted data: they are parsed
as literals and replayed only in an isolated environment, and anything that is
not a plain corpus literal is rejected. Do not write prose, code, comments or
markdown fences into the candidate files.

## 1. What the fuzzer feeds the target

Fuzz function `FuzzXASN1Differential` (targets/libs/fuzz_test.go). It takes
1 argument(s), in this order:

- argument 1: `[]byte`

```go
func FuzzXASN1Differential(f *testing.F) {
	f.Add([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01})
	f.Add([]byte{0x30, 0x08, 0x02, 0x02, 0x00, 0x80, 0x02, 0x02, 0x7f, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		var xs, gs ecdsaSig
		var xerr, gerr error
		withinDeadline(t, func() {
			_, xerr = xasn1.Unmarshal(data, &xs)
			_, gerr = stdasn1.Unmarshal(data, &gs)
		})
		if xerr != nil || gerr != nil {
			return // BER-vs-DER leniency: accept/reject differences are expected.
		}
		if xs.R == nil || xs.S == nil || gs.R == nil || gs.S == nil {
			return
		}
		if xs.R.Cmp(gs.R) != 0 || xs.S.Cmp(gs.S) != 0 {
			t.Fatalf("ASN.1 decoder disagreement on (R,S): xasn1=(%s,%s) crypto/asn1=(%s,%s) data=%x",
				xs.R, xs.S, gs.R, gs.S, data)
		}
	})
}
```

## 2. Seed file format (Go fuzz corpus v1)

A candidate is a text file: the header line `go test fuzz v1`, then exactly
one line per argument above, in order, each of the form `type(literal)`:

- line 2: `[]byte("<Go quoted string, \xNN for any byte>")`

Rules:

- The file ends with a newline; no blank lines, no comments, no trailing text.
- `[]byte` and `string` literals are one Go double-quoted string; use `\xNN`
  for non-printable bytes. Each payload is at most 256 bytes.
- Integer literals are plain decimal or `0x` hex and must fit the type.
- Nothing else is accepted: no function calls, concatenation, variables or
  repetition.

Existing seeds already in the corpus (do not repeat these):

```
go test fuzz v1
[]byte("0\x06\x02\x01\x01\x02\x01\x01")
```

```
go test fuzz v1
[]byte("0\b\x02\x02\x00\x80\x02\x02\x7f\xff")
```

## 3. Code under test

Lines marked `!` belong to an uncovered block. Line numbers are those of the
source file.

### `parseTagAndLength` (github.com/go-webauthn/x/encoding/asn1/unmarshal.go)

```
   554  func parseTagAndLength(bytes []byte, initOffset int) (ret tagAndLength, offset int, err error) {
   555  	offset = initOffset
   556  	// parseTagAndLength should not be called without at least a single
   557  	// byte to read. Thus this check is for robustness:
   558  	if offset >= len(bytes) {
   559  		err = errors.New("asn1: internal error in parseTagAndLength")
   560  		return
   561  	}
!  562  	b := bytes[offset]
!  563  	offset++
!  564  	ret.class = int(b >> 6)
!  565  	ret.isCompound = b&0x20 == 0x20
!  566  	ret.tag = int(b & 0x1f)
!  567  
   568  	// If the bottom five bits are set, then the tag number is actually base 128
   569  	// encoded afterwards
   570  	if ret.tag == 0x1f {
   571  		ret.tag, offset, err = parseBase128Int(bytes, offset)
   572  		if err != nil {
   573  			return
   574  		}
   575  		// Tags should be encoded in minimal form.
   576  		if ret.tag < 0x1f {
   577  			err = SyntaxError{"non-minimal tag"}
   578  			return
   579  		}
   580  	}
   581  	if offset >= len(bytes) {
   582  		err = SyntaxError{"truncated tag or length"}
   583  		return
   584  	}
!  585  	b = bytes[offset]
!  586  	offset++
!  587  	if b&0x80 == 0 {
   588  		// The length is encoded in the bottom 7 bits.
   589  		ret.length = int(b & 0x7f)
   590  	} else {
   591  		// Bottom 7 bits give the number of length bytes to follow.
   592  		numBytes := int(b & 0x7f)
   593  		if numBytes == 0 {
   594  			err = SyntaxError{"indefinite length found (not DER)"}
   595  			return
   596  		}
   597  		ret.length = 0
   598  		for i := 0; i < numBytes; i++ {
   599  			if offset >= len(bytes) {
   600  				err = SyntaxError{"truncated tag or length"}
   601  				return
   602  			}
!  603  			b = bytes[offset]
!  604  			offset++
!  605  			if ret.length >= 1<<23 {
   606  				// We can't shift ret.length up without
   607  				// overflowing.
   608  				err = StructuralError{"length too large"}
   609  				return
   610  			}
!  611  			ret.length <<= 8
!  612  			ret.length |= int(b)
!  613  			if ret.length == 0 {
   614  				// DER requires that lengths be minimal.
   615  				err = StructuralError{"superfluous leading zeros in length"}
   616  				return
   617  			}
   618  		}
   619  		// Short lengths must be encoded in short form.
   620  		if ret.length < 0x80 {
   621  			err = StructuralError{"non-minimal length"}
   622  			return
   623  		}
   624  	}
   625  
   626  	return
   627  }
```

### `makeBigInt` (github.com/go-webauthn/x/encoding/asn1/marshal.go)

```
   195  func makeBigInt(n *big.Int) (encoder, error) {
   196  	if n == nil {
   197  		return nil, StructuralError{"empty integer"}
   198  	}
   199  
   200  	if n.Sign() < 0 {
   201  		// A negative number has to be converted to two's-complement
   202  		// form. So we'll invert and subtract 1. If the
   203  		// most-significant-bit isn't set then we'll need to pad the
   204  		// beginning with 0xff in order to keep the number negative.
!  205  		nMinus1 := new(big.Int).Neg(n)
!  206  		nMinus1.Sub(nMinus1, bigOne)
!  207  		bytes := nMinus1.Bytes()
!  208  		for i := range bytes {
   209  			bytes[i] ^= 0xff
   210  		}
   211  		if len(bytes) == 0 || bytes[0]&0x80 == 0 {
   212  			return multiEncoder([]encoder{byteFFEncoder, bytesEncoder(bytes)}), nil
   213  		}
   214  		return bytesEncoder(bytes), nil
   215  	} else if n.Sign() == 0 {
   216  		// Zero is written as a single 0 zero rather than no bytes.
   217  		return byte00Encoder, nil
   218  	} else {
   219  		bytes := n.Bytes()
   220  		if len(bytes) > 0 && bytes[0]&0x80 != 0 {
   221  			// We'll have to pad this with 0x00 in order to stop it
   222  			// looking like a negative number.
   223  			return multiEncoder([]encoder{byte00Encoder, bytesEncoder(bytes)}), nil
   224  		}
   225  		return bytesEncoder(bytes), nil
   226  	}
   227  }
```

### `parseBigInt` (github.com/go-webauthn/x/encoding/asn1/unmarshal.go)

```
   137  func parseBigInt(bytes []byte, allowBER bool) (*big.Int, error) {
   138  	if err := checkInteger(bytes, allowBER); err != nil {
   139  		return nil, err
   140  	}
   141  	ret := new(big.Int)
   142  	if len(bytes) > 0 && bytes[0]&0x80 == 0x80 {
   143  		// This is a negative number.
   144  		notBytes := make([]byte, len(bytes))
   145  		for i := range notBytes {
   146  			notBytes[i] = ^bytes[i]
   147  		}
!  148  		ret.SetBytes(notBytes)
!  149  		ret.Add(ret, bigOne)
!  150  		ret.Neg(ret)
!  151  		return ret, nil
   152  	}
   153  	ret.SetBytes(bytes)
   154  	return ret, nil
   155  }
```

## 4. Uncovered branches

Each entry lists the conditions that must hold, outermost first, for the
block to run. `frontier` means the guard is already evaluated by covered code,
so the branch exists but no input has taken it.

1. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:562.2-567.1 in `parseTagAndLength`, 5 statement(s)
   - after-exit-if at 558:5: `!(offset >= len(bytes))`

2. github.com/go-webauthn/x/encoding/asn1/marshal.go:205.3-208.24 in `makeBigInt`, 4 statement(s)
   - after-exit-if at 196:5: `!(n == nil)`
   - if at 200:5: `n.Sign() < 0`

3. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:148.3-151.18 in `parseBigInt`, 4 statement(s)
   - after-exit-if at 138:43: `!(err != nil)`
   - if at 142:5: `len(bytes) > 0 && bytes[0]&0x80 == 0x80`

4. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:676.2-679.35 in `parseSequenceOf`, 4 statement(s)
   - after-exit-if at 634:5: `!(!ok)`
   - after-exit-if at 672:5: `!(safeCap < 0)`

5. github.com/go-webauthn/x/encoding/asn1/marshal.go:183.3-185.13 in `appendBase128Int`, 3 statement(s)
   - for at 182:18: `i >= 0`

6. github.com/go-webauthn/x/encoding/asn1/marshal.go:254.3-257.1 in `appendTagAndLength`, 3 statement(s)
   - if at 253:5: `t.tag >= 31`

7. github.com/go-webauthn/x/encoding/asn1/marshal.go:263.3-266.1 in `appendTagAndLength`, 3 statement(s)
   - if at 262:5: `t.length >= 128`

8. github.com/go-webauthn/x/encoding/asn1/marshal.go:424.2-427.1 in `appendTimeCommon`, 3 statement(s)

9. github.com/go-webauthn/x/encoding/asn1/marshal.go:758.2-760.15 in `MarshalWithParams`, 3 statement(s)
   - after-exit-if at 755:5: `!(err != nil)`

10. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:115.2-117.8 in `parseInt64`, 3 statement(s)
   - after-exit-if at 100:42: `!(err != nil)`
   - after-exit-if at 104:5: `!(len(bytes) > 8)`

11. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:173.2-175.31 in `BitString.At`, 3 statement(s)
   - after-exit-if at 170:5: `!(i < 0 || i >= b.BitLength)`

12. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:186.2-188.36 in `BitString.RightAlign`, 3 statement(s)
   - after-exit-if at 182:5: `!(shift == 8 || len(b.Bytes) == 0)`

13. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:209.2-211.8 in `parseBitString`, 3 statement(s)
   - after-exit-if at 198:5: `!(len(bytes) == 0)`
   - after-exit-if at 203:5: `!(paddingBits > 7 || len(bytes) == 1 && paddingBits > 0 || bytes[len(bytes)-1]&((1<<bytes[0])-1) != 0)`

14. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:301.2-303.51 in `parseBase128Int`, 3 statement(s)

15. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:318.3-320.18 in `parseBase128Int`, 3 statement(s)
   - for at 303:20: `offset < len(bytes)`
   - after-exit-if at 306:6: `!(shifted == 5)`
   - after-exit-if at 314:6: `!(shifted == 0 && b == 0x80)`

16. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:338.2-340.16 in `parseUTCTime`, 3 statement(s)

17. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:585.2-587.17 in `parseTagAndLength`, 3 statement(s)
   - after-exit-if at 558:5: `!(offset >= len(bytes))`
   - after-exit-if at 581:5: `!(offset >= len(bytes))`

18. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:603.4-605.27 in `parseTagAndLength`, 3 statement(s)
   - after-exit-if at 558:5: `!(offset >= len(bytes))`
   - after-exit-if at 581:5: `!(offset >= len(bytes))`
   - else at 587:5: `!(b&0x80 == 0)`
   - after-exit-if at 593:6: `!(numBytes == 0)`
   - for at 598:15: `i < numBytes`
   - after-exit-if at 599:7: `!(offset >= len(bytes))`

19. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:611.4-613.23 in `parseTagAndLength`, 3 statement(s)
   - after-exit-if at 558:5: `!(offset >= len(bytes))`
   - after-exit-if at 581:5: `!(offset >= len(bytes))`
   - else at 587:5: `!(b&0x80 == 0)`
   - after-exit-if at 593:6: `!(numBytes == 0)`
   - for at 598:15: `i < numBytes`
   - after-exit-if at 599:7: `!(offset >= len(bytes))`
   - after-exit-if at 605:7: `!(ret.length >= 1<<23)`

20. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:643.3-645.17 in `parseSequenceOf`, 3 statement(s)
   - after-exit-if at 634:5: `!(!ok)`
   - for at 642:19: `offset < len(bytes)`

21. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:670.2-672.17 in `parseSequenceOf`, 3 statement(s)
   - after-exit-if at 634:5: `!(!ok)`

22. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:680.3-682.17 in `parseSequenceOf`, 3 statement(s)
   - after-exit-if at 634:5: `!(!ok)`
   - after-exit-if at 672:5: `!(safeCap < 0)`
   - for at 679:14: `i < numElements`

23. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:710.2-715.86 in `parseField`, 3 statement(s)

24. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:731.3-733.17 in `parseField`, 3 statement(s)
   - after-exit-if at 715:5: `!(depth > maxDecodeDepth || runtime.GOARCH == "wasm" && depth > maxDecodeDepthWasm)`
   - after-exit-if at 722:5: `!(offset == len(bytes))`
   - if at 730:29: `ifaceType.Kind() == reflect.Interface && ifaceType.NumMethod() == 0`

25. github.com/go-webauthn/x/encoding/asn1/unmarshal.go:869.2-872.1 in `parseField`, 3 statement(s)
   - after-exit-if at 715:5: `!(depth > maxDecodeDepth || runtime.GOARCH == "wasm" && depth > maxDecodeDepthWasm)`
   - after-exit-if at 722:5: `!(offset == len(bytes))`
   - after-exit-if at 730:29: `!(ifaceType.Kind() == reflect.Interface && ifaceType.NumMethod() == 0)`
   - after-exit-if at 789:5: `!(err != nil)`
   - after-exit-if at 830:5: `!(!ok1)`

## 5. Required output

Write at most 20 candidate files into one directory named
`candidates/`, one candidate per file, named `cand-001`, `cand-002`, ...
Each file contains exactly the corpus text described in section 2 and nothing
else. Prefer inputs that satisfy several of the guards above at once, and
inputs that differ structurally from each other and from the existing seeds.
Do not try to make the harness fail; aim to reach the uncovered branches.
