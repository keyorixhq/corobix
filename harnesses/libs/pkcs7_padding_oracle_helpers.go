// Package libsfuzz: padding-oracle research helpers for digitorus/pkcs7's CBC
// EncryptedData decrypt path (decrypt.go: (encryptedContentInfo).decrypt ->
// unpad). This closes the unresolved SECONDARY question from an earlier
// campaign pass that found a negative-slice-index panic in unpad() on a
// malformed padding byte: does this same CBC decrypt path constitute a
// classic Vaudenay padding oracle (padding-invalid vs padding-valid
// distinguishable by error type/message, or by timing)?
//
// Scope note (re-verified independently as part of this investigation, not
// merely asserted): Keyorix's own production code never calls
// pkcs7.Decrypt/pkcs7.DecryptUsingPSK anywhere (confirmed via
// `grep -rn "pkcs7\.\(Decrypt\|DecryptUsingPSK\)"` across the canonical
// keyorix checkout — zero non-test matches; the repo's only digitorus/pkcs7
// use is internal/notary's RFC 3161 CMS SignedData VERIFICATION, a disjoint
// code path). So whatever this file finds about the CBC decrypt path is pure
// third-party-library characterization with zero live Keyorix exposure today.
//
// EncryptUsingPSK (encrypt.go) does not support AES-CBC for PSK-based
// EncryptedData — its switch only handles DES-CBC and AES-GCM, falling to
// ErrUnsupportedEncryptionAlgorithm for AES128CBC/AES256CBC. So CBC+PSK
// EncryptedData messages usable via DecryptUsingPSK must be hand-built here.
// The types below mirror the *unexported* ASN.1 shapes in
// github.com/digitorus/pkcs7 (pkcs7.go's contentInfo, encrypt.go's
// encryptedData/encryptedContentInfo — RFC 5652 EncryptedData) byte-for-byte,
// so pkcs7.Parse() accepts what this file builds exactly as it would a real
// caller's message. This mirrors the original CBC-panic pass's own generator
// technique: hand construction + CBC malleability (flipping IV/prior-block
// bytes to deterministically corrupt one plaintext byte without the PSK).
package libsfuzz

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"github.com/digitorus/pkcs7"
)

// pkcs7ContentInfo/EncryptedContentInfo/EncryptedData re-declare the
// unexported wire shapes from github.com/digitorus/pkcs7 (pkcs7.go,
// encrypt.go). Re-declaration (not import) is required: those types are
// unexported and this is a separate module/package.
type pkcs7ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type pkcs7EncryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           asn1.RawValue `asn1:"tag:0,optional"`
}

type pkcs7EncryptedData struct {
	Version              int
	EncryptedContentInfo pkcs7EncryptedContentInfo
}

// marshalPKCS7EncryptedContent mirrors encrypt.go's unexported
// marshalEncryptedContent exactly (context-specific [0] IMPLICIT wrapping an
// OCTET STRING, non-compound-simple-case on the decrypt side).
func marshalPKCS7EncryptedContent(content []byte) asn1.RawValue {
	asn1Content, _ := asn1.Marshal(content)
	return asn1.RawValue{Tag: 0, Class: 2, Bytes: asn1Content, IsCompound: true}
}

// buildEncryptedDataDER wraps a CBC ciphertext (whatever its padding
// validity) into a DER-encoded PKCS7 ContentType=EncryptedData message with
// algOID/iv exactly as the real library would produce one, so pkcs7.Parse +
// DecryptUsingPSK exercise the identical parse+decrypt path a real caller
// hits — this file never calls unexported functions directly.
func buildEncryptedDataDER(algOID asn1.ObjectIdentifier, iv, ciphertext []byte) ([]byte, error) {
	eci := pkcs7EncryptedContentInfo{
		ContentType: pkcs7.OIDData,
		ContentEncryptionAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  algOID,
			Parameters: asn1.RawValue{Tag: 4, Bytes: iv},
		},
		EncryptedContent: marshalPKCS7EncryptedContent(ciphertext),
	}
	ed := pkcs7EncryptedData{Version: 0, EncryptedContentInfo: eci}
	inner, err := asn1.Marshal(ed)
	if err != nil {
		return nil, err
	}
	wrapper := pkcs7ContentInfo{
		ContentType: pkcs7.OIDEncryptedData,
		Content:     asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner},
	}
	return asn1.Marshal(wrapper)
}

// pkcs7PadRaw appends PKCS7 padding exactly like the library's own unexported
// pad() (encrypt.go): padlen = blocklen - (len%blocklen), or blocklen if
// that's 0. Always produces padlen in [1, blocklen] — a spec-compliant pad.
func pkcs7PadRaw(data []byte, blocklen int) []byte {
	padlen := blocklen - (len(data) % blocklen)
	if padlen == 0 {
		padlen = blocklen
	}
	out := append([]byte{}, data...)
	return append(out, bytes.Repeat([]byte{byte(padlen)}, padlen)...)
}

// cbcAlgorithm names one of the four CBC algorithms decrypt.go's shared
// decrypt()/unpad() path supports, so the fuzz target can exercise both
// blocklens the library actually accepts (8 for DES/3DES, 16 for AES).
type cbcAlgorithm struct {
	name      string
	oid       asn1.ObjectIdentifier
	keyLen    int
	blockSize int
	newBlock  func(key []byte) (cipher.Block, error)
}

var cbcAlgorithms = []cbcAlgorithm{
	{"DES-CBC", pkcs7.OIDEncryptionAlgorithmDESCBC, 8, des.BlockSize, func(k []byte) (cipher.Block, error) { return des.NewCipher(k) }},
	{"DESEDE3-CBC", pkcs7.OIDEncryptionAlgorithmDESEDE3CBC, 24, des.BlockSize, func(k []byte) (cipher.Block, error) { return des.NewTripleDESCipher(k) }},
	{"AES128-CBC", pkcs7.OIDEncryptionAlgorithmAES128CBC, 16, aes.BlockSize, func(k []byte) (cipher.Block, error) { return aes.NewCipher(k) }},
	{"AES256-CBC", pkcs7.OIDEncryptionAlgorithmAES256CBC, 32, aes.BlockSize, func(k []byte) (cipher.Block, error) { return aes.NewCipher(k) }},
}

// deterministicKey/IV: this is pure library characterization (no real secret
// involved anywhere), so fixed, deterministic key/IV material keeps every
// finding exactly reproducible byte-for-byte.
func deterministicKey(n int) []byte {
	k := make([]byte, n)
	for i := range k {
		k[i] = byte(0x51 + i)
	}
	return k
}

func deterministicIV(n int) []byte {
	iv := make([]byte, n)
	for i := range iv {
		iv[i] = byte(0x24 + i)
	}
	return iv
}

// cbcEncrypt encrypts already-padded plaintext (len must be a multiple of
// block.BlockSize()) under key/iv using the given cipher.Block.
func cbcEncrypt(block cipher.Block, iv, paddedPlaintext []byte) []byte {
	ct := make([]byte, len(paddedPlaintext))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, paddedPlaintext)
	return ct
}

// buildCBCMessage builds a syntactically-valid CBC EncryptedData DER message
// for algo with the given (unpadded) content, returning the DER, the key
// used, the IV, and the raw ciphertext bytes (so a caller can apply CBC
// malleability afterward without re-deriving anything).
func buildCBCMessage(algo cbcAlgorithm, content []byte) (der, key, iv, ciphertext []byte, err error) {
	key = deterministicKey(algo.keyLen)
	iv = deterministicIV(algo.blockSize)
	block, err := algo.newBlock(key)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("newBlock: %w", err)
	}
	padded := pkcs7PadRaw(content, algo.blockSize)
	ciphertext = cbcEncrypt(block, iv, padded)
	der, err = buildEncryptedDataDER(algo.oid, iv, ciphertext)
	return der, key, iv, ciphertext, err
}

// corruptLastBlockByte flips a single byte of the LAST plaintext block at
// position pos (0-based within that final block) by XORing a nonzero delta
// into the block immediately preceding it in CBC chaining — the IV, if
// ciphertext is exactly one block, otherwise the second-to-last ciphertext
// block. This is the standard CBC-malleability primitive:
// P_last[pos] ^= delta, and it does NOT touch any other byte of P_last. (It
// does scramble the *other* plaintext block that consumes those same bytes
// as a block-cipher input, but nothing here ever inspects that other block.)
func corruptLastBlockByte(iv, ciphertext []byte, blockSize, pos int, delta byte) (ivOut, ctOut []byte) {
	ivOut = append([]byte{}, iv...)
	ctOut = append([]byte{}, ciphertext...)
	if delta == 0 {
		delta = 1
	}
	if len(ctOut) <= blockSize {
		ivOut[pos] ^= delta
	} else {
		prevBlockStart := len(ctOut) - 2*blockSize
		ctOut[prevBlockStart+pos] ^= delta
	}
	return ivOut, ctOut
}

// decryptDER is a small wrapper: parse + DecryptUsingPSK, matching exactly
// what a real PSK caller does (pkcs7.Parse then p7.DecryptUsingPSK(key)).
func decryptDER(der, key []byte) ([]byte, error) {
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	return p7.DecryptUsingPSK(key)
}
