#!/usr/bin/env python3
"""Generate the planted-defect patches P01..P20 against clean library copies.

usage: python3 -I gen-patches.py <clean-libs-dir> <out-dir>

<clean-libs-dir> holds pkcs7/ jwt/ toml/ (see mkclean.sh). For every defect the
script applies the (old -> new) edits to the clean file in memory, asserts that
each `old` text matches exactly once (or the n-th occurrence when `nth` is
given), and writes <out-dir>/Pnn.patch (unified diff, apply with `patch -p1`)
plus <out-dir>/../defects.tsv.

Indentation in the spec below is written with 4 spaces per level and converted
to tabs (the library sources are gofmt'ed).
"""
import difflib
import os
import re
import sys


def tabs(s):
    return "\n".join(
        re.sub(r"^( {4})+", lambda m: "\t" * (len(m.group(0)) // 4), ln)
        for ln in s.split("\n")
    )


# (id, target, lib, file, difficulty, description, [(old, new, nth)])
D = []


def defect(did, target, lib, fname, diff, desc, edits):
    D.append((did, target, lib, fname, diff, desc, [(tabs(o), tabs(n), nth) for o, n, nth in edits]))


# ---- 1. pkcs7.PKCS7.Decrypt -------------------------------------------------
defect("P01", "pkcs7.Decrypt", "pkcs7", "decrypt.go", "medium",
       "recipient lookup gives up at the first non-matching KeyTransRecipientInfo instead of trying the rest",
       [("""        if isCertMatchForIssuerAndSerial(cert, recp.IssuerAndSerialNumber) {
            return recp, nil
        }
    }
""", """        if isCertMatchForIssuerAndSerial(cert, recp.IssuerAndSerialNumber) {
            return recp, nil
        }
        return recipientInfo{}, errors.New("pkcs7: no enveloped recipient for provided certificate")
    }
""", 0)])

defect("P02", "pkcs7.Decrypt", "pkcs7", "decrypt.go", "medium",
       "AES-GCM ICVLen parameter is no longer compared with the GCM tag size (parameter check dropped)",
       [("""        if params.ICVLen != gcm.Overhead() {
            return nil, errors.New("pkcs7: encryption algorithm parameters are incorrect")
        }
""", "", 0)])

defect("P03", "pkcs7.Decrypt", "pkcs7", "decrypt.go", "easy",
       "AES-256-GCM missing from the supported content-encryption list (reported as unsupported algorithm)",
       [("""        !alg.Equal(OIDEncryptionAlgorithmAES128GCM) &&
        !alg.Equal(OIDEncryptionAlgorithmAES256GCM) {
""", """        !alg.Equal(OIDEncryptionAlgorithmAES128GCM) {
""", 0)])

defect("P04", "pkcs7.Decrypt", "pkcs7", "decrypt.go", "hard",
       "CBC unpad accepts a pad length of 0 (lower bound of the padding check dropped), leaving the last byte in the plaintext",
       [("""    valid := subtle.ConstantTimeLessOrEq(1, padlen) & subtle.ConstantTimeLessOrEq(padlen, blocklen)
""", """    valid := subtle.ConstantTimeLessOrEq(padlen, blocklen)
""", 0)])

# ---- 2. pkcs7.PKCS7.VerifyWithOpts ----------------------------------------
defect("P05", "pkcs7.VerifyWithOpts", "pkcs7", "verify.go", "medium",
       "chain verification of a signer with signingTime attribute uses the wall clock instead of the signing time",
       [("""        opts.CurrentTime = signingTime
""", """        opts.CurrentTime = time.Now().UTC()
""", 0)])

defect("P06", "pkcs7.VerifyWithOpts", "pkcs7", "verify.go", "medium",
       "default extended key usage is ServerAuth instead of Any, so signer certificates with another EKU are rejected",
       [("""        opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
""", """        opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
""", 0)])

defect("P07", "pkcs7.VerifyWithOpts", "pkcs7", "verify.go", "hard",
       "without CurrentTime only the first signer is verified (loop stops after the first success)",
       [("""            if err := verifySignature(p7, signer, opts); err != nil {
                return err
            }
        }
        return nil
""", """            if err := verifySignature(p7, signer, opts); err != nil {
                return err
            }
            break
        }
        return nil
""", 0)])

defect("P08", "pkcs7.VerifyWithOpts", "pkcs7", "verify.go", "hard",
       "with CurrentTime set, a signing time before the certificate NotBefore is accepted (only the NotAfter side is checked)",
       [("""            if signingTime.After(ee.NotAfter) || signingTime.Before(ee.NotBefore) {
""", """            if signingTime.After(ee.NotAfter) {
""", 1)])

# ---- 3. jwt.Parser.ParseWithClaims -----------------------------------------
defect("P09", "jwt.ParseWithClaims", "jwt", "parser.go", "medium",
       "VerificationKeySet loop shadows err, so a token that matches none of the keys is accepted",
       [("""            if err = token.Method.Verify(text, token.Signature, key); err == nil {
""", """            if err := token.Method.Verify(text, token.Signature, key); err == nil {
""", 0)])

defect("P10", "jwt.ParseWithClaims", "jwt", "parser.go", "easy",
       "keyfunc failure is reported as ErrTokenSignatureInvalid instead of ErrTokenUnverifiable",
       [("""        return token, newError("error while executing keyfunc", ErrTokenUnverifiable, err)
""", """        return token, newError("error while executing keyfunc", ErrTokenSignatureInvalid, err)
""", 0)])

defect("P11", "jwt.ParseWithClaims", "jwt", "parser.go", "medium",
       "splitToken ignores a fourth segment, so a signed token with trailing '.junk' is accepted",
       [("""    signature, _, unexpected := strings.Cut(remain, tokenDelimiter)
    if unexpected {
        return nil, false
    }
    parts[2] = signature
""", """    signature, _, _ := strings.Cut(remain, tokenDelimiter)
    parts[2] = signature
""", 0)])

defect("P12", "jwt.ParseWithClaims", "jwt", "parser.go", "medium",
       "WithPaddingAllowed pads a segment with the remainder length instead of 4-remainder '=' characters",
       [("""            seg += strings.Repeat("=", 4-l)
""", """            seg += strings.Repeat("=", l)
""", 0)])

# ---- 4. toml.Encoder.Encode ------------------------------------------------
defect("P17", "toml.Encode", "toml", "marshaler.go", "hard",
       "multiline string encoder does not escape a backslash",
       [("""        case c == '\\\\':
            b = append(b, '\\\\', '\\\\')
            i++
        case c == '\\n':
            b = append(b, '\\n')
""", """        case c == '\\n':
            b = append(b, '\\n')
""", 0)])

defect("P18", "toml.Encode", "toml", "marshaler.go", "medium",
       "key stack is not popped after an array of tables, so the next sibling table gets the wrong header",
       [("""            err := e.encodeArrayTable(ent, entCommented, indent)
            if err != nil {
                return err
            }
            e.keyStack = e.keyStack[:len(e.keyStack)-1]
            continue
""", """            err := e.encodeArrayTable(ent, entCommented, indent)
            if err != nil {
                return err
            }
            continue
""", 0)])

defect("P19", "toml.Encode", "toml", "marshaler.go", "hard",
       "Encode no longer resets the pooled key stack, so after a failed Encode the next document gets stale table-header prefixes",
       [("""    e.keyStack = e.keyStack[:0]
    e.lastWasHeader = false

    err := e.encodeRoot(v)
""", """    e.lastWasHeader = false

    err := e.encodeRoot(v)
""", 2)])

defect("P20", "toml.Encode", "toml", "marshaler.go", "easy",
       "basic-string encoder writes a carriage return as the escape \\n (copy-paste slip)",
       [("""        case c == '\\r':
            b = append(b, '\\\\', 'r')
            i++
        case c == '\\t':
            b = append(b, '\\\\', 't')
""", """        case c == '\\r':
            b = append(b, '\\\\', 'n')
            i++
        case c == '\\t':
            b = append(b, '\\\\', 't')
""", 0)])

# ---- 5. jwt.Validator.Validate ---------------------------------------------
defect("P13", "jwt.Validate", "jwt", "validator.go", "medium",
       "expect-all-audiences loop iterates the token audiences instead of the expected ones (roles swapped)",
       [("""    for _, a := range cmp {
        if !slices.Contains(aud, a) {
""", """    for _, a := range aud {
        if !slices.Contains(cmp, a) {
""", 0)])

defect("P14", "jwt.Validate", "jwt", "validator.go", "easy",
       "issuer is compared case-insensitively",
       [("""import (
    "fmt"
    "slices"
    "time"
)
""", """import (
    "fmt"
    "slices"
    "strings"
    "time"
)
""", 0),
        ("""    return errorIfFalse(iss == cmp, ErrTokenInvalidIssuer)
""", """    return errorIfFalse(strings.EqualFold(iss, cmp), ErrTokenInvalidIssuer)
""", 0)])

defect("P15", "jwt.Validate", "jwt", "validator.go", "medium",
       "leeway is not applied to the nbf check (applied to exp only)",
       [("""    return errorIfFalse(!cmp.Before(nbf.Add(-v.leeway)), ErrTokenNotValidYet)
""", """    return errorIfFalse(!cmp.Before(nbf.Time), ErrTokenNotValidYet)
""", 0)])

defect("P16", "jwt.Validate", "jwt", "validator.go", "easy",
       "nbf presence is governed by the requireExp flag (copy-paste), so WithNotBeforeRequired has no effect",
       [("""    if err = v.verifyNotBefore(claims, now, v.requireNbf); err != nil {
""", """    if err = v.verifyNotBefore(claims, now, v.requireExp); err != nil {
""", 0)])


def main():
    clean, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    rows = []
    for did, target, lib, fname, diff, desc, edits in sorted(D, key=lambda d: d[0]):
        path = os.path.join(clean, lib, fname)
        with open(path, encoding="utf-8") as f:
            old = f.read()
        new = old
        first_line = None
        for o, n, nth in edits:
            cnt = new.count(o)
            if nth == 0 and cnt != 1:
                # nth==0 means "must be unique"; nth>=1 picks the nth occurrence (1-based)
                raise SystemExit("%s: edit matches %d times in %s:\n%s" % (did, cnt, fname, o))
            idx = -1
            for _ in range(max(nth, 1)):
                idx = new.index(o, idx + 1)
            first_line = new[:idx].count("\n") + 1
            new = new[:idx] + n + new[idx + len(o):]
        if new == old:
            raise SystemExit("%s: no change" % did)
        pd = difflib.unified_diff(
            old.splitlines(keepends=True), new.splitlines(keepends=True),
            fromfile="a/" + fname, tofile="b/" + fname, n=3)
        with open(os.path.join(out, did + ".patch"), "w", encoding="utf-8") as f:
            f.write("".join(pd))
        rows.append((did, target, lib, "%s:%d" % (fname, first_line), diff, desc))
    tsv = os.path.join(os.path.dirname(os.path.abspath(out)), "defects.tsv")
    with open(tsv, "w", encoding="utf-8") as f:
        f.write("id\ttarget\tlib\tfile:line\tdifficulty\tdescription\n")
        for r in rows:
            f.write("\t".join(r) + "\n")
    print("wrote %d patches to %s and %s" % (len(rows), out, tsv))


main()
