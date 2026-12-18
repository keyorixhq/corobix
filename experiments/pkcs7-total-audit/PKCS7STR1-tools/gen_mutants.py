#!/usr/bin/env python3 -I
"""Build mutants.tsv (unique mutants + the fuzz target that must kill them) from the health JSONs.
usage: gen_mutants.py INPUT_DIR > mutants.tsv   (columns: id file line operator was target tests)"""
import json, os, sys
T = {  # json -> (own file, fuzz function(s) whose seeds must fail)
 'lc_decrypt': ('decrypt.go','FuzzPKCS7Decrypt'),
 'lc_decryptpsk': ('decrypt.go','FuzzPKCS7DecryptUsingPSK'),
 'lc_degenerate': ('sign.go','FuzzPKCS7DegenerateCertificate'),
 'lc_encrypt': ('encrypt.go','FuzzPKCS7Encrypt'),
 'lc_encryptpsk': ('encrypt.go','FuzzPKCS7EncryptUsingPSK'),
 'lc_sign_addsigner': ('sign.go','FuzzPKCS7Sign'),
 'lc_sign_finish': ('sign.go','FuzzPKCS7Sign'),
 'lc_signchain': ('sign.go','FuzzPKCS7SignWithChain'),
 'lc_signwoattr': ('sign.go','FuzzPKCS7SignWithoutAttr'),
 'lc_verifychain': ('verify.go','FuzzPKCS7VerifyWithChain'),
 'lc_verifychainat': ('verify.go','FuzzPKCS7VerifyWithChainAtTime'),
 'lc_verifywithopts': ('verify.go','FuzzPKCS7VerifyWithOpts'),
}
seen = {}
for name,(own,fz) in T.items():
    d = json.load(open(os.path.join(sys.argv[1], name + '.json')))
    for r in d['results']:
        f = os.path.basename(r.get('file', own))
        key = (f, r['line'], r['operator'])
        e = seen.setdefault(key, [r['was'], set(), r['verdict']])
        e[1].add(fz)
        if r['verdict'] == 'killed': pass
for (f, l, op), (was, fz, v) in sorted(seen.items()):
    print('\t'.join([f'{f[:-3]}-{l}-{op}', f, str(l), op, was.replace('\t',' '), ','.join(sorted(fz)), v]))
