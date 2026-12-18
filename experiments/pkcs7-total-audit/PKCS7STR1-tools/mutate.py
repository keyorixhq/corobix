#!/usr/bin/env python3 -I
"""Replay hand-applied mutants against the harness placed in a throwaway copy of the pinned library.

usage: mutate.py PRISTINE_LIB_COPY MUTANTS_TSV OUT_TSV [ID_REGEX] [--all]
 - copies PRISTINE (a copy of github.com/digitorus/pkcs7@a476de3098e4 that already contains
   aiharness3/pkcs7/{lc,fuzzutil}) to a scratch dir per mutant, applies ONE mutation by line,
   runs `go test -count=1 -run '^(<target fuzz funcs>)$'` (seed corpus only, no fuzzing).
 - --all runs every test of the lc package instead (seeds + TestPositiveControl_*).
 - verdict: KILLED (test run fails), SURVIVED (passes), NOMUTATE (could not apply), BUILD (does not compile).
 The module cache is never touched; the pristine copy is never modified."""
import os, re, shutil, subprocess, sys
pristine, tsv, out = sys.argv[1:4]
rx = re.compile(sys.argv[4]) if len(sys.argv) > 4 and not sys.argv[4].startswith('--') else None
allt = '--all' in sys.argv
scratch = os.environ.get('TMPDIR', '/tmp') + '/mut'
def apply(path, line, op, was):
    L = open(path).read().split('\n')
    s = L[line-1]
    if op == 'cond-negate':
        m = re.match(r'^(\s*(?:\} else )?if )(.*?)(\s*\{)\s*$', s)
        if not m: return False
        cond = m.group(2); init = ''
        if '; ' in cond: init, cond = cond.split('; ', 1); init += '; '
        w = was[:-3] if was.endswith('...') else was
        if not cond.startswith(w): return False
        L[line-1] = m.group(1) + init + '!(' + cond + ')' + m.group(3)
    elif op == 'cmp-flip':
        if was == '!=': L[line-1] = s.replace('!=', '==', 1)
        elif was == '==': L[line-1] = s.replace('==', '!=', 1)
        else: return False
    elif op == 'cmp-boundary':
        if was == '>': L[line-1] = s.replace(' > ', ' >= ', 1)
        elif was == '<': L[line-1] = s.replace(' < ', ' <= ', 1)
        else: return False
    else: return False
    if L[line-1] == s: return False
    open(path, 'w').write('\n'.join(L)); return True
res = []
for row in open(tsv).read().strip().split('\n'):
    mid, f, line, op, was, tests, _ = row.split('\t')
    if rx and not rx.search(mid): continue
    d = os.path.join(scratch, mid); shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(pristine, d, ignore=shutil.ignore_patterns('.git', 'interop', '*_test.go' if False else 'zzz'))
    ok = apply(os.path.join(d, f), int(line), op, was)
    runs = ['.'] if allt else tests.split(',')   # each target function is judged on its own seeds
    for tgt in runs:
        if not ok: v = 'NOMUTATE'
        else:
            run = '.' if allt else '^' + tgt + '$'
            p = subprocess.run(['nice', '-n', '10', 'go', 'test', '-count=1', '-run', run, './aiharness3/pkcs7/lc/'], cwd=d, capture_output=True, text=True)
            o = p.stdout + p.stderr
            v = 'SURVIVED' if p.returncode == 0 else ('BUILD' if '[build failed]' in o or '[setup failed]' in o else 'KILLED')
        print(mid, tgt, v, flush=True); res.append((mid, tgt, v))
    shutil.rmtree(d, ignore_errors=True)
with open(out, 'a') as fh:
    for mid, tgt, v in res: fh.write(f'{mid}\t{tgt}\t{v}\n')
