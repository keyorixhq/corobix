#!/usr/bin/env python3 -I
"""summarize.py BEFORE.tsv[,more] AFTER.tsv[,more] : per fuzz target, mutants killed by the seed run before/after."""
import sys, collections
def load(spec):
    d = {}
    for f in spec.split(','):
        for l in open(f).read().strip().split('\n'):
            m, t, v = l.split('\t'); d[(m, t)] = v
    return d
b, a = load(sys.argv[1]), load(sys.argv[2])
tg = collections.defaultdict(lambda: [0, 0, 0, []])
for (m, t), v in a.items():
    r = tg[t]; r[0] += 1
    if b.get((m, t)) == 'KILLED': r[1] += 1
    if v == 'KILLED': r[2] += 1
    else: r[3].append(m)
print('target\tmutant-rows\tkilled-before\tkilled-after\tsurvivors-after')
for t, r in sorted(tg.items()): print(f'{t}\t{r[0]}\t{r[1]}\t{r[2]}\t{" ".join(r[3])}')
