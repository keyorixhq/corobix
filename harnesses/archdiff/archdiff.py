#!/usr/bin/env python3
"""archdiff driver: build variants, replay corpora, diff result digests, confirm,
classify, minimise. Rules are fixed in PREREG.md; amendments are listed there.

  archdiff.py run --adapter planted --profile quick
  archdiff.py validate
  archdiff.py remote-batch BASE JOBS.json        (executed on pve01 by the driver)

Python 3.8 compatible (runs on pve01 too).
"""
import argparse, concurrent.futures, hashlib, json, os, re, shutil, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
PVE = "pve01"
PVE_ROOT = "/root/work/archdiff"

# ----------------------------------------------------------------- variants
# build key = (goos, goarch, goamd64, tags, gcflags, race)
def B(goos="darwin", goarch="arm64", goamd64="", tags="", gcflags="", race=False):
    return dict(goos=goos, goarch=goarch, goamd64=goamd64, tags=tags, gcflags=gcflags, race=race)

CPUOFF = {"GODEBUG": "cpu.all=off"}
VARIANTS = {
    "mac-arm64":         dict(host="mac", build=B(), env={}),
    "mac-arm64-nol":     dict(host="mac", build=B(gcflags="all=-N -l"), env={}),
    "mac-arm64-purego":  dict(host="mac", build=B(tags="purego"), env={}),
    "mac-arm64-cpuoff":  dict(host="mac", build=B(), env=CPUOFF),
    "mac-arm64-p1":      dict(host="mac", build=B(), env={"GOMAXPROCS": "1"}),
    "mac-arm64-pN":      dict(host="mac", build=B(), env={"GOMAXPROCS": "8"}),
    "mac-arm64-gc1":     dict(host="mac", build=B(), env={"GOGC": "1"}),
    "mac-arm64-race":    dict(host="mac", build=B(race=True), env={}),
    "mac-amd64-rosetta": dict(host="mac", build=B(goarch="amd64", goamd64="v1"), env={}, prefix=["arch", "-x86_64"]),
    "lin-amd64":         dict(host="pve", build=B("linux", "amd64", "v1"), env={}),
    "lin-amd64-v3":      dict(host="pve", build=B("linux", "amd64", "v3"), env={}),
    "lin-amd64-nol":     dict(host="pve", build=B("linux", "amd64", "v1", gcflags="all=-N -l"), env={}),
    "lin-amd64-purego":  dict(host="pve", build=B("linux", "amd64", "v1", tags="purego"), env={}),
    "lin-amd64-cpuoff":  dict(host="pve", build=B("linux", "amd64", "v1"), env=CPUOFF),
    "lin-amd64-p1":      dict(host="pve", build=B("linux", "amd64", "v1"), env={"GOMAXPROCS": "1"}),
}
BASE = "mac-arm64"
PROFILES = {
    "quick": [v for v in VARIANTS if VARIANTS[v]["host"] == "mac"],
    "full": list(VARIANTS),
    "linux": [v for v in VARIANTS if VARIANTS[v]["host"] == "pve"],
    "darwin": [v for v in VARIANTS if VARIANTS[v]["host"] == "mac" and VARIANTS[v]["build"]["goos"] == "darwin"],
}
ORDERS = ["fwd", "rev", "shuf"]


def build_id(b):
    s = "%s-%s-%s-%s-%s-%s" % (b["goos"], b["goarch"], b["goamd64"], b["tags"], b["gcflags"], b["race"])
    return hashlib.sha1(s.encode()).hexdigest()[:8]


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", **kw)


NORM = [(re.compile(r"0x[0-9a-fA-F]{4,}"), "0xADDR"), (re.compile(r"goroutine \d+"), "goroutine N"),
        (re.compile(r"\+0x[0-9a-f]+"), ""), (re.compile(r"/(Users|home|root|tmp|var)/\S+"), "<PATH>")]


def norm(s):
    for r, t in NORM:
        s = r.sub(t, s)
    return s


# ----------------------------------------------------------------- build
def detect_pkg(pkgdir):
    names = {}
    for f in os.listdir(pkgdir):
        if f.endswith(".go"):
            for ln in open(os.path.join(pkgdir, f), errors="replace"):
                m = re.match(r"package\s+(\w+)", ln)
                if m:
                    names[m.group(1)] = names.get(m.group(1), 0) + 1
                    break
    plain = {k: v for k, v in names.items() if not k.endswith("_test") and k != "main"}
    if plain:
        return max(plain, key=plain.get)
    if "main" in names:
        return "main"
    return max(names, key=names.get).replace("_test", "") if names else "x"


def build_bin(adapter, spec, b, work, log):
    pkgdir = os.path.normpath(os.path.join(REPO, spec["dir"], spec.get("pkg", ".")))
    pkg = detect_pkg(pkgdir)
    bid = build_id(b)
    out = os.path.join(work, "bin", "%s-%s.test" % (adapter, bid))
    if os.path.exists(out):
        return out
    os.makedirs(os.path.dirname(out), exist_ok=True)
    ov = os.path.join(work, "overlay", "%s-%s" % (adapter, bid))
    os.makedirs(ov, exist_ok=True)
    repl = {}
    srcs = [("zz_adx_rt_test.go", os.path.join(HERE, "rt", "adx_rt.go")),
            ("zz_adx_main_test.go", os.path.join(HERE, "rt", "adx_main.go"))]
    adir = os.path.join(HERE, "adapters", adapter)
    for f in sorted(os.listdir(adir)):
        if f.endswith(".go"):
            srcs.append(("zz_adx_a_%s_test.go" % f[:-3], os.path.join(adir, f)))
    for name, src in srcs:
        txt = open(src).read()
        txt = re.sub(r"^package \w+", "package " + pkg, txt, count=1, flags=re.M)
        p = os.path.join(ov, name)
        open(p, "w").write(txt)
        repl[os.path.join(pkgdir, name)] = p
    ovj = os.path.join(ov, "overlay.json")
    json.dump({"Replace": repl}, open(ovj, "w"))
    env = dict(os.environ, GOOS=b["goos"], GOARCH=b["goarch"], GOFLAGS="-p=2", GOTOOLCHAIN="local",
               CGO_ENABLED="1" if b["race"] else "0")
    if b["goamd64"]:
        env["GOAMD64"] = b["goamd64"]
    cmd = ["go", "test", "-c", "-overlay", ovj, "-trimpath", "-o", out]
    if b["race"]:
        cmd.append("-race")
    if b["tags"]:
        cmd += ["-tags", b["tags"]]
    if b["gcflags"]:
        cmd.append("-gcflags=" + b["gcflags"])
    cmd.append(".")
    r = subprocess.run(cmd, cwd=pkgdir, env=env, capture_output=True, text=True, errors="replace")
    if r.returncode != 0:
        log("BUILD FAIL %s %s:\n%s" % (adapter, bid, r.stderr[-1500:]))
        return None
    return out


# ----------------------------------------------------------------- job execution (Mac and pve01)
def parse_out(path):
    meta, order, files, res = None, None, None, []
    if not os.path.exists(path):
        return meta, order, files, res
    for ln in open(path, errors="replace"):
        ln = ln.strip()
        if not ln:
            continue
        try:
            o = json.loads(ln)
        except ValueError:
            continue
        if "meta" in o:
            meta = o["meta"]
        elif "order" in o:
            order, files = o["order"], o["files"]
        elif o.get("timeout"):
            res.append({"n": o["n"], "d": "TIMEOUT", "timeout": True, "f": (files[o["n"]] if files else "")})
        else:
            res.append(o)
    return meta, order, files, res


def crash_line(stderr):
    for ln in stderr.splitlines():
        if ln.startswith(("panic:", "fatal error:", "unexpected fault", "runtime: ", "SIGSEGV")) or "stack overflow" in ln:
            return norm(ln)[:160]
    tail = [l for l in stderr.splitlines() if l.strip()][-1:]
    return norm(tail[0])[:160] if tail else "exit"


def run_one(base, job, outp, rep):
    """One variant x target x order run, with crash/timeout recovery. Returns summary."""
    binp = os.path.join(base, job["bin"])
    env = dict(os.environ)
    env.update(job.get("env", {}))
    env["GOTRACEBACK"] = "single"
    env["ARCHDIFF_OUT"] = outp
    args = dict(job["args"])
    corpus = args.get("corpus")
    if corpus and not os.path.isabs(corpus):
        args["corpus"] = os.path.join(base, corpus)
    if "out" in args and not os.path.isabs(args["out"]):
        args["out"] = os.path.join(base, args["out"])
    summ = dict(rc=0, race=False, crashes=0, timeouts=0)
    start = 0
    total = None
    stderr_all = ""
    while True:
        a = dict(args, start=str(start))
        env["ARCHDIFF_ARGS"] = ";".join("%s=%s" % kv for kv in a.items())
        cmd = list(job.get("wrap", [])) + list(job.get("prefix", [])) + [binp, "-test.run=^TestAdxRun$", "-test.count=1", "-test.timeout=0"]
        try:
            p = subprocess.run(cmd, env=env, capture_output=True, text=True, errors="replace", timeout=job.get("limit", 900), cwd=job.get("cwd") or base)
            rc, err = p.returncode, p.stderr
        except subprocess.TimeoutExpired as e:
            rc, err = 124, (e.stderr or b"").decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        stderr_all += err
        if "WARNING: DATA RACE" in err:
            summ["race"] = True
        if args.get("mode") != "run":
            summ["rc"] = rc
            summ["stderr"] = err[-400:]
            return summ
        meta, order, files, res = parse_out(outp)
        if order is None:
            summ["rc"] = rc
            summ["error"] = err[-600:]
            return summ
        total = len(order)
        dpos = sum(1 for r in res if "d" in r or r.get("timeout") or r.get("crash"))
        if dpos >= total:
            summ["rc"] = rc
            break
        if res and res[-1].get("timeout"):
            summ["timeouts"] += 1
            start = dpos
            continue
        idx = order[dpos]
        summ["crashes"] += 1
        with open(outp, "a") as f:
            f.write(json.dumps({"n": idx, "f": files[idx], "d": "CRASH:" + crash_line(err), "crash": 1, "t": job["args"].get("t")}) + "\n")
        start = dpos + 1
        if start >= total:
            break
    summ["stderr_tail"] = stderr_all[-300:]
    return summ


def exec_jobs(base, jobs, cores_wrap=None, workers=1):
    outdir = os.path.join(base, "out")
    os.makedirs(outdir, exist_ok=True)

    def one(job):
        if cores_wrap:
            job = dict(job, wrap=cores_wrap)
        reps = []
        for rep in range(job.get("reps", 1)):
            ext = "jsonl" if job["args"].get("mode") == "run" else "json"
            outp = os.path.join(outdir, "%s.%d.%s" % (job["id"], rep, ext))
            if os.path.exists(outp):
                os.remove(outp)
            reps.append(run_one(base, job, outp, rep))
        return job["id"], reps

    if workers <= 1 or len(jobs) <= 1:
        return dict(one(j) for j in jobs)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        return dict(ex.map(one, jobs))


def pve_cores():
    return "0-1" if not os.path.exists("/root/wave4/done") else "0-3"


def cmd_remote_batch(base, jobsf):
    jobs = json.load(open(jobsf))
    wrap = ["nice", "-n", "19", "taskset", "-c", pve_cores()]
    s = exec_jobs(base, jobs, wrap, workers=2 if pve_cores() == "0-1" else 4)
    json.dump(s, open(os.path.join(base, "summaries.json"), "w"))


# ----------------------------------------------------------------- execution hosts
def log(m):
    print(m, flush=True)


class Exec:
    def __init__(self, work, runid):
        self.work, self.runid = work, runid
        self.remote = "%s/%s" % (PVE_ROOT, runid)
        self.pve_ok = None
        self.synced = set()

    def pve_available(self):
        if self.pve_ok is None:
            r = sh(["ssh", "-o", "ConnectTimeout=8", "-o", "BatchMode=yes", PVE, "echo ok"])
            self.pve_ok = r.returncode == 0 and "ok" in r.stdout
        return self.pve_ok

    def run(self, jobs):
        """Run jobs on their hosts; returns {jobid: [summary per rep]}; outputs land in work/out."""
        local = [j for j in jobs if VARIANTS[j["variant"]]["host"] == "mac"]
        pve = [j for j in jobs if VARIANTS[j["variant"]]["host"] == "pve"]
        res = {}
        th = None
        if pve and self.pve_available():
            box = {}
            th = threading.Thread(target=lambda: box.update(self._run_pve(pve)))
            th.start()
        wrap = ["nice", "-n", "19"]
        res.update(exec_jobs(self.work, local, wrap, workers=1))
        if th:
            th.join()
            res.update(box)
        return res

    def _run_pve(self, jobs):
        w, rr = self.work, self.remote
        need_bins = sorted(set(j["bin"] for j in jobs))
        need_cor = sorted(set(j["args"]["corpus"] for j in jobs if j["args"].get("mode") == "run"))
        sh(["ssh", PVE, "mkdir -p %s/bin %s/corpus %s/out" % (rr, rr, rr)])
        for b in need_bins:
            sh(["rsync", "-a", os.path.join(w, b), "%s:%s/bin/" % (PVE, rr)])
        for c in need_cor:
            sh(["ssh", PVE, "mkdir -p %s/%s" % (rr, c)])
            sh(["rsync", "-a", "--delete", os.path.join(w, c) + "/", "%s:%s/%s/" % (PVE, rr, c)])
        jf = os.path.join(w, "jobs-%s.json" % hashlib.sha1(json.dumps([j["id"] for j in jobs]).encode()).hexdigest()[:8])
        json.dump(jobs, open(jf, "w"))
        sh(["rsync", "-a", os.path.join(HERE, "archdiff.py"), jf, "%s:%s/" % (PVE, rr)])
        r = sh(["ssh", PVE, "cd %s && rm -f summaries.json out/* && python3 archdiff.py remote-batch %s %s" % (rr, rr, os.path.basename(jf))])
        if r.returncode != 0:
            log("remote-batch failed: " + r.stderr[-400:])
        sh(["rsync", "-a", "%s:%s/out/" % (PVE, rr), os.path.join(w, "out") + "/"])
        for j in jobs:
            if j["args"].get("mode") == "prepare":
                os.makedirs(os.path.join(w, j["args"]["corpus"]), exist_ok=True)
                sh(["rsync", "-a", "%s:%s/%s/" % (PVE, rr, j["args"]["corpus"]), os.path.join(w, j["args"]["corpus"]) + "/"])
        sh(["rsync", "-a", "%s:%s/summaries.json" % (PVE, rr), os.path.join(w, "summaries-pve.json")])
        try:
            return json.load(open(os.path.join(w, "summaries-pve.json")))
        except Exception:
            return {}

    def cleanup(self):
        if self.pve_ok:
            sh(["ssh", PVE, "rm -rf %s" % self.remote])


# ----------------------------------------------------------------- orchestration helpers
def mkjob(jid, vname, adapter, target, binfile, order="fwd", reps=1, only=None, k=3):
    v = VARIANTS[vname]
    slow = v["build"]["race"] or "-N" in v["build"]["gcflags"]
    args = dict(mode="run", t=target, corpus="corpus/%s/%s" % (adapter, target), k=str(k), order=order, seed="7",
                to="240" if slow else "60")
    if only:
        args["only"] = only
    return dict(id=jid, variant=vname, bin="bin/" + binfile, env=v["env"], prefix=v.get("prefix", []), args=args, reps=reps,
                limit=1800 if slow else 900)


def load_spec(adapter):
    return json.load(open(os.path.join(HERE, "adapters", adapter, "target.json")))


def resolve_src(spec, target):
    out = []
    for p in spec.get("src", {}).get(target, spec.get("src", {}).get("*", [])):
        out.append(p if os.path.isabs(p) else os.path.join(REPO, p))
    return [p for p in out if os.path.exists(p)]


def read_run(work, jid, rep=0):
    return parse_out(os.path.join(work, "out", "%s.%d.jsonl" % (jid, rep)))


class Session:
    """Builds, prepares corpora and runs a set of variants for one adapter."""

    def __init__(self, adapter, work, profile="quick", variants=None, muts=24, maxin=4000, runid=None, src_override=None):
        global BASE
        self.adapter, self.work = adapter, work
        self.spec = load_spec(adapter)
        if src_override:
            self.spec.setdefault("src", {})["*"] = src_override
        want0 = variants or PROFILES[profile]
        BASE = self.spec.get("base") or ("lin-amd64" if profile == "linux" else "mac-arm64")
        self.muts, self.maxin = muts, maxin
        os.makedirs(work, exist_ok=True)
        self.ex = Exec(work, runid or ("%s-%d" % (adapter, int(time.time()))))
        want = [v for v in want0 if not self.spec.get("goos") or VARIANTS[v]["build"]["goos"] == self.spec["goos"]]
        if BASE not in want:
            want = [BASE] + want
        self.notrun = {}
        self.bins = {}
        for v in want:
            if VARIANTS[v]["host"] == "pve" and not self.ex.pve_available():
                self.notrun[v] = "pve01 unreachable"
                continue
            b = VARIANTS[v]["build"]
            if build_id(b) not in self.bins:
                self.bins[build_id(b)] = build_bin(adapter, self.spec, b, work, log)
            if not self.bins[build_id(b)]:
                self.notrun[v] = "build failed"
        self.variants = [v for v in want if v not in self.notrun]
        self.targets = []
        self.prepared = {}

    def binfile(self, v):
        return os.path.basename(self.bins[build_id(VARIANTS[v]["build"])])

    def list_targets(self):
        j = dict(id="list", variant=BASE, bin="bin/" + self.binfile(BASE), env=VARIANTS[BASE]["env"], prefix=VARIANTS[BASE].get("prefix", []), args=dict(mode="list"), reps=1)
        self.ex.run([j])
        return json.load(open(os.path.join(self.work, "out", "list.0.json")))

    def prepare(self, targets):
        for t in targets:
            src = ":".join(resolve_src(self.spec, t))
            cdir = os.path.join(self.work, "corpus", self.adapter, t)
            shutil.rmtree(cdir, ignore_errors=True)
            j = dict(id="prep-" + t, variant=BASE, bin="bin/" + self.binfile(BASE), env={}, prefix=VARIANTS[BASE].get("prefix", []), reps=1,
                     args=dict(mode="prepare", t=t, src=src, out="corpus/%s/%s" % (self.adapter, t), corpus="corpus/%s/%s" % (self.adapter, t),
                               muts=str(self.muts), maxin=str(self.maxin)))
            if VARIANTS[BASE]["host"] == "pve":
                # sources live on the Mac: ship them, prepare on pve01, pull the corpus back
                sh(["ssh", PVE, "mkdir -p %s/srcs" % self.ex.remote])
                rs = []
                for i, sp in enumerate(resolve_src(self.spec, t)):
                    sh(["rsync", "-a", sp, "%s:%s/srcs/s%d" % (PVE, self.ex.remote, i)] if os.path.isdir(sp) else ["rsync", "-a", sp, "%s:%s/srcs/s%d" % (PVE, self.ex.remote, i)])
                    rs.append("srcs/s%d" % i)
                j["args"]["src"] = ":".join(os.path.join(self.ex.remote, r) for r in rs)
            self.ex.run([j])
            self.prepared[t] = json.load(open(os.path.join(self.work, "out", "prep-%s.0.json" % t)))

    def sweep(self, targets, tag="s", variants=None):
        jobs = []
        for t in targets:
            for v in (variants or self.variants):
                for o in ORDERS:
                    jobs.append(mkjob("%s.%s.%s.%s" % (tag, t, v, o), v, self.adapter, t, self.binfile(v), order=o))
        summ = self.ex.run(jobs)
        data = {}
        for j in jobs:
            meta, order, files, res = read_run(self.work, j["id"])
            d = data.setdefault(j["args"]["t"], {}).setdefault(j["variant"], {})
            d[j["args"]["order"]] = dict(meta=meta, res={r["f"]: r for r in res if "f" in r and r.get("f")}, summ=summ.get(j["id"], [{}])[0])
        return data


# ----------------------------------------------------------------- analysis
def status_of(vdata, f):
    digs, u = [], 0
    for o in ORDERS:
        r = vdata.get(o, {}).get("res", {}).get(f)
        if r is None:
            continue
        digs.append(r["d"])
        u |= 1 if r.get("u") else 0
    if not digs:
        return None
    if len(set(digs)) == 1 and not u:
        return ("stable", digs[0])
    return ("unstable", tuple(sorted(set(digs))))


def analyze(data, target, variants, cap_per_sig=3, cap_total=16):
    bdata = data[target].get(BASE, {})
    files = sorted(set(f for o in bdata.values() for f in o["res"]))
    cands = {}
    depth_ok = 0
    for f in files:
        st = {v: status_of(data[target].get(v, {}), f) for v in variants}
        st = {v: s for v, s in st.items() if s}
        b = st.get(BASE)
        if b and b[0] == "stable":
            r = bdata.get("fwd", {}).get("res", {}).get(f, {})
            any_dp = any(x.get("dp") for o in bdata.values() for x in o["res"].values())
            depth_ok += 1 if (r.get("dp") if any_dp else not r.get("e")) else 0
        unst = sorted(v for v, s in st.items() if s[0] == "unstable")
        div = sorted(v for v, s in st.items() if s[0] == "stable" and b and b[0] == "stable" and s[1] != b[1])
        if unst or div:
            cands[f] = dict(unstable=unst, diverging=div)
    return dict(files=len(files), depth=depth_ok / max(1, len(files)), cands=cands)


def select_cands(corpus_dir, cands):
    groups = {}
    for f, c in cands.items():
        groups.setdefault((tuple(c["unstable"]), tuple(c["diverging"])), []).append(f)
    sel = []
    for sig, fs in sorted(groups.items()):
        fs.sort(key=lambda x: (os.path.getsize(os.path.join(corpus_dir, x)), x))
        sel += fs[:2]
    return sel[:8]


# ----------------------------------------------------------------- confirm + classify
def kinds_of(res):
    return {x[0]: x[1] for x in (res.get("x") or [])}


def fields_diff(ra, rb):
    """labels (with occurrence index) whose hash differs between two results."""
    def idx(r):
        seen, out = {}, {}
        for lab, kind, h, prev in (r.get("x") or []):
            n = seen.get(lab, 0)
            seen[lab] = n + 1
            out[(lab, n)] = (kind, h, prev)
        return out
    a, b = idx(ra), idx(rb)
    out = []
    for k in sorted(set(a) | set(b)):
        if a.get(k, (0, 0))[1] != b.get(k, (0, 0))[1]:
            out.append((k, a.get(k), b.get(k)))
    return out


DIG = re.compile(r"\d{6,}")


def artifact_equal(d):
    for k, a, b in d:
        if k[0].startswith(("env.", "time.")):
            continue
        if not a or not b:
            return False
        if "f" in (a[0], b[0]):
            return False  # amendment A1: float fields are never harness artifacts
        if DIG.sub("#", norm(a[2])) != DIG.sub("#", norm(b[2])):
            return False
    return True


def num(s):
    try:
        return float(s.strip('"'))
    except Exception:
        return None


def confirm_and_classify(sess, target, cands_sel, an):
    w = sess.work
    corpus = os.path.join(w, "corpus", sess.adapter, target)
    jobs = []
    for ci, f in enumerate(cands_sel):
        c = an["cands"][f]
        for v in sess.variants:
            key = v in (BASE, "mac-arm64-p1", "mac-arm64-pN", "lin-amd64", "lin-amd64-p1")
            reps = 20 if ((v in c["unstable"] or (key and c["unstable"])) and ci < 4) else (6 if v in c["unstable"] else 3)
            jobs.append(mkjob("iso.%s.%s.%s" % (target, v, f), v, sess.adapter, target, sess.binfile(v), only=f, reps=reps))
    summ = sess.ex.run(jobs)
    out = []
    for f in cands_sel:
        c = an["cands"][f]
        iso, race = {}, {}
        for v in sess.variants:
            jid = "iso.%s.%s.%s" % (target, v, f)
            runs = []
            for rep in range(len(summ.get(jid, []))):
                meta, order, files, res = read_run(w, jid, rep)
                for r in res:
                    runs.append(r)
            iso[v] = runs
            race[v] = any(s.get("race") for s in summ.get(jid, []))
        cls, ev = classify(sess, target, f, c, iso, race)
        out.append(dict(file=f, size=os.path.getsize(os.path.join(corpus, f)), unstable=c["unstable"], diverging=c["diverging"],
                        cls=cls, evidence=ev, iso_digests={v: sorted(set(r["d"] for r in rs)) for v, rs in iso.items()}))
    return out


def classify(sess, target, f, c, iso, race):
    V = set(sess.variants)
    ev = []
    digs = {v: [r["d"] for r in rs] for v, rs in iso.items()}
    ustab = lambda v: v in digs and digs[v] and len(set(digs[v])) == 1 and not any(r.get("u") for r in iso[v])
    first = lambda v: iso[v][0] if iso.get(v) else {}
    # C1 perf artifact: only slow variants crash/time out
    bad = [v for v in V if digs.get(v) and any(d == "TIMEOUT" or d.startswith("CRASH") for d in digs[v])]
    if bad and all(("race" in v or "nol" in v) for v in bad) and (not c["diverging"] or set(c["diverging"]) <= set(bad)):
        return "C1 perf-artifact", ["timeout/crash only in %s" % bad]
    # C2 data race
    rv = [v for v in V if race.get(v)]
    if rv:
        return "C2 data-race", ["DATA RACE reported by %s" % rv]
    p1 = [v for v in V if v.endswith("-p1")]
    pn = [v for v in V if v in ("mac-arm64", "mac-arm64-pN")]
    unstable_alone = [v for v in V if v in digs and digs[v] and not ustab(v)]
    if unstable_alone:
        stable_p1 = [v for v in p1 if ustab(v) and len(digs[v]) >= 20]  # amendment A2
        if stable_p1 and any(v in unstable_alone for v in pn):
            return "C2 data-race", ["unstable at default/GOMAXPROCS=8 (%s), stable at GOMAXPROCS=1 (%s), no -race report" % (
                [v for v in pn if v in unstable_alone], stable_p1)]
    # C3 state leak: unstable in the corpus run but stable when run alone
    leak = [v for v in c["unstable"] if ustab(v)]
    if leak and not unstable_alone:
        return "C3 state-leak/uninitialised", ["unstable in corpus runs for %s but stable alone (order/heap-history dependent)" % leak]
    if "mac-arm64-gc1" in V and ustab("mac-arm64-gc1") and ustab(BASE) and digs["mac-arm64-gc1"][0] != digs[BASE][0]:
        return "C3 state-leak/uninitialised", ["GOGC=1 changes the result of the same binary"]
    # C4 / C5 nondeterminism at GOMAXPROCS=1
    if unstable_alone:
        at1 = [v for v in p1 if v in unstable_alone]
        if at1 or not p1:
            kind = permutation_or_float(sess, target, f)
            if kind:
                return "C4 map-order/unspecified-order", ["nondeterministic single-threaded; %s" % kind]
            return "C5 nondet-single-thread-other", ["nondeterministic single-threaded, not a permutation/float"]
        return "C10 unclassified", ["unstable alone in %s only" % unstable_alone]
    # stable divergences
    b = digs.get(BASE, [None])[0]
    if b is None:
        return "C10 unclassified", ["no baseline"]
    dv = [v for v in V if v != BASE and ustab(v) and digs[v][0] != b]
    ev.append("stable alone; differs from %s in %s" % (BASE, sorted(dv)))
    if not dv:
        return "C10 unclassified", ev + ["divergence vanished on isolated replay"]
    dfields = []
    for v in dv:
        dfields = fields_diff(first(BASE), first(v))
        if dfields:
            break
    if dfields and artifact_equal(dfields):
        return "C0 harness-artifact", ev + ["diverging fields equal after normalisation: %s" % [k for k, _, _ in dfields]]
    eq = lambda v: v in V and ustab(v) and digs[v][0] == b
    # C6
    for pair in (("mac-arm64", "mac-arm64-purego", "mac-arm64-nol"), ("lin-amd64", "lin-amd64-purego", "lin-amd64-nol")):
        base, alt, nol = pair
        if base in V and alt in V and ustab(base) and ustab(alt) and digs[base][0] != digs[alt][0] and (nol not in V or digs[nol][0] == digs[base][0]):
            return "C6 assembly-vs-generic", ev + ["%s != %s, %s agrees with %s" % (base, alt, nol, base)]
    for alt in ("mac-arm64-cpuoff", "lin-amd64-cpuoff"):
        if alt in V and ustab(alt):
            bb = BASE if alt.startswith("mac") else "lin-amd64"
            if bb in V and ustab(bb) and digs[alt][0] != digs[bb][0]:
                return "C6 assembly-vs-generic", ev + ["%s != %s (cpu features off)" % (alt, bb)]
    # C7 float
    kinds = set()
    for k, a, bb in dfields:
        kinds.add((a or bb)[0])
    isfloat = bool(dfields) and kinds <= {"f"}
    if not isfloat and dfields and all(num((a or ['', '', ''])[2]) is not None and num((bb or ['', '', ''])[2]) is not None for k, a, bb in dfields):
        isfloat = all(abs(num(a[2]) - num(bb[2])) <= 1e-6 * max(abs(num(a[2])), abs(num(bb[2])), 1e-300) for k, a, bb in dfields)
    if isfloat:
        fma_side = {v for v in dv if v.startswith("mac-arm64") or v.endswith("-v3")}
        if "lin-amd64" in V and "lin-amd64-v3" in V and ustab("lin-amd64") and ustab("lin-amd64-v3") and digs["lin-amd64"][0] != digs["lin-amd64-v3"][0]:
            return "C7 float/FMA", ev + ["amd64 v1 != amd64 v3 (FMA enabled)"]
        if "mac-amd64-rosetta" in V and ustab("mac-amd64-rosetta") and digs["mac-amd64-rosetta"][0] != b and all(
                v == "mac-amd64-rosetta" or v.startswith("lin-amd64") and not v.endswith("v3") for v in dv if not v.endswith("v3")):
            return "C7 float/FMA", ev + ["arm64 (fusing) differs from amd64 v1 (non-fusing); float fields %s" % [k for k, _, _ in dfields]]
        return "C7 float/other", ev + ["float fields differ: %s" % [k for k, _, _ in dfields]]
    # C8 optimisation dependent
    for base, nol in (("mac-arm64", "mac-arm64-nol"), ("lin-amd64", "lin-amd64-nol")):
        if base in V and nol in V and ustab(base) and ustab(nol) and digs[base][0] != digs[nol][0]:
            return "C8 optimisation-dependent", ev + ["%s != %s" % (base, nol)]
    return "C9 arch/os-specific", ev + ["differs only across GOARCH/GOOS with equal flags: %s" % sorted(dv)]


def permutation_or_float(sess, target, f):
    """Run `show` k=20 on the Mac p1 variant; True-ish if differing values are permutations or tiny float deltas."""
    v = "mac-arm64-p1" if "mac-arm64-p1" in sess.variants else BASE
    jid = "show.%s.%s" % (target, f)
    j = dict(id=jid, variant=v, bin="bin/" + sess.binfile(v), env=VARIANTS[v]["env"], prefix=[], reps=1,
             args=dict(mode="show", t=target, corpus="corpus/%s/%s/%s" % (sess.adapter, target, f), k="20"))
    exec_jobs(sess.work, [j])
    try:
        runs = json.load(open(os.path.join(sess.work, "out", jid + ".0.json")))
    except Exception:
        return ""
    byfield = {}
    for run in runs:
        for i, (lab, kind, full) in enumerate(run):
            byfield.setdefault((lab, i), (kind, set()))[1].add(full)
    why = []
    for (lab, i), (kind, vals) in byfield.items():
        if len(vals) < 2:
            continue
        vals = sorted(vals)
        toks = [sorted(re.split(r"[,;\s]+", x)) for x in vals]
        if all(t == toks[0] for t in toks):
            why.append("field %s: values are permutations of each other" % lab)
        elif kind == "f":
            nums = [num(x) for x in vals]
            if None not in nums and max(abs(x - nums[0]) for x in nums) <= 1e-9 * max(abs(x) for x in nums):
                why.append("field %s: float values within 1e-9 relative" % lab)
    return "; ".join(why)


# ----------------------------------------------------------------- minimisation
def eval_batch(sess, target, cands, variants, tag, reps=1):
    """Run each candidate (bytes) on each variant; returns [ {variant: [(digest,u)...]} per candidate ]."""
    cdir = os.path.join(sess.work, "corpus", sess.adapter, "min-" + tag)
    shutil.rmtree(cdir, ignore_errors=True)
    os.makedirs(cdir)
    names = []
    for i, c in enumerate(cands):
        n = "c%04d.in" % i
        open(os.path.join(cdir, n), "wb").write(c)
        names.append(n)
    jobs = []
    for v in variants:
        j = mkjob("min.%s.%s" % (tag, v), v, sess.adapter, target, sess.binfile(v), reps=reps)
        j["args"]["corpus"] = "corpus/%s/min-%s" % (sess.adapter, tag)
        jobs.append(j)
    summ = sess.ex.run(jobs)
    out = [dict() for _ in cands]
    for v in variants:
        for rep in range(len(summ.get("min.%s.%s" % (tag, v), []))):
            _, _, _, res = read_run(sess.work, "min.%s.%s" % (tag, v), rep)
            by = {r["f"]: r for r in res if r.get("f")}
            for i, n in enumerate(names):
                r = by.get(n)
                out[i].setdefault(v, []).append((r["d"], r.get("u", 0)) if r else ("MISSING", 0))
    return out


def make_pred(kind, vA, vB):
    def pred(r):
        a = r.get(vA, [])
        if not a or any(d in ("MISSING", "TIMEOUT") or d.startswith("CRASH") for d, _ in a):
            return False
        if kind == "pair":
            b = r.get(vB, [])
            if not b or any(d in ("MISSING", "TIMEOUT") or d.startswith("CRASH") for d, _ in b):
                return False
            return len(set(d for d, _ in a)) == 1 and len(set(d for d, _ in b)) == 1 and not any(u for _, u in a + b) and a[0][0] != b[0][0]
        return len(set(d for d, _ in a)) > 1 or any(u for _, u in a)
    return pred


def minimize(sess, target, fname, kind, vA, vB, tag, max_rounds=12, max_cands=400):
    data = open(os.path.join(sess.work, "corpus", sess.adapter, target, fname), "rb").read()
    vs = [vA] + ([vB] if kind == "pair" else [])
    reps = 1 if kind == "pair" else 4
    pred = make_pred(kind, vA, vB)
    r0 = eval_batch(sess, target, [data], vs, tag + "0", reps)[0]
    if not pred(r0):
        return dict(ok=False, note="not reproducible in batch mode", size=len(data), orig=len(data))
    cur, n, rounds, evals = data, 2, 0, 1
    while rounds < max_rounds and len(cur) > 1:
        rounds += 1
        size = max(1, len(cur) // n)
        cands, seen = [], set()
        for i in range(0, len(cur), size):
            c = cur[:i] + cur[i + size:]
            if c and c not in seen and c != cur:
                seen.add(c)
                cands.append(c)
        cands = cands[:max_cands]
        res = eval_batch(sess, target, cands, vs, "%s%d" % (tag, rounds), reps)
        evals += len(cands)
        good = [c for c, r in zip(cands, res) if pred(r)]
        if good:
            cur = min(good, key=len)
            n = max(n - 1, 2)
        elif n >= len(cur):
            break
        else:
            n = min(len(cur), n * 2, max_cands)
    # byte simplification (one batch)
    cands = []
    for i in range(min(len(cur), 200)):
        for rep in (0, 0x61):
            if cur[i] != rep:
                cands.append(cur[:i] + bytes([rep]) + cur[i + 1:])
    if cands:
        res = eval_batch(sess, target, cands[:max_cands], vs, tag + "s", reps)
        for c, r in zip(cands, res):
            if pred(r):
                cur = c
                break
    return dict(ok=True, orig=len(data), size=len(cur), rounds=rounds, evals=evals, hex=cur[:200].hex(), repr=repr(cur[:120]))


# ----------------------------------------------------------------- run / report
def variant_stats(data, target, variants):
    st = {}
    for v in variants:
        d = data[target].get(v, {})
        inst = crashes = 0
        files = set(f for o in d.values() for f in o["res"])
        for f in files:
            s = status_of(d, f)
            if s and s[0] == "unstable":
                inst += 1
            for o in d.values():
                dg = o["res"].get(f, {}).get("d", "")
                if dg.startswith("CRASH") or dg == "TIMEOUT":
                    crashes += 1
        st[v] = dict(unstable=inst, crash_or_timeout=crashes)
    return st


def do_run(args, sess=None, confirm=True, quiet=False):
    t0 = time.time()
    work = args.work or os.path.join("/tmp", "archdiff-" + args.adapter)
    sess = sess or Session(args.adapter, work, args.profile, args.variants.split(",") if args.variants else None, args.muts, args.maxin,
                           src_override=(args.src.split(":") if getattr(args, "src", None) else None))
    targets = args.targets.split(",") if args.targets else sess.list_targets()
    targets = [t for t in targets if not (args.skip and re.search(args.skip, t))]
    if not getattr(sess, "prepared", None) or any(t not in sess.prepared for t in targets):
        sess.prepare([t for t in targets if t not in sess.prepared])
    data = sess.sweep(targets, tag="s%d" % int(time.time()))
    report = dict(adapter=sess.adapter, profile=args.profile, variants=sess.variants, not_run=sess.notrun, targets={})
    for t in targets:
        an = analyze(data, t, sess.variants)
        entry = dict(inputs=an["files"], seeds=sess.prepared[t], depth=round(an["depth"], 3), candidates=len(an["cands"]),
                     variant_stats=variant_stats(data, t, sess.variants), findings=[])
        by_var = {}
        for f, c in an["cands"].items():
            for v in c["unstable"]:
                by_var.setdefault("unstable:" + v, 0)
                by_var["unstable:" + v] += 1
            for v in c["diverging"]:
                by_var.setdefault("diverge:" + v, 0)
                by_var["diverge:" + v] += 1
        entry["flag_counts"] = by_var
        if confirm and an["cands"]:
            cdir = os.path.join(sess.work, "corpus", sess.adapter, t)
            sel = select_cands(cdir, an["cands"])
            fnd = confirm_and_classify(sess, t, sel, an)
            for i, f in enumerate(fnd[:4]):
                cls = f["cls"]
                if cls.startswith(("C6", "C7", "C8", "C9")) and f["diverging"]:
                    f["min"] = minimize(sess, t, f["file"], "pair", BASE, f["diverging"][0], "m%s%d" % (t[:6].replace("-", ""), i))
                elif cls.startswith(("C4", "C5")):
                    f["min"] = minimize(sess, t, f["file"], "unstable", "mac-arm64-p1" if "mac-arm64-p1" in sess.variants else BASE, None, "m%s%d" % (t[:6].replace("-", ""), i), max_rounds=6)
            entry["findings"] = fnd
        report["targets"][t] = entry
        if not quiet:
            log("  %-22s inputs=%-4d depth=%.2f flagged=%-3d %s" % (t, an["files"], an["depth"], len(an["cands"]),
                                                               sorted(set(f["cls"] for f in entry["findings"]))))
    report["seconds"] = round(time.time() - t0, 1)
    json.dump(report, open(os.path.join(sess.work, "report-%s.json" % sess.adapter), "w"), indent=1)
    return report, sess


EXPECT = {"p1-fma": "C7", "p2-maporder": "C4", "p3-race": "C2", "p4-uninit": "C3", "p5-asm": "C6"}


def cmd_validate(args):
    work = args.work or "/tmp/archdiff-validate"
    a = argparse.Namespace(adapter="planted", work=work, profile=args.profile, variants=None, muts=args.muts, maxin=args.maxin,
                           targets=None, skip=None)
    log("== full pass with confirm/classify/minimise (%s)" % args.profile)
    rep, sess = do_run(a, confirm=True)
    verdict = {"classification": {}, "controls": {}, "detect_rate": {}, "not_run": rep["not_run"]}
    for t, exp in EXPECT.items():
        got = sorted(set(f["cls"].split()[0] for f in rep["targets"][t]["findings"]))
        verdict["classification"][t] = dict(expected=exp, got=got, correct=exp in got)
    ctl_flags = {t: e["candidates"] for t, e in rep["targets"].items() if t.startswith("ctl-")}
    log("== %d extra detection sweeps (Mac variants, planted targets)" % args.sweeps)
    hits = {t: 0 for t in EXPECT}
    quick = [v for v in sess.variants if VARIANTS[v]["host"] == "mac" and "race" not in v]
    for i in range(args.sweeps):
        sw = sess.sweep(list(EXPECT), tag="v%d" % i, variants=quick)
        for t in sw:
            if analyze(sw, t, quick)["cands"]:
                hits[t] += 1
    controls = [t for t in rep["targets"] if t.startswith("ctl-")]
    log("== 2 more full-matrix control runs")
    for i in range(2):
        sw = sess.sweep(controls, tag="c%d" % i)
        for t in sw:
            ctl_flags[t] = ctl_flags.get(t, 0) + len(analyze(sw, t, sess.variants)["cands"])
    verdict["detect_rate"] = {t: "%d/%d" % (hits[t], args.sweeps) for t in hits}
    verdict["controls"] = ctl_flags
    verdict["controls_silent"] = all(v == 0 for v in ctl_flags.values())
    verdict["overall"] = dict(
        V1=all(hits[t] >= args.sweeps * 0.9 for t in ("p2-maporder", "p3-race", "p4-uninit")) and all(rep["targets"][t]["candidates"] > 0 for t in EXPECT),
        V2=sum(1 for v in verdict["classification"].values() if v["correct"]) >= 4,
        V3=verdict["controls_silent"])
    json.dump(verdict, open(os.path.join(work, "validation.json"), "w"), indent=1)
    print(json.dumps(verdict, indent=1))
    sess.ex.cleanup()


def cmd_run(args):
    rep, sess = do_run(args, confirm=not args.no_confirm)
    write_md(rep, os.path.join(sess.work, "report-%s.md" % args.adapter))
    if not args.keep_remote:
        sess.ex.cleanup()
    log("report: %s" % os.path.join(sess.work, "report-%s.md" % args.adapter))


def write_md(rep, path):
    L = ["# archdiff report: %s" % rep["adapter"], "", "profile `%s`; variants run: %s" % (rep["profile"], ", ".join(rep["variants"])),
         "NOT RUN: %s" % (rep["not_run"] or "none"), "", "| target | inputs | depth | flagged | classes |", "|---|---|---|---|---|"]
    for t, e in rep["targets"].items():
        L.append("| %s | %d | %.2f | %d | %s |" % (t, e["inputs"], e["depth"], e["candidates"], ", ".join(sorted(set(f["cls"] for f in e["findings"]))) or "-"))
    for t, e in rep["targets"].items():
        for f in e["findings"]:
            L += ["", "### %s / %s  %s" % (t, f["file"], f["cls"]), "unstable=%s diverging=%s size=%d" % (f["unstable"], f["diverging"], f["size"]),
                  "evidence: " + "; ".join(f["evidence"]), "min: %s" % f.get("min", "-")]
    open(path, "w").write("\n".join(L) + "\n")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--adapter", required=True)
    r.add_argument("--profile", default="quick", choices=list(PROFILES))
    r.add_argument("--variants")
    r.add_argument("--targets")
    r.add_argument("--skip")
    r.add_argument("--src", help="colon-separated seed paths replacing the adapter default")
    r.add_argument("--work")
    r.add_argument("--muts", type=int, default=24)
    r.add_argument("--maxin", type=int, default=4000)
    r.add_argument("--no-confirm", action="store_true")
    r.add_argument("--keep-remote", action="store_true")
    v = sub.add_parser("validate")
    v.add_argument("--profile", default="full", choices=list(PROFILES))
    v.add_argument("--work")
    v.add_argument("--muts", type=int, default=10)
    v.add_argument("--maxin", type=int, default=120)
    v.add_argument("--sweeps", type=int, default=10)
    rb = sub.add_parser("remote-batch")
    rb.add_argument("base")
    rb.add_argument("jobs")
    a = ap.parse_args()
    if a.cmd == "run":
        cmd_run(a)
    elif a.cmd == "validate":
        cmd_validate(a)
    else:
        cmd_remote_batch(a.base, a.jobs)


if __name__ == "__main__":
    main()
