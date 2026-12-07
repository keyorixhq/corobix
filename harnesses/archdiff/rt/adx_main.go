package adxrt

// Runner side of the archdiff runtime. Injected next to adx_rt.go as
// zz_adx_main_test.go; driven by environment variables:
//
//	ARCHDIFF_ARGS  k=v;k=v;...   (mode=list|prepare|run|show, t=<target>, ...)
//	ARCHDIFF_OUT   output file (JSON lines for run, JSON object otherwise)

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type adxTarget struct {
	name   string
	seeds  func(tb testing.TB) [][]byte
	fn     func([]byte, *AdxD)
	framed bool
}

var adxTargets = map[string]*adxTarget{}

// AdxFramed declares that a target's input is AdxFrames-encoded, so the mutator
// mutates each frame separately instead of breaking the length prefixes.
func AdxFramed(name string) { adxTargets[name].framed = true }

// AdxRegister registers a harness adapter. fn must put everything observable
// about the call on d and must not keep state between calls.
func AdxRegister(name string, seeds func(tb testing.TB) [][]byte, fn func(in []byte, d *AdxD)) {
	adxTargets[name] = &adxTarget{name: name, seeds: seeds, fn: fn}
}

func adxParseArgs(raw string) map[string]string {
	m := map[string]string{}
	for _, kv := range strings.Split(raw, ";") {
		if i := strings.IndexByte(kv, '='); i > 0 {
			m[kv[:i]] = kv[i+1:]
		}
	}
	return m
}

func adxInt(a map[string]string, k string, def int) int {
	if v, ok := a[k]; ok {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

type adxRes struct {
	T  string      `json:"t"`
	N  int         `json:"n"`
	F  string      `json:"f"`
	D  string      `json:"d"`
	E  int         `json:"e,omitempty"`
	Dp int         `json:"dp,omitempty"`
	U  int         `json:"u,omitempty"`
	Ns int64       `json:"ns"`
	X  [][4]string `json:"x,omitempty"`
	XA [][4]string `json:"xa,omitempty"`
	DA []string    `json:"da,omitempty"`
}

func adxFieldsOut(d *AdxD) [][4]string {
	out := make([][4]string, 0, len(d.fields))
	for _, f := range d.fields {
		out = append(out, [4]string{f.label, string(f.kind), fmt.Sprintf("%016x:%d", f.h, f.n), f.prev})
	}
	return out
}

func adxCall(tg *adxTarget, in []byte) (*AdxD, int64) {
	d := &AdxD{}
	arg := append([]byte(nil), in...)
	t0 := time.Now()
	func() {
		defer func() {
			if r := recover(); r != nil {
				d.panicked(r)
			}
		}()
		tg.fn(arg, d)
	}()
	ns := time.Since(t0).Nanoseconds()
	d.Bool("adx.inmut", !bytes.Equal(arg, in))
	return d, ns
}

func adxMeta() map[string]any {
	m := map[string]any{
		"goos": runtime.GOOS, "goarch": runtime.GOARCH, "go": runtime.Version(),
		"ncpu": runtime.NumCPU(), "gomaxprocs": runtime.GOMAXPROCS(0),
		"GOGC": os.Getenv("GOGC"), "GODEBUG": os.Getenv("GODEBUG"), "pid": os.Getpid(),
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "-gcflags", "-tags", "-race", "GOAMD64", "GOARM64", "CGO_ENABLED", "-trimpath":
				m[s.Key] = s.Value
			}
		}
	}
	return m
}

func adxOrder(n int, mode string, seed int) []int {
	o := make([]int, n)
	for i := range o {
		o[i] = i
	}
	switch mode {
	case "rev":
		for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
			o[i], o[j] = o[j], o[i]
		}
	case "shuf":
		r := &adxRng{s: uint64(seed) + 12345}
		for i := n - 1; i > 0; i-- {
			j := r.n(i + 1)
			o[i], o[j] = o[j], o[i]
		}
	}
	return o
}

func adxListInputs(dir string) []string {
	var names []string
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".in") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

var adxCur, adxDeadline atomic.Int64

// TestAdxRun is the single entry point of the runner binary.
func TestAdxRun(t *testing.T) {
	raw := os.Getenv("ARCHDIFF_ARGS")
	if raw == "" {
		t.Skip("ARCHDIFF_ARGS not set")
	}
	a := adxParseArgs(raw)
	outPath := os.Getenv("ARCHDIFF_OUT")
	switch a["mode"] {
	case "list":
		var names []string
		for n := range adxTargets {
			names = append(names, n)
		}
		sort.Strings(names)
		adxWriteJSON(outPath, names)
		return
	}
	tg := adxTargets[a["t"]]
	if tg == nil {
		t.Fatalf("unknown target %q", a["t"])
	}
	switch a["mode"] {
	case "prepare":
		adxPrepare(t, tg, a, outPath)
	case "show":
		adxShow(t, tg, a, outPath)
	case "run":
		adxRunCorpus(t, tg, a, outPath)
	default:
		t.Fatalf("bad mode %q", a["mode"])
	}
}

func adxWriteJSON(path string, v any) {
	b, _ := json.Marshal(v)
	_ = os.WriteFile(path, append(b, '\n'), 0o644)
}

func adxPrepare(t *testing.T, tg *adxTarget, a map[string]string, outPath string) {
	outDir := a["out"]
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	muts, maxin := adxInt(a, "muts", 24), adxInt(a, "maxin", 4000)
	var seeds [][]byte
	seen := map[string]bool{}
	add := func(b []byte, dst *[][]byte) {
		h := sha1.Sum(b)
		k := string(h[:])
		if seen[k] {
			return
		}
		seen[k] = true
		*dst = append(*dst, b)
	}
	if tg.seeds != nil {
		for _, s := range tg.seeds(t) {
			add(s, &seeds)
		}
	}
	nBuiltin := len(seeds)
	for _, src := range strings.Split(a["src"], ":") {
		if src == "" {
			continue
		}
		var files []string
		_ = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			n := d.Name()
			if strings.HasPrefix(n, ".") || strings.HasSuffix(n, ".go") || strings.HasSuffix(n, ".md") || strings.HasSuffix(n, ".log") {
				return nil
			}
			if fi, e := d.Info(); e != nil || fi.Size() > 1<<20 {
				return nil
			}
			files = append(files, p)
			return nil
		})
		sort.Strings(files)
		for _, p := range files {
			b, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			if in, ok := adxParseGoFuzz(b); ok {
				b = in
			}
			add(b, &seeds)
		}
	}
	if len(seeds) > maxin {
		seeds = seeds[:maxin]
	}
	all := append([][]byte(nil), seeds...)
	r := &adxRng{s: uint64(adxInt(a, "mseed", 20261107))}
	for j := 0; j < muts && len(all) < maxin && len(seeds) > 0; j++ {
		for _, s := range seeds {
			if len(all) >= maxin {
				break
			}
			add2 := adxMutateFor(tg, s, seeds, r)
			h := sha1.Sum(add2)
			if seen[string(h[:])] {
				continue
			}
			seen[string(h[:])] = true
			all = append(all, add2)
		}
	}
	for _, b := range all {
		h := sha1.Sum(b)
		if err := os.WriteFile(filepath.Join(outDir, hex.EncodeToString(h[:6])+".in"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	adxWriteJSON(outPath, map[string]int{"builtin": nBuiltin, "seeds": len(seeds), "total": len(all)})
}

func adxShow(t *testing.T, tg *adxTarget, a map[string]string, outPath string) {
	adxKeepFull = true
	in, err := os.ReadFile(a["corpus"])
	if err != nil {
		t.Fatal(err)
	}
	var runs [][][3]string
	for r := 0; r < adxInt(a, "k", 1); r++ {
		d, _ := adxCall(tg, in)
		var fl [][3]string
		for _, f := range d.fields {
			fl = append(fl, [3]string{f.label, string(f.kind), f.full})
		}
		runs = append(runs, fl)
	}
	adxWriteJSON(outPath, runs)
}

func adxRunCorpus(t *testing.T, tg *adxTarget, a map[string]string, outPath string) {
	dir := a["corpus"]
	files := adxListInputs(dir)
	if o := a["only"]; o != "" {
		files = []string{o}
	}
	k := adxInt(a, "k", 3)
	order := adxOrder(len(files), a["order"], adxInt(a, "seed", 1))
	start := adxInt(a, "start", 0)
	flag := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if start == 0 {
		flag |= os.O_TRUNC
	}
	out, err := os.OpenFile(outPath, flag, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	emit := func(v any) {
		b, _ := json.Marshal(v)
		out.Write(append(b, '\n'))
	}
	emit(map[string]any{"meta": adxMeta(), "target": tg.name})
	emit(map[string]any{"order": order, "files": files, "start": start})
	to := time.Duration(adxInt(a, "to", 60)) * time.Second
	adxCur.Store(-1)
	go func() {
		for {
			time.Sleep(300 * time.Millisecond)
			if dl := adxDeadline.Load(); dl != 0 && time.Now().UnixNano() > dl {
				b, _ := json.Marshal(map[string]any{"n": adxCur.Load(), "timeout": true})
				out.Write(append(b, '\n'))
				os.Exit(97)
			}
		}
	}()
	for pos := start; pos < len(order); pos++ {
		idx := order[pos]
		in, err := os.ReadFile(filepath.Join(dir, files[idx]))
		if err != nil {
			t.Fatal(err)
		}
		adxCur.Store(int64(idx))
		adxDeadline.Store(time.Now().Add(to).UnixNano())
		var first *AdxD
		var firstDig string
		res := adxRes{T: tg.name, N: idx, F: files[idx]}
		minNs := int64(-1)
		for r := 0; r < k; r++ {
			d, ns := adxCall(tg, in)
			if minNs < 0 || ns < minNs {
				minNs = ns
			}
			dig := d.Digest()
			if r == 0 {
				first, firstDig = d, dig
			} else if dig != firstDig && res.U == 0 {
				res.U = r
				res.XA = adxFieldsOut(d)
				res.DA = []string{dig}
			}
		}
		adxDeadline.Store(0)
		res.D, res.E, res.Ns, res.X = firstDig, first.errs, minNs, adxFieldsOut(first)
		if first.deep {
			res.Dp = 1
		}
		emit(res)
	}
}

func adxMutateFor(tg *adxTarget, s []byte, seeds [][]byte, r *adxRng) []byte {
	if !tg.framed {
		return adxMutate(s, seeds, r)
	}
	fr := AdxFrames(s)
	if len(fr) == 0 {
		return adxMutate(s, seeds, r)
	}
	out := make([][]byte, len(fr))
	for i, f := range fr {
		out[i] = append([]byte(nil), f...)
	}
	// mutate one or two frames; donors are the same frame position of other seeds
	for k := 0; k < 1+r.n(2); k++ {
		i := r.n(len(out))
		var donors [][]byte
		for _, o := range seeds {
			if of := AdxFrames(o); i < len(of) {
				donors = append(donors, of[i])
			}
		}
		out[i] = adxMutate(out[i], donors, r)
	}
	return adxFrame(out)
}
