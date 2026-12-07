// reach: static reachability of library functions from untrusted entry points.
//
//	reach harness -dir <harness dir> -mods m1,m2   -> JSON {FuzzFunc: [symbol...]}
//	reach graph   -dir <consumer dir> -pkgs ./a,./b -mods m1,m2 -syms file.json -prefix p1,p2
//
// See PREREG.md for the frozen method and its declared limits.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/types"
	"os"
	"sort"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: reach harness|graph ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "harness":
		harness(os.Args[2:])
	case "graph":
		graph(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "unknown subcommand")
		os.Exit(2)
	}
}

func inMods(path string, mods []string) bool {
	for _, m := range mods {
		if m != "" && (path == m || strings.HasPrefix(path, m+"/")) {
			return true
		}
	}
	return false
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "reach:", err)
	os.Exit(1)
}

func mustLoad(dir string, tests bool, patterns []string) []*packages.Package {
	cfg := &packages.Config{
		Dir:   dir,
		Tests: tests,
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax | packages.NeedTypes |
			packages.NeedTypesInfo | packages.NeedImports | packages.NeedDeps | packages.NeedModule,
		Env: append(os.Environ(), "GOWORK=off"),
	}
	pkgs, err := packages.Load(cfg, patterns...)
	if err != nil {
		fatal(err)
	}
	return pkgs
}

// ---- harness: dependency symbols called from each Fuzz function -------------

func harness(args []string) {
	fs := flag.NewFlagSet("harness", flag.ExitOnError)
	dir := fs.String("dir", ".", "harness dir")
	modsS := fs.String("mods", "", "modules under test, comma separated")
	_ = fs.Parse(args)
	mods := strings.Split(*modsS, ",")

	// Consumer workspaces may be loaded with go.work; the harness is its own module.
	pkgs := mustLoad(*dir, true, []string{"."})
	var hmod string
	for _, p := range pkgs {
		if p.Module != nil {
			hmod = p.Module.Path
			break
		}
	}
	prog, ssaPkgs := ssautil.AllPackages(pkgs, ssa.InstantiateGenerics)
	prog.Build()

	out := map[string][]string{}
	seenFuzz := map[string]bool{}
	for _, sp := range ssaPkgs {
		if sp == nil {
			continue
		}
		for name, m := range sp.Members {
			fn, ok := m.(*ssa.Function)
			if !ok || !strings.HasPrefix(name, "Fuzz") || seenFuzz[name] {
				continue
			}
			seenFuzz[name] = true
			syms := map[string]bool{}
			visited := map[*ssa.Function]bool{}
			var visit func(f *ssa.Function)
			visit = func(f *ssa.Function) {
				if f == nil || visited[f] {
					return
				}
				visited[f] = true
				if f.Pkg != nil && inMods(f.Pkg.Pkg.Path(), mods) {
					syms[symName(f)] = true
					return
				}
				// descend only into harness-local code and synthetic wrappers
				if f.Pkg != nil {
					pp := f.Pkg.Pkg.Path()
					if !(strings.HasPrefix(pp, hmod) || strings.HasPrefix(pp, "fuzzcorpus/")) {
						return
					}
				} else if f.Synthetic == "" && f.Parent() == nil {
					return
				}
				for _, b := range f.Blocks {
					for _, in := range b.Instrs {
						if c, ok := in.(ssa.CallInstruction); ok {
							if sc := c.Common().StaticCallee(); sc != nil {
								visit(sc)
							}
						}
						var ops []*ssa.Value
						ops = in.Operands(ops)
						for _, o := range ops {
							if o == nil || *o == nil {
								continue
							}
							if g, ok := (*o).(*ssa.Function); ok {
								visit(g)
							}
						}
					}
				}
			}
			visit(fn)
			l := make([]string, 0, len(syms))
			for s := range syms {
				l = append(l, s)
			}
			sort.Strings(l)
			out[name] = l
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	_ = enc.Encode(out)
}

func symName(f *ssa.Function) string {
	s := f.String()
	// generic instances look like pkg.Func[int]; match on the origin name
	if i := strings.Index(s, "["); i > 0 && !strings.Contains(s[:i], "(") {
		s = s[:i]
	}
	return s
}

// ---- graph: reachability from network / cli roots in a consumer -------------

type symRes struct {
	Class   string   `json:"class"`
	Root    string   `json:"root,omitempty"`
	PathLen int      `json:"path_len,omitempty"`
	Path    []string `json:"path,omitempty"`
}

type modRes struct {
	Linked      bool `json:"linked"`
	LinkedPkgs  int  `json:"linked_pkgs"`
	NetSyms     int  `json:"net_reached_funcs"`
	CliSyms     int  `json:"cli_reached_funcs"`
	NetOrCliAny bool `json:"any_reached"`
}

type graphOut struct {
	Symbols map[string]symRes `json:"symbols"`
	Modules map[string]modRes `json:"modules"`
	Roots   map[string]int    `json:"roots"`
}

func isNetRoot(f *ssa.Function) bool {
	sig := f.Signature
	ps := sig.Params()
	for i := 0; i < ps.Len(); i++ {
		t := ps.At(i).Type().String()
		if strings.Contains(t, "net/http.Request") || strings.Contains(t, "net/http.ResponseWriter") ||
			strings.Contains(t, "gin.Context") || strings.Contains(t, "echo.Context") {
			return true
		}
	}
	// gRPC unary handler: (ctx, *pb.Req) (*pb.Resp, error) on a method
	if sig.Recv() != nil && ps.Len() == 2 && sig.Results().Len() == 2 {
		if strings.Contains(ps.At(0).Type().String(), "context.Context") {
			if p, ok := ps.At(1).Type().(*types.Pointer); ok {
				if n, ok := p.Elem().(*types.Named); ok && n.Obj().Pkg() != nil {
					pp := n.Obj().Pkg().Path()
					if strings.Contains(pp, "/proto") || strings.HasSuffix(pp, "pb") || strings.Contains(pp, "/pb") {
						return true
					}
				}
			}
		}
	}
	return false
}

func isCliRoot(f *ssa.Function) bool {
	ps := f.Signature.Params()
	if ps.Len() >= 1 && strings.Contains(ps.At(0).Type().String(), "cobra.Command") {
		return true
	}
	return false
}

func short(f *ssa.Function) string {
	s := f.String()
	if len(s) > 110 {
		s = "..." + s[len(s)-107:]
	}
	return s
}

func graph(args []string) {
	fs := flag.NewFlagSet("graph", flag.ExitOnError)
	dir := fs.String("dir", ".", "consumer dir")
	pkgsS := fs.String("pkgs", "", "entry packages")
	modsS := fs.String("mods", "", "modules under test")
	symsF := fs.String("syms", "", "JSON array of symbols")
	prefS := fs.String("prefix", "", "consumer module path prefixes (own code)")
	_ = fs.Parse(args)
	mods := strings.Split(*modsS, ",")
	prefs := strings.Split(*prefS, ",")
	var syms []string
	if b, err := os.ReadFile(*symsF); err == nil {
		_ = json.Unmarshal(b, &syms)
	}

	pkgs := mustLoad(*dir, false, strings.Split(*pkgsS, ","))
	linked := map[string]int{}
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		for _, m := range mods {
			if inMods(p.PkgPath, []string{m}) {
				linked[m]++
			}
		}
	})

	prog, ssaPkgs := ssautil.AllPackages(pkgs, ssa.InstantiateGenerics)
	prog.Build()

	var mainRoots, netRoots, cliRoots []*ssa.Function
	for _, sp := range ssaPkgs {
		if sp == nil || sp.Pkg.Name() != "main" {
			continue
		}
		if f := sp.Func("main"); f != nil {
			mainRoots = append(mainRoots, f)
		}
		// main.init runs every dependency's package initializer (registries, cobra trees)
		if f := sp.Func("init"); f != nil {
			mainRoots = append(mainRoots, f)
		}
	}
	for f := range ssautil.AllFunctions(prog) {
		if f.Pkg == nil {
			continue
		}
		pp := f.Pkg.Pkg.Path()
		own := false
		for _, p := range prefs {
			if p != "" && strings.HasPrefix(pp, p) {
				own = true
			}
		}
		if !own {
			continue
		}
		if f.Name() == "init" || strings.HasPrefix(f.Name(), "init#") {
			cliRoots = append(cliRoots, f)
		}
		if isNetRoot(f) {
			netRoots = append(netRoots, f)
		} else if isCliRoot(f) {
			cliRoots = append(cliRoots, f)
		}
	}
	cliRoots = append(cliRoots, mainRoots...)
	all := append(append(append([]*ssa.Function{}, mainRoots...), netRoots...), cliRoots...)
	res := rta.Analyze(all, true)
	cg := res.CallGraph

	bfs := func(roots []*ssa.Function) (map[*callgraph.Node]*callgraph.Node, map[*callgraph.Node]int, map[*callgraph.Node]*callgraph.Node) {
		parent := map[*callgraph.Node]*callgraph.Node{}
		dist := map[*callgraph.Node]int{}
		rootOf := map[*callgraph.Node]*callgraph.Node{}
		var q []*callgraph.Node
		for _, r := range roots {
			if n := cg.Nodes[r]; n != nil {
				if _, ok := dist[n]; !ok {
					dist[n] = 0
					rootOf[n] = n
					q = append(q, n)
				}
			}
		}
		for len(q) > 0 {
			n := q[0]
			q = q[1:]
			for _, e := range n.Out {
				if _, ok := dist[e.Callee]; ok {
					continue
				}
				dist[e.Callee] = dist[n] + 1
				parent[e.Callee] = n
				rootOf[e.Callee] = rootOf[n]
				q = append(q, e.Callee)
			}
		}
		return parent, dist, rootOf
	}
	netParent, netDist, netRoot := bfs(netRoots)
	cliParent, cliDist, cliRoot := bfs(cliRoots)

	byName := map[string]*callgraph.Node{}
	for fn, n := range cg.Nodes {
		if fn != nil && fn.Pkg != nil {
			byName[symName(fn)] = n
		}
	}
	pathOf := func(n *callgraph.Node, parent map[*callgraph.Node]*callgraph.Node) []string {
		var p []string
		for c := n; c != nil; c = parent[c] {
			if c.Func != nil {
				p = append(p, short(c.Func))
			}
			if len(p) > 40 {
				break
			}
		}
		// reverse: root first
		for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
			p[i], p[j] = p[j], p[i]
		}
		if len(p) > 8 { // keep root, the end, and a few middle frames
			p = append(append(p[:3:3], "..."), p[len(p)-4:]...)
		}
		return p
	}

	out := graphOut{Symbols: map[string]symRes{}, Modules: map[string]modRes{}, Roots: map[string]int{
		"net": len(netRoots), "cli": len(cliRoots), "main": len(mainRoots), "graph_nodes": len(cg.Nodes)}}
	for _, s := range syms {
		n := byName[s]
		switch {
		case n != nil && hasDist(netDist, n):
			out.Symbols[s] = symRes{"network-reachable", short(netRoot[n].Func), netDist[n], pathOf(n, netParent)}
		case n != nil && hasDist(cliDist, n):
			out.Symbols[s] = symRes{"file/cli-reachable", short(cliRoot[n].Func), cliDist[n], pathOf(n, cliParent)}
		default:
			out.Symbols[s] = symRes{Class: "unreached"}
		}
	}
	for _, m := range mods {
		mr := modRes{Linked: linked[m] > 0, LinkedPkgs: linked[m]}
		for fn, n := range cg.Nodes {
			if fn == nil || fn.Pkg == nil || !inMods(fn.Pkg.Pkg.Path(), []string{m}) {
				continue
			}
			if hasDist(netDist, n) {
				mr.NetSyms++
			} else if hasDist(cliDist, n) {
				mr.CliSyms++
			}
		}
		mr.NetOrCliAny = mr.NetSyms+mr.CliSyms > 0
		out.Modules[m] = mr
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	_ = enc.Encode(out)
}

func hasDist(d map[*callgraph.Node]int, n *callgraph.Node) bool { _, ok := d[n]; return ok }
