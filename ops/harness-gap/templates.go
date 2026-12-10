package main

// templates.go decides, for each non-trivial uncovered function, whether a
// closed catalog of deterministic harness templates could build the call
// without a model, using only the AST and go/types of the library. Nothing is
// generated or run here and nothing calls a model or the network. The catalog
// and the rules are written out in docs/design/harness-template-catalog.md;
// the names below are the same.
//
// Verdicts:
//
//	template  every receiver and argument has a recipe (the plan lists them)
//	residue   something required is known only from docs or tests (any, a
//	          foreign struct, a callback result of type any, a comparator
//	          with no producer, an interface with no usable implementation)
//	unclear   the types do not decide (zero value of a struct with unexported
//	          state and no constructor, producer or init method)
//
// "template" says the call can be assembled. It does not say the assembled
// harness builds, validates or kills mutants: that is not measured here.

import (
	"fmt"
	"go/ast"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

// Catalog of templates (closed list). LITERAL is the base filler.
const (
	tGeneric  = "GENERIC"  // instantiate type parameters with int, then string
	tCallback = "CALLBACK" // func-valued parameter: recorder, module producer, or omitted options
	tTime     = "TIME"     // time.Time, Duration, Location, Context, clock callbacks from the seed
	tIface    = "IFACE"    // non-empty interface: a module implementation chosen by the seed
	tStdlib   = "STDLIB"   // registered builders: io.Reader, io.Writer, error, *http.Request
	tChain    = "CHAIN"    // receiver from a constructor, producer method, package var, or zero value plus init method
	tLiteral  = "LITERAL"  // seed-typed values, conversions and struct literals
)

var tplOrder = []string{tGeneric, tCallback, tTime, tIface, tStdlib, tChain, tLiteral}

// Failure codes (closed list). R-* are residue, U-* are unclear.
const (
	fAny        = "R-any"          // bare any / interface{}: concrete type only in docs
	fNamedAny   = "R-foreign-any"  // named empty interface of another package (crypto.PrivateKey)
	fForeign    = "R-foreign"      // struct or interface of another package, no registered builder
	fCbAny      = "R-callback-any" // callback result of type any
	fComparator = "R-comparator"   // (T,T) bool callback with no producer in the module
	fNoImpl     = "R-no-impl"      // interface with no implementation in the module
	fGeneric    = "R-generic"      // type parameter not satisfiable by int or string
	fOther      = "R-other"        // chan, unsafe pointer, depth limit, cycle
	fZero       = "U-zero-value"   // unexported state, no constructor, producer or init method
)

type plan struct {
	ok      bool
	how     string
	tpls    map[string]bool
	code    string
	fail    string
	json    bool // used the json-shaped any filler (map[string]any, []any)
	zero    bool // relies on a zero value plus an init method
	state   bool // relies on a producer method that needs earlier calls on its receiver
	options []string
}

func okPlan(how string, tpl ...string) plan {
	p := plan{ok: true, how: how, tpls: map[string]bool{}}
	for _, t := range tpl {
		p.tpls[t] = true
	}
	return p
}

func failPlan(code, format string, a ...any) plan {
	return plan{code: code, fail: fmt.Sprintf(format, a...), tpls: map[string]bool{}}
}

// join merges the recipes of parts into p (p stays ok only if all parts are).
func (p plan) with(q plan) plan {
	if !p.ok {
		return p
	}
	if !q.ok {
		return q
	}
	for t := range q.tpls {
		p.tpls[t] = true
	}
	p.json = p.json || q.json
	p.zero = p.zero || q.zero
	p.state = p.state || q.state
	return p
}

type tenv struct {
	modPaths map[string]bool
	funcs    []*types.Func
	vars     []*types.Var
	named    []*types.Named
	decl     map[*types.Func]*ast.FuncDecl
	jsonAny  bool
	visiting map[string]bool
}

func newEnv(pkgs []*packages.Package, jsonAny bool) *tenv {
	e := &tenv{modPaths: map[string]bool{}, decl: map[*types.Func]*ast.FuncDecl{}, jsonAny: jsonAny, visiting: map[string]bool{}}
	for _, p := range pkgs {
		e.modPaths[p.PkgPath] = true
	}
	for _, p := range pkgs {
		if p.Types == nil {
			continue
		}
		sc := p.Types.Scope()
		for _, n := range sc.Names() {
			if !ast.IsExported(n) {
				continue
			}
			switch o := sc.Lookup(n).(type) {
			case *types.Func:
				e.funcs = append(e.funcs, o)
			case *types.Var:
				e.vars = append(e.vars, o)
			case *types.TypeName:
				if nt, ok := types.Unalias(o.Type()).(*types.Named); ok && !o.IsAlias() {
					if _, isI := nt.Underlying().(*types.Interface); !isI && nt.TypeParams().Len() == 0 {
						e.named = append(e.named, nt)
					}
				}
			}
		}
		for _, f := range p.Syntax {
			for _, d := range f.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok {
					if o, ok := p.TypesInfo.Defs[fd.Name].(*types.Func); ok {
						e.decl[o] = fd
					}
				}
			}
		}
	}
	sort.Slice(e.named, func(i, j int) bool { return e.named[i].String() < e.named[j].String() })
	sort.Slice(e.funcs, func(i, j int) bool { return e.funcs[i].FullName() < e.funcs[j].FullName() })
	return e
}

func deref(t types.Type) types.Type {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		return types.Unalias(p.Elem())
	}
	return t
}

func isEmptyIface(t types.Type) bool {
	it, ok := types.Unalias(t).Underlying().(*types.Interface)
	return ok && it.Empty()
}

// obtain says how a value of type t is built by a harness.
func (e *tenv) obtain(t types.Type, depth int) plan {
	if depth > 5 {
		return failPlan(fOther, "depth limit at %s", t)
	}
	t = types.Unalias(t)
	switch tt := t.(type) {
	case *types.Basic:
		if tt.Kind() == types.UnsafePointer || tt.Info()&types.IsUntyped != 0 {
			return failPlan(fOther, "basic type %s", tt)
		}
		return okPlan("seed "+tt.Name(), tLiteral)
	case *types.Pointer:
		return e.obtain(tt.Elem(), depth)
	case *types.Slice:
		return e.elem(tt.Elem(), depth, "slice of ")
	case *types.Array:
		return e.elem(tt.Elem(), depth, "array of ")
	case *types.Map:
		if _, ok := tt.Key().Underlying().(*types.Basic); !ok {
			return failPlan(fOther, "map key %s is not a basic type", tt.Key())
		}
		return e.elem(tt.Elem(), depth, "map to ")
	case *types.Chan:
		return failPlan(fOther, "channel parameter %s", tt)
	case *types.Signature:
		return e.callback(nil, tt, depth)
	case *types.Interface:
		return e.iface(nil, tt, depth)
	case *types.TypeParam:
		return failPlan(fGeneric, "uninstantiated type parameter %s", tt)
	case *types.Named:
		if p, ok := registry(tt); ok {
			return p
		}
		switch u := tt.Underlying().(type) {
		case *types.Interface:
			return e.iface(tt, u, depth)
		case *types.Signature:
			return e.callback(tt, u, depth)
		case *types.Struct:
			return e.structObtain(tt, u, depth)
		default:
			return e.obtain(u, depth+1)
		}
	}
	return failPlan(fOther, "type %s", t)
}

// elem: json-shaped any inside a container is filled by decoding the seed as
// JSON (a convention; counted separately); a bare any is not.
func (e *tenv) elem(et types.Type, depth int, what string) plan {
	if _, isNamed := types.Unalias(et).(*types.Named); !isNamed && isEmptyIface(et) {
		if e.jsonAny {
			p := okPlan(what+"any (json-decoded seed)", tLiteral)
			p.json = true
			return p
		}
		return failPlan(fAny, "%sany: dynamic type known only from docs", what)
	}
	p := e.obtain(et, depth+1)
	if p.ok {
		p.how = what + p.how
	}
	return p
}

func registry(n *types.Named) (plan, bool) {
	o := n.Obj()
	if o.Pkg() == nil {
		if o.Name() == "error" {
			return okPlan("error from seed", tStdlib), true
		}
		return plan{}, false
	}
	switch o.Pkg().Path() + "." + o.Name() {
	case "time.Time", "time.Duration", "time.Month", "time.Weekday", "time.Location":
		return okPlan("time from seed ("+o.Name()+")", tTime), true
	case "context.Context":
		return okPlan("context (background or cancelled by a seed bit)", tTime), true
	case "io.Reader", "io.Writer", "io.ReadWriter", "io.ReadCloser", "io.WriteCloser":
		return okPlan("stdlib "+o.Name()+" over seed bytes", tStdlib), true
	case "net/http.Request":
		return okPlan("http.Request from seed (method, url, headers)", tStdlib), true
	}
	return plan{}, false
}

func (e *tenv) iface(n *types.Named, it *types.Interface, depth int) plan {
	name := it.String()
	if n != nil {
		name = n.Obj().Pkg().Name() + "." + n.Obj().Name()
	}
	if it.NumMethods() == 0 {
		if n != nil && n.Obj().Pkg() != nil && !e.modPaths[n.Obj().Pkg().Path()] {
			return failPlan(fNamedAny, "%s: empty interface of another package, concrete type known only from docs", name)
		}
		return failPlan(fAny, "any: dynamic type known only from docs")
	}
	for i := 0; i < it.NumMethods(); i++ {
		m := it.Method(i)
		if !m.Exported() && m.Pkg() != nil && !e.modPaths[m.Pkg().Path()] {
			return failPlan(fForeign, "interface %s has unexported methods of another package", name)
		}
	}
	key := "iface:" + name
	if e.visiting[key] {
		return failPlan(fOther, "cycle through interface %s", name)
	}
	e.visiting[key] = true
	defer delete(e.visiting, key)
	var good []string
	var first plan
	var firstFail string
	var firstCode string
	for _, c := range e.named {
		if !types.Implements(c, it) && !types.Implements(types.NewPointer(c), it) {
			continue
		}
		p := e.obtain(c, depth+1)
		if p.ok {
			if len(good) == 0 {
				first = p
			}
			good = append(good, c.Obj().Name())
		} else if firstFail == "" {
			firstFail, firstCode = c.Obj().Name()+": "+p.fail, p.code
		}
	}
	if len(good) > 0 {
		out := okPlan(fmt.Sprintf("%s impl %s (%d usable)", name, strings.Join(good, "|"), len(good)), tIface)
		return out.with(first)
	}
	if firstFail == "" {
		return failPlan(fNoImpl, "interface %s has no implementation in the module", name)
	}
	return failPlan(firstCode, "no usable implementation of %s (%s)", name, firstFail)
}

func (e *tenv) callback(n *types.Named, sig *types.Signature, depth int) plan {
	res := okPlan("recorder callback", tCallback)
	for i := 0; i < sig.Results().Len(); i++ {
		rt := sig.Results().At(i).Type()
		if _, isNamed := types.Unalias(rt).(*types.Named); !isNamed && isEmptyIface(rt) {
			return failPlan(fCbAny, "callback result of type any: concrete type known only from docs")
		}
		if _, isB := rt.Underlying().(*types.Basic); isB {
			continue
		}
		p := e.obtain(rt, depth+1)
		if !p.ok {
			return failPlan(p.code, "callback result: %s", p.fail)
		}
		res = res.with(p)
	}
	ps := sig.Params()
	if ps.Len() >= 2 && sig.Results().Len() == 1 {
		same := true
		for i := 1; i < ps.Len(); i++ {
			if !types.Identical(ps.At(0).Type(), ps.At(i).Type()) {
				same = false
			}
		}
		if rb, ok := sig.Results().At(0).Type().Underlying().(*types.Basic); same && ok && rb.Kind() == types.Bool {
			if n != nil {
				if p, ok := e.producerFunc(n, depth); ok {
					return okPlan("callback from "+p.how, tCallback).with(p)
				}
			}
			return failPlan(fComparator, "comparator-shaped callback (T,T) bool with no producer in the module: a consistent order cannot be derived from types")
		}
	}
	return res
}

// producerFunc: an exported package function in the module whose first result
// is n (or *n), with every parameter obtainable. Generic ones are instantiated
// with n's own type arguments.
func (e *tenv) producerFunc(n *types.Named, depth int) (plan, bool) {
	type cand struct {
		f   *types.Func
		sig *types.Signature
	}
	var cs []cand
	for _, f := range e.funcs {
		sig := f.Type().(*types.Signature)
		if sig.Results().Len() == 0 {
			continue
		}
		if sig.TypeParams().Len() > 0 {
			var targs []types.Type
			if ta := n.TypeArgs(); ta != nil {
				for i := 0; i < ta.Len(); i++ {
					targs = append(targs, ta.At(i))
				}
			}
			if len(targs) != sig.TypeParams().Len() {
				continue
			}
			inst, err := types.Instantiate(nil, sig, targs, true)
			if err != nil {
				continue
			}
			sig = inst.(*types.Signature)
		}
		if !types.Identical(deref(sig.Results().At(0).Type()), n) {
			continue
		}
		cs = append(cs, cand{f, sig})
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].sig.Params().Len() < cs[j].sig.Params().Len() })
	for _, c := range cs {
		key := "fn:" + c.f.FullName()
		if e.visiting[key] {
			continue
		}
		e.visiting[key] = true
		p := e.params(c.sig, depth+1)
		delete(e.visiting, key)
		if p.ok {
			out := okPlan("ctor "+c.f.Name(), tChain)
			if n.TypeArgs().Len() > 0 {
				out.tpls[tGeneric] = true
			}
			return out.with(p), true
		}
	}
	return plan{}, false
}

func (e *tenv) structObtain(n *types.Named, st *types.Struct, depth int) plan {
	o := n.Obj()
	name := o.Name()
	if o.Pkg() != nil {
		name = o.Pkg().Name() + "." + o.Name()
	}
	if o.Pkg() == nil || !e.modPaths[o.Pkg().Path()] {
		return failPlan(fForeign, "struct %s of another package has no registered builder", name)
	}
	key := "struct:" + n.String()
	if e.visiting[key] {
		return failPlan(fOther, "cycle through %s", name)
	}
	e.visiting[key] = true
	defer delete(e.visiting, key)

	for _, v := range e.vars {
		if types.Identical(deref(v.Type()), n) {
			return okPlan("package var "+v.Name(), tChain)
		}
	}
	if p, ok := e.producerFunc(n, depth); ok {
		return p
	}
	for _, c := range e.named {
		if types.Identical(c, n) {
			continue
		}
		ms := types.NewMethodSet(types.NewPointer(c))
		for i := 0; i < ms.Len(); i++ {
			m, ok := ms.At(i).Obj().(*types.Func)
			if !ok || !m.Exported() {
				continue
			}
			sig := m.Type().(*types.Signature)
			if sig.Results().Len() == 0 || !types.Identical(deref(sig.Results().At(0).Type()), n) {
				continue
			}
			rp := e.obtain(c, depth+1)
			if !rp.ok {
				continue
			}
			pp := e.params(sig, depth+1)
			if pp.ok {
				out := okPlan("producer method "+c.Obj().Name()+"."+m.Name(), tChain)
				out.state = true
				return out.with(rp).with(pp)
			}
		}
	}
	unexp := false
	for i := 0; i < st.NumFields(); i++ {
		if !st.Field(i).Exported() {
			unexp = true
		}
	}
	if !unexp {
		out := okPlan("literal "+name, tLiteral)
		for i := 0; i < st.NumFields(); i++ {
			ft := st.Field(i).Type()
			var p plan
			if _, isNamed := types.Unalias(ft).(*types.Named); !isNamed && isEmptyIface(ft) {
				return failPlan(fAny, "%s.%s is any: dynamic type known only from docs", name, st.Field(i).Name())
			}
			p = e.obtain(ft, depth+1)
			if !p.ok {
				return failPlan(p.code, "field %s.%s: %s", name, st.Field(i).Name(), p.fail)
			}
			out = out.with(p)
		}
		return out
	}
	ms := types.NewMethodSet(types.NewPointer(n))
	for i := 0; i < ms.Len(); i++ {
		m, ok := ms.At(i).Obj().(*types.Func)
		if !ok || !m.Exported() {
			continue
		}
		fd := e.decl[m.Origin()]
		for j := 0; j < n.NumMethods(); j++ { // instantiated generic types: take the substituted method
			if n.Method(j).Name() == m.Name() {
				m = n.Method(j)
			}
		}
		sig := m.Type().(*types.Signature)
		if fd == nil || fd.Body == nil || sig.Params().Len() == 0 || !mutatesReceiver(fd) {
			continue
		}
		if pp := e.params(sig, depth+1); pp.ok {
			out := okPlan("zero value, then init method "+m.Name(), tChain)
			out.zero = true
			return out.with(pp)
		}
	}
	return failPlan(fZero, "%s has unexported state and no constructor, producer or init method in the module: validity of a zero value is not decided by the types", name)
}

// params builds every parameter of sig; a trailing variadic func parameter is
// filled with module-provided options of that type or left empty.
func (e *tenv) params(sig *types.Signature, depth int) plan {
	out := okPlan("")
	for i := 0; i < sig.Params().Len(); i++ {
		pt := sig.Params().At(i).Type()
		if sig.Variadic() && i == sig.Params().Len()-1 {
			et := pt.(*types.Slice).Elem()
			if _, isSig := et.Underlying().(*types.Signature); isSig {
				var opts []string
				if nn, ok := types.Unalias(et).(*types.Named); ok {
					for _, f := range e.funcs {
						fs := f.Type().(*types.Signature)
						if fs.Results().Len() == 1 && types.Identical(fs.Results().At(0).Type(), nn) && fs.TypeParams().Len() == 0 {
							if pp := e.params(fs, depth+1); pp.ok {
								opts = append(opts, f.Name())
							}
						}
					}
				}
				op := okPlan("options") // a callback template only when the function under test itself takes them (judgeSig)
				op.options = opts
				if len(opts) == 0 {
					op.how = "options omitted"
				} else {
					op.how = fmt.Sprintf("options from %d module option funcs", len(opts))
				}
				out = out.with(op)
				continue
			}
			pt = et
		}
		p := e.obtain(pt, depth)
		if !p.ok {
			return failPlan(p.code, "parameter %d %s: %s", i+1, sig.Params().At(i).Name(), p.fail)
		}
		out = out.with(p)
	}
	return out
}

type verdict struct {
	v         string // template, residue, unclear
	tpl       string // primary template (first of tplOrder present)
	all       []string
	recipe    string
	code      string
	why       string
	ownParams int
	json      bool
	zero      bool
	state     bool
	recvChain bool // the receiver comes from a constructor, producer, var or zero value plus init
}

func (e *tenv) judge(obj *types.Func) verdict {
	sig := obj.Type().(*types.Signature)
	var recvNamed *types.Named
	if sig.Recv() != nil {
		recvNamed, _ = deref(sig.Recv().Type()).(*types.Named)
	}
	nTP := sig.TypeParams().Len()
	if recvNamed != nil {
		nTP += recvNamed.TypeParams().Len()
	}
	if nTP == 0 {
		return e.judgeSig(obj, sig, recvNamed, false)
	}
	var first *verdict
	for _, cand := range []types.Type{types.Typ[types.Int], types.Typ[types.String]} {
		s, rn := sig, recvNamed
		okInst := true
		if recvNamed != nil && recvNamed.TypeParams().Len() > 0 {
			var targs []types.Type
			for i := 0; i < recvNamed.TypeParams().Len(); i++ {
				targs = append(targs, cand)
			}
			inst, err := types.Instantiate(nil, recvNamed.Origin(), targs, true)
			if err != nil {
				okInst = false
			} else {
				rn = inst.(*types.Named)
				okInst = false
				for i := 0; i < rn.NumMethods(); i++ {
					if m := rn.Method(i); m.Name() == obj.Name() {
						s, okInst = m.Type().(*types.Signature), true
					}
				}
			}
		}
		if okInst && sig.TypeParams().Len() > 0 {
			var targs []types.Type
			for i := 0; i < sig.TypeParams().Len(); i++ {
				targs = append(targs, cand)
			}
			inst, err := types.Instantiate(nil, sig, targs, true)
			if err != nil {
				okInst = false
			} else {
				s = inst.(*types.Signature)
			}
		}
		if !okInst {
			continue
		}
		v := e.judgeSig(obj, s, rn, true)
		if v.v == "template" {
			v.recipe = "instantiate with " + cand.String() + "; " + v.recipe
			return v
		}
		if first == nil {
			first = &v
		}
	}
	if first != nil {
		return *first
	}
	return verdict{v: "residue", code: fGeneric, why: "no instantiation with int or string satisfies the constraints"}
}

func (e *tenv) judgeSig(obj *types.Func, sig *types.Signature, recv *types.Named, generic bool) verdict {
	v := verdict{ownParams: sig.Params().Len()}
	var parts []string
	total := okPlan("")
	var fails []plan
	if sig.Recv() != nil {
		var rt types.Type = recv
		if recv == nil {
			rt = deref(sig.Recv().Type())
		}
		rp := e.obtain(rt, 0)
		if rp.ok {
			parts = append(parts, "receiver: "+rp.how)
			// the receiver recipe is a chain or a literal whatever its parts are
			// (time or io inside a constructor does not make the function a TIME one)
			keep := map[string]bool{}
			if rp.tpls[tGeneric] {
				keep[tGeneric] = true
			}
			if rp.tpls[tChain] {
				keep[tChain] = true
				v.recvChain = true
			} else {
				keep[tLiteral] = true
			}
			rp.tpls = keep
			total = total.with(rp)
		} else {
			fails = append(fails, rp)
		}
	}
	pp := e.params(sig, 0)
	if pp.ok {
		if sig.Params().Len() > 0 {
			parts = append(parts, "args: "+paramHow(e, sig))
		}
		total = total.with(pp)
		if sig.Variadic() {
			if _, isSig := sig.Params().At(sig.Params().Len() - 1).Type().(*types.Slice).Elem().Underlying().(*types.Signature); isSig {
				total.tpls[tCallback] = true
			}
		}
	} else {
		fails = append(fails, pp)
	}
	if generic {
		total.tpls[tGeneric] = true
	}
	v.recipe = strings.Join(parts, "; ")
	if len(fails) == 0 {
		v.v = "template"
		for _, t := range tplOrder {
			if total.tpls[t] {
				v.all = append(v.all, t)
			}
		}
		v.tpl = v.all[0]
		v.json, v.zero, v.state = total.json, total.zero, total.state
		return v
	}
	hard := false
	for _, f := range fails {
		if !strings.HasPrefix(f.code, "U-") {
			hard = true
		}
	}
	v.v = "unclear"
	if hard {
		v.v = "residue"
	}
	for _, f := range fails {
		if hard == !strings.HasPrefix(f.code, "U-") {
			v.code, v.why = f.code, f.fail
			break
		}
	}
	return v
}

// paramHow lists how each argument is built (names only).
func paramHow(e *tenv, sig *types.Signature) string {
	var hs []string
	for i := 0; i < sig.Params().Len(); i++ {
		pt := sig.Params().At(i).Type()
		if sig.Variadic() && i == sig.Params().Len()-1 {
			hs = append(hs, "variadic")
			continue
		}
		p := e.obtain(pt, 0)
		hs = append(hs, p.how)
	}
	return strings.Join(hs, ", ")
}

type trow struct {
	r        row
	v        verdict
	noJSON   string // verdict with the json-any filler disabled
	jsonOnly bool
}

func runTemplates(out string, libs []string, rows []row, handPath string) error {
	envs := map[string]*tenv{}
	envsNoJSON := map[string]*tenv{}
	for _, l := range libs {
		envs[l] = newEnv(loaded[l], true)
		envsNoJSON[l] = newEnv(loaded[l], false)
	}
	var tr []trow
	for _, r := range rows {
		if r.status != "not_fuzzable" || r.primary == cOther {
			continue
		}
		obj, _ := r.pkg.TypesInfo.Defs[r.fd.Name].(*types.Func)
		if obj == nil {
			return fmt.Errorf("%s: no types object", r.id)
		}
		t := trow{r: r, v: envs[r.lib].judge(obj)}
		t.noJSON = envsNoJSON[r.lib].judge(obj).v
		tr = append(tr, t)
	}
	f, err := os.Create(filepath.Join(out, "templates.tsv"))
	if err != nil {
		return err
	}
	fmt.Fprintln(f, "lib\tid\tscope\tprimary_code\tverdict\ttemplate\tall_templates\town_params\tflags\tfail_code\twhy_not\trecipe")
	for _, t := range tr {
		var fl []string
		if t.v.json {
			fl = append(fl, "json-any")
		}
		if t.v.zero {
			fl = append(fl, "zero-value")
		}
		if t.v.state {
			fl = append(fl, "state-dependent-producer")
		}
		if t.v.v == "template" && t.v.ownParams == 0 {
			fl = append(fl, "no-own-input")
			if t.v.recvChain {
				fl = append(fl, "weak")
			}
		}
		fmt.Fprintf(f, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n", t.r.lib, t.r.id, t.r.scope, t.r.primary, t.v.v, t.v.tpl,
			strings.Join(t.v.all, ","), t.v.ownParams, strings.Join(fl, ","), t.v.code, t.v.why, t.v.recipe)
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "harness-gap: wrote %d template verdicts to %s\n", len(tr), f.Name())
	return writeTemplateSummary(out, libs, tr, handPath)
}

func writeTemplateSummary(out string, libs []string, tr []trow, handPath string) error {
	var sb strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&sb, format, a...) }
	vs := []string{"template", "residue", "unclear"}

	table := func(title string, keys []string, key func(trow) string, filter func(trow) bool) {
		w("## %s\n\n| |", title)
		for _, v := range vs {
			w(" %s |", v)
		}
		w(" total |\n|---|---|---|---|---|\n")
		tot := map[string]int{}
		n := 0
		for _, k := range keys {
			c := map[string]int{}
			m := 0
			for _, t := range tr {
				if filter(t) && key(t) == k {
					c[t.v.v]++
					tot[t.v.v]++
					m++
					n++
				}
			}
			w("| %s |", k)
			for _, v := range vs {
				w(" %d |", c[v])
			}
			w(" %d |\n", m)
		}
		w("| **all** |")
		for _, v := range vs {
			w(" **%d** |", tot[v])
		}
		w(" **%d** |\n\n", n)
	}
	all := func(trow) bool { return true }
	pub := func(t trow) bool { return t.r.scope == "public" }
	byLib := func(t trow) string { return t.r.lib }
	byReason := func(t trow) string { return t.r.primary }
	byScope := func(t trow) string { return t.r.scope }
	w("# Template catalog applicability (measured: script over the non-trivial uncovered functions)\n\n")
	table("By library, all scopes", libs, byLib, all)
	table("By library, public packages only", libs, byLib, pub)
	table("By primary reason (harness-gap code), all scopes", order[:len(order)-1], byReason, all)
	table("By primary reason, public packages only", order[:len(order)-1], byReason, pub)
	table("By scope", []string{"public", "internal", "test-support"}, byScope, all)

	w("## Primary template of the functions with verdict `template`\n\n| template | all | public only |\n|---|---|---|\n")
	for _, tp := range tplOrder {
		a, p := 0, 0
		for _, t := range tr {
			if t.v.v == "template" && t.v.tpl == tp {
				a++
				if t.r.scope == "public" {
					p++
				}
			}
		}
		w("| %s | %d | %d |\n", tp, a, p)
	}
	w("\n## Why not (residue and unclear), by failure code\n\n| code | all | public only |\n|---|---|---|\n")
	codes := []string{fAny, fNamedAny, fForeign, fCbAny, fComparator, fNoImpl, fGeneric, fOther, fZero}
	for _, c := range codes {
		a, p := 0, 0
		for _, t := range tr {
			if t.v.v != "template" && t.v.code == c {
				a++
				if t.r.scope == "public" {
					p++
				}
			}
		}
		w("| %s | %d | %d |\n", c, a, p)
	}

	w("\n## Which template verdicts rest on a convention (sensitivity)\n\n")
	cnt := func(f func(trow) bool) (int, int) {
		a, p := 0, 0
		for _, t := range tr {
			if f(t) {
				a++
				if t.r.scope == "public" {
					p++
				}
			}
		}
		return a, p
	}
	w("| rule | all | public only |\n|---|---|---|\n")
	a, p := cnt(func(t trow) bool { return t.v.v == "template" })
	w("| verdict template | %d | %d |\n", a, p)
	a, p = cnt(func(t trow) bool { return t.v.v == "template" && !t.v.json && !t.v.zero && !t.v.state })
	w("| template, firm (no convention below is needed) | %d | %d |\n", a, p)
	a, p = cnt(func(t trow) bool { return t.v.v == "template" && (t.v.json || t.v.zero || t.v.state) })
	w("| template, conditional (needs at least one convention below) | %d | %d |\n", a, p)
	a, p = cnt(func(t trow) bool { return t.v.v == "template" && t.v.json })
	w("| template that uses the json-decoded `any` filler (map[string]any, []any) | %d | %d |\n", a, p)
	a, p = cnt(func(t trow) bool { return t.v.v == "template" && t.noJSON != "template" })
	w("| template that turns non-template if that filler is switched off | %d | %d |\n", a, p)
	a, p = cnt(func(t trow) bool { return t.v.v == "template" && t.v.zero })
	w("| template that assumes a zero value plus an init method | %d | %d |\n", a, p)
	a, p = cnt(func(t trow) bool { return t.v.v == "template" && t.v.state })
	w("| template through a producer method that needs earlier calls (state-dependent) | %d | %d |\n", a, p)
	a, p = cnt(func(t trow) bool { return t.v.v == "template" && t.v.ownParams == 0 })
	w("| template with no parameter of its own (all variation is in the receiver) | %d | %d |\n", a, p)
	a, p = cnt(func(t trow) bool { return t.v.v == "template" && t.v.ownParams == 0 && t.v.recvChain })
	w("| ... of which the receiver is built by a chain (little for a fuzzer to vary: weak harness) | %d | %d |\n", a, p)
	w("\n")

	if handPath != "" {
		b, err := os.ReadFile(handPath)
		if err != nil {
			return err
		}
		byID := map[string]trow{}
		for _, t := range tr {
			byID[t.r.id] = t
		}
		w("## Check against the hand verdicts of AI-HARNESS-1\n\n| function | hand | script | agree | script reason or recipe |\n|---|---|---|---|---|\n")
		agree, n := 0, 0
		for i, ln := range strings.Split(string(b), "\n") {
			if i == 0 || strings.TrimSpace(ln) == "" {
				continue
			}
			c := strings.Split(ln, "\t")
			t, ok := byID[c[0]]
			if !ok {
				w("| %s | %s | not in the 132 | no | |\n", c[0], c[1])
				n++
				continue
			}
			sv := map[string]string{"template": "T", "residue": "R", "unclear": "U"}[t.v.v]
			ag := "yes"
			if sv != c[1] {
				ag = "**NO**"
			} else {
				agree++
			}
			n++
			why := t.v.why
			if t.v.v == "template" {
				why = t.v.recipe
			}
			w("| %s | %s | %s | %s | %s |\n", c[0], c[1], sv, ag, why)
		}
		w("\nAgreement: %d of %d.\n", agree, n)
	}
	return os.WriteFile(filepath.Join(out, "templates-summary.md"), []byte(sb.String()), 0o644)
}
