package discover

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/keyorixhq/corobix/engine/target"
)

// world is every package of the module being scanned (set by Scan). Types the
// harness needs for an interface parameter are looked for here and in the
// interface's own package. It is nil when a package is scanned on its own.
var world []*packages.Package

// moduleDir is the directory of the module being scanned. Scanning a single
// package directory loads only that package, so concrete types for an
// interface parameter are looked for in the whole module as well (once, from
// type information only).
var (
	moduleDir   string
	moduleExtra []*packages.Package
	extraLoaded bool
)

func extraWorld() []*packages.Package {
	if extraLoaded || moduleDir == "" {
		return moduleExtra
	}
	extraLoaded = true
	cfg := &packages.Config{Dir: moduleDir, Mode: packages.NeedName | packages.NeedTypes | packages.NeedImports | packages.NeedDeps}
	if pkgs, err := packages.Load(cfg, "./..."); err == nil {
		moduleExtra = pkgs
	}
	return moduleExtra
}

// scalarArg classifies a type the harness can fill with a number or a bool:
// the argument of a constructor or an exported field of an options struct.
// Named integer types (flag sets, enums) get kind "flags" and are filled with
// all 32 bits of the input, so a high flag such as an extension bit is reachable.
func scalarArg(t types.Type, self *types.Package) (target.Param, bool) {
	t = types.Unalias(t)
	switch tt := t.(type) {
	case *types.Basic:
		switch {
		case tt.Info()&types.IsBoolean != 0:
			return target.Param{Kind: "bool", Type: "bool"}, true
		case tt.Info()&types.IsInteger != 0 && tt.Info()&types.IsUntyped == 0:
			if tt.Info()&types.IsUnsigned != 0 {
				return target.Param{Kind: "uint", Type: tt.Name()}, true
			}
			return target.Param{Kind: "int", Type: tt.Name()}, true
		}
	case *types.Named:
		b, ok := tt.Underlying().(*types.Basic)
		if !ok || b.Info()&types.IsInteger == 0 || tt.Obj().Pkg() == nil || tt.TypeParams().Len() > 0 {
			return target.Param{}, false
		}
		p := target.Param{Kind: "flags", Type: tt.Obj().Name()}
		if tt.Obj().Pkg() != self {
			p.Pkg, p.PkgName = tt.Obj().Pkg().Path(), tt.Obj().Pkg().Name()
		}
		return p, true
	}
	return target.Param{}, false
}

// scalarSignature classifies every parameter of sig as a scalar argument. A
// variadic tail is left out (the call passes none). ok is false when any
// other parameter is not scalar.
func scalarSignature(sig *types.Signature, self *types.Package) ([]target.Param, bool) {
	var args []target.Param
	for i := 0; i < sig.Params().Len(); i++ {
		if sig.Variadic() && i == sig.Params().Len()-1 {
			continue
		}
		a, ok := scalarArg(sig.Params().At(i).Type(), self)
		if !ok {
			return nil, false
		}
		a.Name = sig.Params().At(i).Name()
		args = append(args, a)
	}
	return args, true
}

// ownResult reports whether sig's first result is n or *n and the second, if
// any, is error.
func ownResult(sig *types.Signature, n *types.Named) (ptr, hasErr, ok bool) {
	if sig.Results().Len() < 1 || sig.Results().Len() > 2 {
		return false, false, false
	}
	rt := sig.Results().At(0).Type()
	if p, isPtr := rt.(*types.Pointer); isPtr {
		rt, ptr = p.Elem(), true
	}
	rn, isNamed := rt.(*types.Named)
	if !isNamed || rn.Obj() != n.Obj() {
		return false, false, false
	}
	if sig.Results().Len() == 2 {
		if sig.Results().At(1).Type().String() != "error" {
			return false, false, false
		}
		hasErr = true
	}
	return ptr, hasErr, true
}

// foreignCtor builds a parameter for a struct declared in another package
// (for example *parser.Parser) from an exported New* constructor of that
// package whose arguments are numbers, flags or bools. Among several it takes
// the one with the most arguments: they are the configuration worth fuzzing.
// Constructors that can fail are not used (an expression cannot stop the call).
func foreignCtor(n *types.Named, typePtr bool, self *types.Package) (target.Param, bool) {
	o := n.Obj()
	if o.Pkg() == nil || o.Pkg() == self || !ast.IsExported(o.Name()) || n.TypeParams().Len() > 0 {
		return target.Param{}, false
	}
	if _, ok := n.Underlying().(*types.Struct); !ok {
		return target.Param{}, false
	}
	scope := o.Pkg().Scope()
	var best *target.Param
	for _, nm := range scope.Names() {
		fn, ok := scope.Lookup(nm).(*types.Func)
		if !ok || !strings.HasPrefix(nm, "New") || !fn.Exported() {
			continue
		}
		sig := fn.Type().(*types.Signature)
		if sig.TypeParams().Len() > 0 || sig.Recv() != nil {
			continue
		}
		ptr, hasErr, ok := ownResult(sig, n)
		if !ok || hasErr {
			continue
		}
		args, ok := scalarSignature(sig, self)
		if !ok {
			continue
		}
		cand := target.Param{Kind: "ctor", Type: o.Name(), Pkg: o.Pkg().Path(), PkgName: o.Pkg().Name(),
			Ctor: nm, CtorPtr: ptr, CtorArgs: args, TypePtr: typePtr}
		if best == nil || len(cand.CtorArgs) > len(best.CtorArgs) ||
			(len(cand.CtorArgs) == len(best.CtorArgs) && cand.Ctor < best.Ctor) {
			c := cand
			best = &c
		}
	}
	if best == nil {
		return target.Param{}, false
	}
	return *best, true
}

// maxImpls bounds how many concrete types one interface parameter chooses from.
const maxImpls = 6

// implsOf lists concrete struct types whose zero value satisfies the interface,
// looked for in the module being scanned and in the interface's own package.
// A struct with an unexported pointer, map, channel, function or interface
// field is not offered: its zero value would crash on state only a
// constructor sets up, which says nothing about the library. The target's own
// package comes first, then the rest by path.
func implsOf(n *types.Named, self *types.Package) []target.Impl {
	iface, ok := n.Underlying().(*types.Interface)
	if !ok || iface.NumMethods() == 0 || n.TypeParams().Len() > 0 {
		return nil
	}
	seen := map[*types.Package]bool{}
	var pkgs []*types.Package
	add := func(p *types.Package) {
		if p != nil && !seen[p] {
			seen[p] = true
			pkgs = append(pkgs, p)
		}
	}
	add(self)
	// The standard library declares interfaces with implementations that block
	// or touch the system (io.PipeWriter, os.File): never offered from there.
	if pp := n.Obj().Pkg(); pp != nil && strings.Contains(strings.SplitN(pp.Path(), "/", 2)[0], ".") {
		add(pp)
	}
	for _, wp := range world {
		if wp.Types != nil && !skipPkg(wp.PkgPath, nil) {
			add(wp.Types)
		}
	}
	var out []target.Impl
	collect := func(pkgs []*types.Package, iface *types.Interface) {
		for _, p := range pkgs {
			scope := p.Scope()
			for _, nm := range scope.Names() {
				tn, ok := scope.Lookup(nm).(*types.TypeName)
				if !ok || !tn.Exported() || tn.IsAlias() {
					continue
				}
				named, ok := tn.Type().(*types.Named)
				if !ok || named.TypeParams().Len() > 0 {
					continue
				}
				st, ok := named.Underlying().(*types.Struct)
				if !ok || !zeroValueSafe(st) {
					continue
				}
				ptr := false
				switch {
				case types.Implements(named, iface):
				case types.Implements(types.NewPointer(named), iface):
					ptr = true
				default:
					continue
				}
				im := target.Impl{Name: nm, Ptr: ptr}
				if p != self {
					im.Pkg, im.PkgName = p.Path(), p.Name()
				}
				out = append(out, im)
			}
		}
	}
	collect(pkgs, iface)
	if len(out) == 0 {
		// A second load is a separate type universe: the interface must be found
		// again in it, or the types would never be identical.
		var more []*types.Package
		var iface2 *types.Interface
		for _, wp := range extraWorld() {
			if wp.Types == nil || skipPkg(wp.PkgPath, nil) {
				continue
			}
			more = append(more, wp.Types)
			if n.Obj().Pkg() != nil && wp.PkgPath == n.Obj().Pkg().Path() {
				if tn, ok := wp.Types.Scope().Lookup(n.Obj().Name()).(*types.TypeName); ok {
					iface2, _ = tn.Type().Underlying().(*types.Interface)
				}
			}
		}
		if iface2 != nil {
			collect(more, iface2)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Pkg == "") != (out[j].Pkg == "") {
			return out[i].Pkg == ""
		}
		if out[i].Pkg != out[j].Pkg {
			return out[i].Pkg < out[j].Pkg
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > maxImpls {
		out = out[:maxImpls]
	}
	return out
}

// zeroValueSafe reports whether a struct's zero value is plausible to use: no
// unexported field that a constructor must set up.
func zeroValueSafe(st *types.Struct) bool {
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		// An embedded "Leaf" marks a node that by contract takes no children;
		// an implementation chosen only to satisfy the interface would make
		// the function panic on documented misuse, not on a defect.
		if f.Embedded() && f.Name() == "Leaf" {
			return false
		}
		if f.Exported() {
			continue
		}
		switch f.Type().Underlying().(type) {
		case *types.Pointer, *types.Map, *types.Chan, *types.Signature, *types.Interface:
			return false
		}
	}
	return true
}

// nilChecked reports whether the function compares the named parameter with
// nil: it then documents that nil is a valid value and substitutes a default.
func nilChecked(fd *ast.FuncDecl, name string) bool {
	if fd == nil || fd.Body == nil || name == "" || name == "_" {
		return false
	}
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		be, ok := n.(*ast.BinaryExpr)
		if !ok || (be.Op != token.EQL && be.Op != token.NEQ) {
			return true
		}
		isName := func(e ast.Expr, want string) bool {
			id, ok := e.(*ast.Ident)
			return ok && id.Name == want
		}
		if (isName(be.X, name) && isName(be.Y, "nil")) || (isName(be.Y, name) && isName(be.X, "nil")) {
			found = true
		}
		return !found
	})
	return found
}

// rescue gives a parameter that classify could not handle a second chance:
// a foreign struct built by a constructor, an interface satisfied by a concrete
// type of the module, or nil where the function itself substitutes a default.
func rescue(t types.Type, name string, fd *ast.FuncDecl, self *types.Package) (target.Param, bool) {
	t = types.Unalias(t)
	typeOf := func(n *types.Named) target.Param {
		p := target.Param{Type: n.Obj().Name()}
		if n.Obj().Pkg() != self && n.Obj().Pkg() != nil {
			p.Pkg, p.PkgName = n.Obj().Pkg().Path(), n.Obj().Pkg().Name()
		}
		return p
	}
	if sig, ok := t.Underlying().(*types.Signature); ok && !sig.Variadic() && sig.TypeParams().Len() == 0 {
		// a callback: a function that does nothing is a valid value, and the
		// code that calls it is what the input drives
		q := func(p *types.Package) string {
			if p == self {
				return "«|»"
			}
			return "«" + p.Path() + "|" + p.Name() + "»"
		}
		var b strings.Builder
		b.WriteString("func(")
		for i := 0; i < sig.Params().Len(); i++ {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "_ %s", types.TypeString(sig.Params().At(i).Type(), q))
		}
		b.WriteString(")")
		if sig.Results().Len() > 0 {
			b.WriteString(" (")
			for i := 0; i < sig.Results().Len(); i++ {
				if i > 0 {
					b.WriteString(", ")
				}
				fmt.Fprintf(&b, "r%d %s", i, types.TypeString(sig.Results().At(i).Type(), q))
			}
			b.WriteString(")")
		}
		return target.Param{Kind: "func", Type: b.String()}, true
	}
	switch tt := t.(type) {
	case *types.Pointer:
		if n, ok := tt.Elem().(*types.Named); ok {
			if p, ok := foreignCtor(n, true, self); ok {
				return p, true
			}
		}
		if nilChecked(fd, name) {
			if n, ok := tt.Elem().(*types.Named); ok {
				p := typeOf(n)
				p.Kind, p.TypePtr = "nil", true
				return p, true
			}
		}
	case *types.Named:
		if _, ok := tt.Underlying().(*types.Interface); ok {
			if pp := tt.Obj().Pkg(); pp != nil && pp.Path() == "io" {
				switch tt.Obj().Name() {
				case "Writer", "StringWriter", "ByteWriter", "ReadWriter":
					// a buffer: it never blocks and keeps what it is given in memory
					p := typeOf(tt)
					p.Pkg, p.PkgName = "io", "io"
					p.Kind = "impl"
					p.Impls = []target.Impl{{Pkg: "bytes", PkgName: "bytes", Name: "Buffer", Ptr: true}}
					return p, true
				}
			}
			if impls := implsOf(tt, self); len(impls) > 0 {
				p := typeOf(tt)
				p.Kind, p.Impls = "impl", impls
				return p, true
			}
			if p, ok := factoryOf(tt, self); ok {
				return p, true
			}
			if nilChecked(fd, name) {
				p := typeOf(tt)
				p.Kind = "nil"
				return p, true
			}
			return target.Param{}, false
		}
		if _, ok := tt.Underlying().(*types.Struct); ok {
			if p, ok := foreignCtor(tt, false, self); ok {
				return p, true
			}
		}
	}
	return target.Param{}, false
}

// builderChain looks for a path from a scalar-only function to code that takes
// input: F(numbers) returns a value whose method (or a method of what that
// returns, at most two zero-argument steps) takes a []byte or a string. The
// shortest path wins, ties by method name. nil when there is none.
func builderChain(sig *types.Signature) *target.Chain {
	if sig.Results().Len() != 1 {
		return nil
	}
	var find func(t types.Type, steps []string) *target.Chain
	find = func(t types.Type, steps []string) *target.Chain {
		if _, ok := types.Unalias(t).Underlying().(*types.Basic); ok {
			return nil
		}
		if _, isNamed := types.Unalias(t).(*types.Named); isNamed {
			if _, isIface := t.Underlying().(*types.Interface); !isIface {
				t = types.NewPointer(t)
			}
		}
		ms := types.NewMethodSet(t)
		var next []*types.Func
		for i := 0; i < ms.Len(); i++ {
			if f, ok := ms.At(i).Obj().(*types.Func); ok && f.Exported() {
				next = append(next, f)
			}
		}
		sort.Slice(next, func(i, j int) bool { return next[i].Name() < next[j].Name() })
		for _, f := range next {
			s := f.Type().(*types.Signature)
			if s.Variadic() || s.Params().Len() != 1 || s.Results().Len() > 2 {
				continue
			}
			kind := ""
			switch pt := s.Params().At(0).Type().Underlying().(type) {
			case *types.Slice:
				if b, ok := pt.Elem().Underlying().(*types.Basic); ok && b.Kind() == types.Byte {
					kind = "bytes"
				}
			case *types.Basic:
				if pt.Kind() == types.String {
					kind = "string"
				}
			}
			if kind != "" && s.Params().At(0).Type() == s.Params().At(0).Type().Underlying() {
				return &target.Chain{Steps: steps, Final: f.Name(), FinalKind: kind, FinalResults: s.Results().Len()}
			}
		}
		if len(steps) >= 2 {
			return nil
		}
		for _, f := range next {
			s := f.Type().(*types.Signature)
			if s.Params().Len() == 0 && s.Results().Len() == 1 {
				if c := find(s.Results().At(0).Type(), append(append([]string(nil), steps...), f.Name())); c != nil {
					return c
				}
			}
		}
		return nil
	}
	return find(sig.Results().At(0).Type(), nil)
}

// maxPresets bounds how many ready-made values fill a slice argument.
const maxPresets = 4

// presetsOf lists exported variables and constants of exactly type n declared
// in its package, spread evenly over the sorted names so that a long list
// (language.Tag has hundreds) contributes different members. A slice built
// from them is a configuration the library authors themselves wrote down.
func presetsOf(n *types.Named) []string {
	pp := n.Obj().Pkg()
	if pp == nil || n.TypeParams().Len() > 0 {
		return nil
	}
	var all []string
	scope := pp.Scope()
	for _, nm := range scope.Names() {
		o := scope.Lookup(nm)
		if !o.Exported() {
			continue
		}
		switch o.(type) {
		case *types.Var, *types.Const:
			if types.Identical(o.Type(), n) {
				all = append(all, nm)
			}
		}
	}
	if len(all) <= maxPresets {
		return all
	}
	var out []string
	for i := 0; i < maxPresets; i++ {
		out = append(out, all[i*len(all)/maxPresets])
	}
	return out
}

// factoryArgs classifies the arguments of a function that builds an interface:
// numbers and flags as usual, a slice of a named type from the type's presets.
// A variadic tail (options) is left out.
func factoryArgs(sig *types.Signature, self *types.Package) ([]target.Param, bool) {
	var args []target.Param
	for i := 0; i < sig.Params().Len(); i++ {
		if sig.Variadic() && i == sig.Params().Len()-1 {
			continue
		}
		t := types.Unalias(sig.Params().At(i).Type())
		var a target.Param
		ok := false
		if sl, isSlice := t.(*types.Slice); isSlice {
			if en, isNamed := types.Unalias(sl.Elem()).(*types.Named); isNamed {
				if pr := presetsOf(en); len(pr) > 0 {
					a = target.Param{Kind: "presets", Type: en.Obj().Name(), Presets: pr}
					a.Pkg, a.PkgName = en.Obj().Pkg().Path(), en.Obj().Pkg().Name()
					ok = true
				}
			}
		} else {
			a, ok = scalarArg(t, self)
		}
		if !ok {
			return nil, false
		}
		a.Name = sig.Params().At(i).Name()
		args = append(args, a)
	}
	return args, true
}

// factoryOf builds an interface parameter that has no implementation to
// instantiate (the real ones come out of a constructor, as language.Matcher
// does from NewMatcher): an exported function of the interface's package whose
// only result is the interface. Among several the one with most arguments wins.
func factoryOf(n *types.Named, self *types.Package) (target.Param, bool) {
	o := n.Obj()
	if o.Pkg() == nil || !ast.IsExported(o.Name()) || n.TypeParams().Len() > 0 {
		return target.Param{}, false
	}
	scope := o.Pkg().Scope()
	var best *target.Param
	for _, nm := range scope.Names() {
		fn, ok := scope.Lookup(nm).(*types.Func)
		if !ok || !fn.Exported() {
			continue
		}
		sig := fn.Type().(*types.Signature)
		if sig.TypeParams().Len() > 0 || sig.Recv() != nil || sig.Results().Len() != 1 ||
			!types.Identical(types.Unalias(sig.Results().At(0).Type()), n) {
			continue
		}
		args, ok := factoryArgs(sig, self)
		if !ok {
			continue
		}
		cand := target.Param{Kind: "factory", Type: o.Name(), Ctor: nm, CtorArgs: args}
		if o.Pkg() != self {
			cand.Pkg, cand.PkgName = o.Pkg().Path(), o.Pkg().Name()
		}
		if best == nil || len(cand.CtorArgs) > len(best.CtorArgs) {
			c := cand
			best = &c
		}
	}
	if best == nil {
		return target.Param{}, false
	}
	return *best, true
}
