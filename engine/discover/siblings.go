package discover

import (
	"go/types"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/keyorixhq/corobix/engine/target"
)

// Sibling functions: two exported functions of one package whose names differ only
// by a form suffix (Parse, ParseBytes, ParseString), that take the same data in
// different forms and return the same types. They are two ways into one parser, so
// for any input they must agree: both accept or both reject, and the values are equal.
// A disagreement is the kind of bug a single-function fuzzer cannot see, because each
// function alone looks fine.
//
// The match is deliberately narrow, like the round-trip pairs: a wrong guess would
// report a difference that is by design, which is the worst thing this tool can do.
// Only the suffixes Bytes and String, only one parameter each (the data), identical
// results, no generics, no variadics, no receivers.
func findSiblings(pkg *packages.Package, root string, cgo bool) []target.Target {
	scope := pkg.Types.Scope()
	get := func(name string) *types.Signature {
		fn, ok := scope.Lookup(name).(*types.Func)
		if !ok || !fn.Exported() {
			return nil
		}
		s := fn.Type().(*types.Signature)
		if s.Recv() != nil || s.TypeParams().Len() > 0 || s.Variadic() {
			return nil
		}
		return s
	}
	// Base names: a name N such that N+"Bytes" or N+"String" exists as a function.
	bases := map[string]bool{}
	for _, n := range scope.Names() {
		for _, suf := range []string{"Bytes", "String"} {
			if strings.HasSuffix(n, suf) && len(n) > len(suf) && get(n) != nil {
				bases[strings.TrimSuffix(n, suf)] = true
			}
		}
	}
	names := make([]string, 0, len(bases))
	for b := range bases {
		names = append(names, b)
	}
	sort.Strings(names)

	var out []target.Target
	for _, base := range names {
		var pairs [][2]string
		switch {
		case get(base) != nil:
			pairs = append(pairs, [2]string{base, base + "Bytes"}, [2]string{base, base + "String"})
		default:
			pairs = append(pairs, [2]string{base + "Bytes", base + "String"})
		}
		for _, pn := range pairs {
			sa, sb := get(pn[0]), get(pn[1])
			if sa == nil || sb == nil {
				continue
			}
			pr, ok := siblingPair(pn[0], pn[1], sa, sb)
			if !ok {
				continue
			}
			fn := scope.Lookup(pn[1]).(*types.Func)
			pos := pkg.Fset.Position(fn.Pos())
			out = append(out, target.Target{
				ID: pkg.Name + ".Sibling(" + pn[0] + "," + pn[1] + ")", PkgPath: pkg.PkgPath, Internal: target.IsInternalPath(pkg.PkgPath), PkgName: pkg.Name,
				PkgDir: pkgDir(pkg, root), File: pos.Filename, Line: pos.Line, Name: "Sibling_" + pn[1], Class: "sibling",
				Params:  []target.Param{{Name: "data", Kind: pr.DataKind, Type: map[string]string{"bytes": "[]byte", "string": "string"}[pr.DataKind], Payload: true}},
				Returns: pr.Results, Pair: pr, Cgo: cgo, Score: 8,
				Reasons: []string{
					pn[0] + " and " + pn[1] + " are two forms of one entry point: checks that they accept the same inputs and return the same value",
					"a disagreement between them means one of the two is wrong",
				},
			})
		}
	}
	return out
}

// siblingPair decides whether two signatures are siblings and describes the pair.
func siblingPair(a, b string, sa, sb *types.Signature) (*target.Pair, bool) {
	if sa.Params().Len() != 1 || sb.Params().Len() != 1 {
		return nil, false
	}
	ka, kb := dataKind(sa.Params().At(0).Type()), dataKind(sb.Params().At(0).Type())
	if ka == "" || kb == "" {
		return nil, false
	}
	n := sa.Results().Len()
	if n == 0 || n > 3 || sb.Results().Len() != n {
		return nil, false
	}
	for i := 0; i < n; i++ {
		if !types.Identical(sa.Results().At(i).Type(), sb.Results().At(i).Type()) {
			return nil, false
		}
	}
	errLast := isErr(sa.Results().At(n - 1).Type())
	results := n
	if errLast {
		results = n - 1
	}
	// An error anywhere but last, or two functions with no result to compare.
	for i := 0; i < results; i++ {
		if isErr(sa.Results().At(i).Type()) {
			return nil, false
		}
	}
	return &target.Pair{Enc: a, Dec: b, Shape: "sibling", DataKind: ka, DataKindB: kb, Results: results, ErrLast: errLast}, true
}
