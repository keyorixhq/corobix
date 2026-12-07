package discover

import (
	"go/types"

	"golang.org/x/tools/go/packages"

	"github.com/keyorixhq/corobix/engine/target"
)

// Encoder/decoder name pairs recognised for the round-trip oracle. Only exact
// names are matched: a wrong guess would produce a false "round-trip broken"
// finding, which is the worst thing this tool can do.
var pairNames = [][2]string{
	{"Marshal", "Unmarshal"},
	{"Encode", "Decode"},
	{"Serialize", "Deserialize"},
	{"Format", "Parse"},
	{"Stringify", "Parse"},
	{"Marshal", "Parse"},
	{"Encode", "Parse"},
}

func dataKind(t types.Type) string {
	if b, ok := t.(*types.Basic); ok && b.Kind() == types.String {
		return "string"
	}
	if s, ok := t.(*types.Slice); ok && isByteBasic(s.Elem()) {
		return "bytes"
	}
	return ""
}

func isByteBasic(t types.Type) bool {
	b, ok := t.(*types.Basic)
	return ok && b.Kind() == types.Uint8
}

func isEmptyIface(t types.Type) bool {
	i, ok := t.Underlying().(*types.Interface)
	return ok && i.NumMethods() == 0
}

func isErr(t types.Type) bool { return t.String() == "error" }

// findPairs looks for package-level encode/decode pairs.
//
//	"any"   func Unmarshal(data []byte|string, v any) error  +  func Marshal(v any) ([]byte|string[, error])
//	"typed" func Parse(s []byte|string) (T, error)           +  func Format(x T) []byte|string [, error]
func findPairs(pkg *packages.Package, root string, cgo bool) []target.Target {
	var out []target.Target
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
	seen := map[string]bool{}
	for _, pn := range pairNames {
		encS, decS := get(pn[0]), get(pn[1])
		if encS == nil || decS == nil || seen[pn[1]] {
			continue
		}
		var pr *target.Pair
		// "any" shape.
		if decS.Params().Len() == 2 && decS.Results().Len() == 1 && isErr(decS.Results().At(0).Type()) &&
			isEmptyIface(decS.Params().At(1).Type()) && dataKind(decS.Params().At(0).Type()) != "" &&
			encS.Params().Len() == 1 && isEmptyIface(encS.Params().At(0).Type()) &&
			(encS.Results().Len() == 1 || (encS.Results().Len() == 2 && isErr(encS.Results().At(1).Type()))) &&
			dataKind(encS.Results().At(0).Type()) == dataKind(decS.Params().At(0).Type()) {
			pr = &target.Pair{Enc: pn[0], Dec: pn[1], Shape: "any", DataKind: dataKind(decS.Params().At(0).Type()), EncErr: encS.Results().Len() == 2}
		}
		// "typed" shape.
		if pr == nil && decS.Params().Len() == 1 && decS.Results().Len() == 2 && isErr(decS.Results().At(1).Type()) &&
			dataKind(decS.Params().At(0).Type()) != "" &&
			encS.Params().Len() == 1 && types.Identical(encS.Params().At(0).Type(), decS.Results().At(0).Type()) &&
			(encS.Results().Len() == 1 || (encS.Results().Len() == 2 && isErr(encS.Results().At(1).Type()))) &&
			dataKind(encS.Results().At(0).Type()) == dataKind(decS.Params().At(0).Type()) {
			pr = &target.Pair{Enc: pn[0], Dec: pn[1], Shape: "typed", DataKind: dataKind(decS.Params().At(0).Type()), EncErr: encS.Results().Len() == 2}
		}
		if pr == nil {
			continue
		}
		seen[pn[1]] = true
		fn := scope.Lookup(pn[1]).(*types.Func)
		pos := pkg.Fset.Position(fn.Pos())
		t := target.Target{
			ID: pkg.Name + ".RoundTrip(" + pn[1] + "," + pn[0] + ")", PkgPath: pkg.PkgPath, PkgName: pkg.Name,
			PkgDir: pkgDir(pkg, root), File: pos.Filename, Line: pos.Line, Name: "RoundTrip_" + pn[1], Class: "roundtrip",
			Params:  []target.Param{{Name: "data", Kind: pr.DataKind, Type: map[string]string{"bytes": "[]byte", "string": "string"}[pr.DataKind], Payload: true}},
			Returns: 1, Pair: pr, Cgo: cgo, Score: 9,
			Reasons: []string{
				pn[1] + "/" + pn[0] + " look like a decoder/encoder pair: checks that decode(encode(decode(x))) still equals decode(x)",
				"a decoder is where untrusted bytes become program state",
			},
		}
		out = append(out, t)
	}
	return out
}
