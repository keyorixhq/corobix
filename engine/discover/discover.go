// Package discover answers "which functions in this module are worth fuzzing,
// and can crbx-fz drive them without help?". It is fully deterministic: go/packages
// plus go/types, a list of signature classes, and a ranking whose every point
// comes with a one-line reason that is shown to the user.
package discover

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/keyorixhq/corobix/engine/target"
)

// Options controls a scan.
type Options struct {
	Root    string
	Exclude []string // substrings of package paths to skip
	Max     int      // keep at most this many targets (0 = unlimited)
}

// Result is what a scan found.
type Result struct {
	Module   string
	Packages int
	Funcs    int
	Targets  []target.Target // fuzzable, ranked, capped to Max
	Overflow []target.Target // fuzzable but below the cap
	Near     []target.Target // looked interesting but crbx-fz cannot drive them (Skipped says why)
	Inv      []InvEntry      // every exported function and method with its disposition (see inventory.go)
}

// Scan loads the module and classifies every exported function and method.
func Scan(o Options) (*Result, error) {
	cfg := &packages.Config{
		Dir: o.Root,
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports |
			packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedModule,
		Tests: false,
	}
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		return nil, ExplainLoad(err.Error())
	}
	if le := wholeModuleBroken(pkgs); le != nil {
		return nil, le
	}
	world = pkgs
	moduleDir, moduleExtra, extraLoaded = "", nil, false
	for _, pkg := range pkgs {
		if pkg.Module != nil && pkg.Module.Dir != "" {
			moduleDir = pkg.Module.Dir
			break
		}
	}
	defer func() { world, moduleDir, moduleExtra, extraLoaded = nil, "", nil, false }()
	res := &Result{}
	var all, near []target.Target
	for _, pkg := range pkgs {
		if pkg.Module != nil && res.Module == "" {
			res.Module = pkg.Module.Path
		}
		if pkg.Types == nil || pkg.Name == "main" || len(pkg.Syntax) == 0 {
			continue
		}
		if skipPkg(pkg.PkgPath, o.Exclude) {
			continue
		}
		res.Packages++
		ts, ns, nf, iv := scanPackage(pkg, o.Root)
		res.Inv = append(res.Inv, iv...)
		res.Funcs += nf
		all = append(all, ts...)
		near = append(near, ns...)
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Score != all[j].Score {
			return all[i].Score > all[j].Score
		}
		return all[i].ID < all[j].ID
	})
	if o.Max > 0 && len(all) > o.Max {
		res.Overflow = all[o.Max:]
		all = all[:o.Max]
	}
	res.Targets = all
	res.Near = near
	return res, nil
}

func skipPkg(path string, ex []string) bool {
	if strings.Contains(path, "/.crbx-fz") || strings.Contains(path, "/vendor/") || strings.Contains(path, "/testdata/") {
		return true
	}
	for _, e := range ex {
		if e != "" && strings.Contains(path, e) {
			return true
		}
	}
	return false
}

var sideEffectName = regexp.MustCompile(`^(Run|Serve|Start|Stop|Listen|Delete|Remove|Kill|Exec|Shutdown|Fatal|Exit|Send|Post|Upload|Download|Fetch|Dial|Connect|Install|Uninstall|Mkdir|Chmod|Chown|Rename|Truncate|Sleep|Wait|Notify|Publish|Subscribe)`)

var nameHints = []string{"parse", "decode", "unmarshal", "read", "load", "render", "verify", "validate", "extract", "unzip",
	"expand", "match", "compile", "scan", "token", "lex", "deserial", "unquote", "unescape", "sanitize", "normalize",
	"convert", "format", "evaluate", "eval", "interpret", "unpack", "inflate", "uncompress", "decompress", "split", "resolve"}

// scanPackage classifies one package. It returns fuzzable targets, near
// misses, and the number of exported funcs/methods looked at.
func scanPackage(pkg *packages.Package, root string) (targets, near []target.Target, funcs int, inv []InvEntry) {
	cgo := false
	for _, f := range pkg.CompiledGoFiles {
		b := filepath.Base(f)
		if strings.HasPrefix(b, "_cgo_") || strings.HasSuffix(b, ".cgo1.go") {
			cgo = true
		}
	}
	netish := pkg.Imports["net/http"] != nil || pkg.Imports["net"] != nil
	dataish := false
	for p := range pkg.Imports {
		if strings.HasPrefix(p, "encoding/") || p == "compress/flate" || p == "archive/zip" || p == "bufio" {
			dataish = true
		}
	}
	// The name check below ("Delete", "Send"...) only means something in a package
	// that can reach the world outside the process: without these imports a
	// Delete is an operation on a value, like jsonparser.Delete on a byte slice.
	reachesOutside := false
	for _, p := range []string{"os", "os/exec", "net", "net/http", "syscall", "database/sql", "io/ioutil", "plugin"} {
		if pkg.Imports[p] != nil {
			reachesOutside = true
		}
	}
	ctors := findCtors(pkg)
	producers := findProducers(pkg)
	account := func(fd *ast.FuncDecl, status, reason, class string) {
		pos := pkg.Fset.Position(fd.Pos())
		inv = append(inv, InvEntry{ID: declID(pkg, fd), Pkg: pkg.PkgPath, Kind: declKind(fd), File: pos.Filename, Line: pos.Line, Status: status, Reason: reason, Class: class})
	}

	for _, file := range pkg.Syntax {
		fname := pkg.Fset.Position(file.Pos()).Filename
		if strings.HasSuffix(fname, "_test.go") {
			continue
		}
		for _, d := range file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Name == nil || !ast.IsExported(fd.Name.Name) {
				continue
			}
			if fd.Body == nil {
				account(fd, StatusExcluded, "declared without a body (assembly or linkname)", "")
				continue
			}
			obj, _ := pkg.TypesInfo.Defs[fd.Name].(*types.Func)
			if obj == nil {
				account(fd, StatusExcluded, "no type information for the declaration", "")
				continue
			}
			sig, _ := obj.Type().(*types.Signature)
			if sig == nil {
				account(fd, StatusExcluded, "no signature in the type information", "")
				continue
			}
			if sig.TypeParams().Len() > 0 {
				account(fd, StatusNotFuzzable, "generic function: the harness generator cannot instantiate type parameters", "")
				continue
			}
			recvName, recvPtr, recvNamed := "", false, (*types.Named)(nil)
			if sig.Recv() != nil {
				rt := sig.Recv().Type()
				if p, ok := rt.(*types.Pointer); ok {
					recvPtr = true
					rt = p.Elem()
				}
				n, ok := rt.(*types.Named)
				if !ok || n.Obj().Pkg() != pkg.Types || !ast.IsExported(n.Obj().Name()) {
					account(fd, StatusExcluded, "method of a type that is not exported or not declared in this package: not part of the public API", "")
					continue
				}
				if n.TypeParams().Len() > 0 {
					account(fd, StatusNotFuzzable, "method of a generic type: the harness generator cannot instantiate type parameters", "")
					continue
				}
				recvNamed, recvName = n, n.Obj().Name()
			}
			funcs++
			pos := pkg.Fset.Position(fd.Pos())
			t := target.Target{
				PkgPath: pkg.PkgPath, Internal: target.IsInternalPath(pkg.PkgPath), PkgName: pkg.Name, PkgDir: pkgDir(pkg, root),
				File: pos.Filename, Line: pos.Line, Name: fd.Name.Name, Recv: recvName, RecvPtr: recvPtr,
				Returns: sig.Results().Len(), Cgo: cgo,
			}
			t.ID = pkg.Name + "." + fd.Name.Name
			if recvName != "" {
				t.ID = pkg.Name + "." + recvName + "." + fd.Name.Name
			}

			// Parameters.
			var kinds []string
			okAll := true
			why := ""
			for i := 0; i < sig.Params().Len(); i++ {
				v := sig.Params().At(i)
				p, ok, reason := classify(v.Type(), pkg.Types, 0)
				if !ok {
					if rp, rok := rescue(v.Type(), v.Name(), fd, pkg.Types); rok {
						p, ok = rp, true
					}
				}
				if sig.Variadic() && i == sig.Params().Len()-1 {
					// The variadic tail is optional: a list of strings is driven from
					// the input, anything else is left out (the call passes none).
					if ok && p.Kind == "strings" {
						p.Variadic = true
					} else {
						continue
					}
				}
				if !ok {
					okAll, why = false, fmt.Sprintf("parameter %q: %s", v.Name(), reason)
					break
				}
				p.Name = v.Name()
				t.Params = append(t.Params, p)
				kinds = append(kinds, p.Kind)
			}
			if okAll {
				anyToInput(t.Name, t.Params)
				for i, p := range t.Params {
					kinds[i] = p.Kind
				}
			}
			if !okAll {
				account(fd, StatusNotFuzzable, why, "")
				if looksInteresting(t.Name) {
					t.Skipped = why
					near = append(near, t)
				}
				continue
			}
			var chain *producer
			if !hasInput(t.Params) && recvNamed != nil {
				if p, ok := producers[recvName]; ok {
					chain = &p
				}
			}
			if !hasInput(t.Params) && chain == nil && recvName == "" && len(t.Params) > 0 {
				if c := builderChain(sig); c != nil {
					t.Chain = c
					t.Class = map[string]string{"bytes": "bytes", "string": "text"}[c.FinalKind]
					t.Score, t.Reasons = rank(t, fd, kinds, netish, dataish, cgo)
					t.Reasons = append(t.Reasons, "the input reaches code through the value this function returns: "+t.Name+"(...)."+strings.Join(append(append([]string(nil), c.Steps...), c.Final), ".")+"(input)")
					account(fd, StatusFuzzable, "chained: the input is passed to the "+c.Final+" method of the returned value", "chain")
					targets = append(targets, t)
					continue
				}
			}
			if !hasInput(t.Params) && chain == nil {
				if recvName != "" {
					account(fd, StatusNotFuzzable, "method with no input parameter: its input is the receiver's state, which needs a call chain (a constructor or Parse first); chains are not built yet", "stateful")
				} else {
					account(fd, StatusNotFuzzable, "no parameter that carries input (scalar-only or no parameters): not interesting enough to list", "")
				}
				continue
			}
			markPayload(t.Params)
			if strings.HasPrefix(t.Name, "Must") {
				t.Skipped = "panics on purpose when given bad input (the Must* convention); the non-Must version is the one to fuzz"
				account(fd, StatusNotFuzzable, t.Skipped, classOf(t.Params))
				near = append(near, t)
				continue
			}
			if r := sideEffects(fd); r != "" {
				t.Skipped = "skipped for safety: " + r
				account(fd, StatusNotFuzzable, t.Skipped, classOf(t.Params))
				near = append(near, t)
				continue
			}
			if sideEffectName.MatchString(t.Name) && (reachesOutside || cgo) {
				t.Skipped = "skipped for safety: the name suggests it changes things outside the process"
				account(fd, StatusNotFuzzable, t.Skipped, classOf(t.Params))
				near = append(near, t)
				continue
			}
			if recvNamed != nil && chain == nil {
				c, why := ctorFor(recvNamed, ctors)
				if why != "" {
					if p, ok := producers[recvName]; ok {
						chain = &p
					} else {
						t.Skipped = why
						account(fd, StatusNotFuzzable, why, classOf(t.Params))
						near = append(near, t)
						continue
					}
				} else {
					t.Ctor, t.CtorPtr, t.CtorErr, t.CtorArgs = c.name, c.ptr, c.err, c.args
					if c.name == "" {
						t.RecvFields = recvFields(recvNamed, pkg.Types)
					}
				}
			}
			if chain != nil {
				t.Producer, t.ProducerKind, t.ProducerPtr, t.ProducerErr = chain.name, chain.kind, chain.ptr, chain.err
			}

			t.Class = classOf(t.Params)
			if chain != nil && !hasInput(t.Params) {
				t.Class = map[string]string{"bytes": "bytes", "string": "text", "reader": "stream"}[chain.kind]
			}
			t.Score, t.Reasons = rank(t, fd, kinds, netish, dataish, cgo)
			if chain != nil {
				t.Score += 2
				t.Reasons = append(t.Reasons, "the input reaches this method through "+chain.name+", which builds the "+recvName+" from raw "+chain.kind)
			}
			if chain != nil {
				account(fd, StatusFuzzable, "chained: "+chain.name+" builds the receiver from the input", "chain")
			} else {
				account(fd, StatusFuzzable, "", t.Class)
			}
			targets = append(targets, t)
		}
	}
	targets = append(targets, findPairs(pkg, root, cgo)...)
	targets = append(targets, findSiblings(pkg, root, cgo)...)
	return targets, near, funcs, inv
}

func pkgDir(pkg *packages.Package, root string) string {
	if len(pkg.GoFiles) > 0 {
		return filepath.Dir(pkg.GoFiles[0])
	}
	return root
}

func looksInteresting(name string) bool {
	l := strings.ToLower(name)
	for _, h := range nameHints {
		if strings.Contains(l, h) {
			return true
		}
	}
	return false
}

func hasInput(ps []target.Param) bool {
	for _, p := range ps {
		switch p.Kind {
		case "bytes", "string", "reader", "anystr", "anyjson", "httpresp":
			return true
		case "strings":
			// a list of strings alone is a helper (Join, Concat); next to an object
			// the harness built (a matcher, a decoder) the strings are what it works on
			for _, q := range ps {
				if q.Kind == "factory" || q.Kind == "impl" || q.Kind == "ctor" {
					return true
				}
			}
		case "struct", "ptrstruct":
			if hasInput(p.Fields) {
				return true
			}
		}
	}
	return false
}

// markPayload flags the last bytes/string/reader parameter: the harness feeds it
// the rest of the fuzz input unchanged, so single-input parsers get exactly the
// bytes the fuzzer produced (seeds and crashers stay readable).
func markPayload(ps []target.Param) {
	for i := len(ps) - 1; i >= 0; i-- {
		switch ps[i].Kind {
		case "bytes", "string", "reader", "anyjson", "httpresp":
			ps[i].Payload = true
			return
		}
	}
}

func classOf(ps []target.Param) string {
	n, kind := 0, ""
	for _, p := range ps {
		switch p.Kind {
		case "ctx":
		case "bytes", "string", "reader", "anyjson", "httpresp":
			n++
			kind = p.Kind
			if kind == "anyjson" {
				kind = "string"
			}
			if kind == "httpresp" {
				kind = "bytes"
			}
		default:
			return map[bool]string{true: "struct", false: "mixed"}[p.Kind == "struct" || p.Kind == "ptrstruct"]
		}
	}
	if n == 1 && len(ps) <= 2 {
		return map[string]string{"bytes": "bytes", "string": "text", "reader": "stream"}[kind]
	}
	return "mixed"
}

// ---- types ----------------------------------------------------------------

func classify(t types.Type, self *types.Package, depth int) (target.Param, bool, string) {
	t = types.Unalias(t)
	q := func(p *types.Package) string {
		if p == self {
			return "target"
		}
		return p.Path()
	}
	switch tt := t.(type) {
	case *types.Basic:
		return basicParam(tt, types.TypeString(t, q))
	case *types.Named:
		o := tt.Obj()
		if o.Pkg() != nil {
			switch o.Pkg().Path() + "." + o.Name() {
			case "io.Reader", "io.ReadSeeker", "io.ReaderAt", "io.ByteReader", "io.RuneReader":
				// a bytes.Reader satisfies each of these
				return target.Param{Kind: "reader", Type: o.Pkg().Path() + "." + o.Name()}, true, ""
			case "context.Context":
				return target.Param{Kind: "ctx", Type: "context.Context"}, true, ""
			case "encoding/asn1.ObjectIdentifier":
				return target.Param{Kind: "oid", Type: "encoding/asn1.ObjectIdentifier"}, true, ""
			case "crypto/x509.SignatureAlgorithm", "crypto/x509.PublicKeyAlgorithm",
				"crypto/x509.KeyUsage", "crypto/x509.ExtKeyUsage", "crypto.Hash":
				return target.Param{Kind: "stdint", Type: o.Pkg().Path() + "." + o.Name()}, true, ""
			}
		}
		if o.Pkg() != self && o.Pkg() != nil {
			return target.Param{}, false, "type " + o.Pkg().Path() + "." + o.Name() + " is from another package"
		}
		if o.Pkg() == nil { // error and friends
			return target.Param{}, false, "type " + o.Name() + " is not supported"
		}
		if tt.TypeArgs().Len() > 0 || tt.TypeParams().Len() > 0 {
			return target.Param{}, false, "generic type"
		}
		switch u := tt.Underlying().(type) {
		case *types.Basic:
			return basicParam(u, types.TypeString(t, q))
		case *types.Slice:
			if isByte(u.Elem()) {
				return target.Param{Kind: "bytes", Type: types.TypeString(t, q)}, true, ""
			}
		case *types.Struct:
			return structParam(tt, u, self, depth, false)
		}
		return target.Param{}, false, "type " + o.Name() + " has no generator yet"
	case *types.Slice:
		if isByte(tt.Elem()) {
			return target.Param{Kind: "bytes", Type: "[]byte"}, true, ""
		}
		if isX509Cert(tt.Elem()) {
			return target.Param{Kind: "certs", Type: "[]*crypto/x509.Certificate"}, true, ""
		}
		if ts, ok := stringElem(tt.Elem(), self); ok {
			return target.Param{Kind: "strings", Type: "[]" + types.TypeString(ts, q)}, true, ""
		}
		return target.Param{}, false, "slice of non-byte elements"
	case *types.Interface:
		if tt.NumMethods() == 0 {
			// interface{} / any, usually a decode destination: the harness passes a
			// pointer to an empty interface value
			return target.Param{Kind: "anyptr", Type: "interface{}"}, true, ""
		}
	case *types.Pointer:
		if n, ok := tt.Elem().(*types.Named); ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "net/http" && n.Obj().Name() == "Response" {
			// a reply the code under test reads: status, content type and body come from the input
			return target.Param{Kind: "httpresp", Type: "*net/http.Response"}, true, ""
		}
		if n, ok := tt.Elem().(*types.Named); ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "crypto/x509" {
			switch n.Obj().Name() {
			case "Certificate":
				return target.Param{Kind: "cert", Type: "*crypto/x509.Certificate"}, true, ""
			case "CertPool":
				return target.Param{Kind: "certpool", Type: "*crypto/x509.CertPool"}, true, ""
			}
		}
		if n, ok := tt.Elem().(*types.Named); ok && n.Obj().Pkg() == self {
			if st, ok := n.Underlying().(*types.Struct); ok {
				return structParam(n, st, self, depth, true)
			}
		}
		return target.Param{}, false, "pointer to unsupported type"
	}
	return target.Param{}, false, "unsupported type " + t.String()
}

// stringElem reports whether t is string or a named string type of the target
// package, the element of a list the harness can build from the input.
func stringElem(t types.Type, self *types.Package) (types.Type, bool) {
	t = types.Unalias(t)
	switch tt := t.(type) {
	case *types.Basic:
		if tt.Kind() == types.String {
			return t, true
		}
	case *types.Named:
		if tt.Obj().Pkg() == self && tt.TypeParams().Len() == 0 {
			if b, ok := tt.Underlying().(*types.Basic); ok && b.Kind() == types.String {
				return t, true
			}
		}
	}
	return nil, false
}

// isX509Cert reports whether t is *crypto/x509.Certificate.
func isX509Cert(t types.Type) bool {
	p, ok := t.(*types.Pointer)
	if !ok {
		return false
	}
	n, ok := p.Elem().(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "crypto/x509" && n.Obj().Name() == "Certificate"
}

func basicParam(b *types.Basic, text string) (target.Param, bool, string) {
	switch {
	case b.Kind() == types.String:
		return target.Param{Kind: "string", Type: text}, true, ""
	case b.Kind() == types.Bool:
		return target.Param{Kind: "bool", Type: text}, true, ""
	case b.Info()&types.IsInteger != 0 && b.Info()&types.IsUnsigned == 0:
		return target.Param{Kind: "int", Type: text}, true, ""
	case b.Info()&types.IsInteger != 0 && b.Kind() != types.Uintptr:
		return target.Param{Kind: "uint", Type: text}, true, ""
	case b.Info()&types.IsFloat != 0:
		return target.Param{Kind: "float", Type: text}, true, ""
	}
	return target.Param{}, false, "basic type " + b.Name() + " is not supported"
}

func isByte(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.Uint8
}

func structParam(n *types.Named, st *types.Struct, self *types.Package, depth int, ptr bool) (target.Param, bool, string) {
	if depth >= 2 {
		return target.Param{}, false, "struct nested too deeply"
	}
	p := target.Param{Kind: "struct", Type: "target." + n.Obj().Name()}
	if ptr {
		p.Kind = "ptrstruct"
	}
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		if !f.Exported() || f.Embedded() {
			continue
		}
		fp, ok, _ := classify(f.Type(), self, depth+1)
		if ok && fp.Kind == "anyptr" {
			// an interface{} field of an options or parameter struct holds the
			// input itself (a parser's Source), not a decode destination
			fp = target.Param{Kind: "anystr", Type: "interface{}"}
		}
		if !ok || fp.Kind == "ctx" || fp.Kind == "reader" {
			continue
		}
		fp.Name = f.Name()
		p.Fields = append(p.Fields, fp)
	}
	if len(p.Fields) == 0 {
		return target.Param{}, false, "struct " + n.Obj().Name() + " has no fields crbx-fz can fill"
	}
	return p, true, ""
}

// ---- receivers ------------------------------------------------------------

type ctor struct {
	name     string
	ptr, err bool
	args     []target.Param // plain number or flag arguments the harness fills from the input
}

// findCtors maps a type name to an argument-free constructor New<T>() or New(),
// or to a New* constructor whose arguments are numbers and flags with at least
// one named flag type (NewWithExtensions(ext)): the flags are configuration
// worth fuzzing, so that constructor wins over the plain one.
func findCtors(pkg *packages.Package) map[string]ctor {
	out := map[string]ctor{}
	scope := pkg.Types.Scope()
	for _, nm := range scope.Names() {
		fn, ok := scope.Lookup(nm).(*types.Func)
		if !ok || !strings.HasPrefix(nm, "New") || !fn.Exported() {
			continue
		}
		sig := fn.Type().(*types.Signature)
		if sig.Results().Len() < 1 || sig.Results().Len() > 2 || sig.TypeParams().Len() > 0 {
			continue
		}
		var args []target.Param
		if sig.Params().Len() != 0 {
			var ok bool
			if args, ok = scalarSignature(sig, pkg.Types); !ok || !hasFlags(args) {
				continue
			}
		}
		rt, ptr := sig.Results().At(0).Type(), false
		if p, ok := rt.(*types.Pointer); ok {
			rt, ptr = p.Elem(), true
		}
		n, ok := rt.(*types.Named)
		if !ok || n.Obj().Pkg() != pkg.Types {
			continue
		}
		hasErr := sig.Results().Len() == 2
		if hasErr && sig.Results().At(1).Type().String() != "error" {
			continue
		}
		if len(args) > 0 || nm == "New" || nm == "New"+n.Obj().Name() {
			if old, ok := out[n.Obj().Name()]; ok && len(old.args) >= len(args) {
				continue
			}
			out[n.Obj().Name()] = ctor{name: nm, ptr: ptr, err: hasErr, args: args}
		}
	}
	return out
}

func hasFlags(ps []target.Param) bool {
	for _, p := range ps {
		if p.Kind == "flags" {
			return true
		}
	}
	return false
}

// recvFields lists the exported number and bool fields of a struct receiver
// built as a zero value: an options type (UnmarshalOptions{DiscardUnknown})
// whose settings change what the method does.
func recvFields(n *types.Named, self *types.Package) []target.Param {
	st, ok := n.Underlying().(*types.Struct)
	if !ok {
		return nil
	}
	var out []target.Param
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		if !f.Exported() || f.Embedded() {
			continue
		}
		if p, ok := scalarArg(f.Type(), self); ok {
			p.Name = f.Name()
			out = append(out, p)
		}
	}
	return out
}

// ctorFor chooses how the harness gets a receiver. A zero value is only used
// when it is plausibly usable: a struct whose unexported fields are plain
// values. Types that need initialisation would crash on a nil map/pointer in a
// way that says nothing about the library, so crbx-fz refuses to guess.
func ctorFor(n *types.Named, ctors map[string]ctor) (ctor, string) {
	if c, ok := ctors[n.Obj().Name()]; ok {
		return c, ""
	}
	switch u := n.Underlying().(type) {
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			f := u.Field(i)
			if f.Exported() {
				// an exported field is a setting the caller chooses; nil is its
				// documented default
				continue
			}
			switch f.Type().Underlying().(type) {
			case *types.Pointer, *types.Map, *types.Chan, *types.Signature, *types.Interface:
				return ctor{}, "needs a constructor: " + n.Obj().Name() + " has a " + f.Name() + " field that a zero value leaves nil, and there is no argument-free New" + n.Obj().Name() + "()"
			}
		}
		return ctor{}, ""
	case *types.Map:
		return ctor{}, "receiver type " + n.Obj().Name() + " is a map: its zero value is nil and writes to it panic, and there is no argument-free New" + n.Obj().Name() + "()"
	case *types.Interface, *types.Signature, *types.Chan:
		return ctor{}, "receiver type is an interface or function"
	}
	return ctor{}, ""
}

// ---- safety ---------------------------------------------------------------

var badCalls = map[string]map[string]bool{
	"os":      {"Exit": true, "Remove": true, "RemoveAll": true, "Rename": true, "Mkdir": true, "MkdirAll": true, "Create": true, "WriteFile": true, "Setenv": true, "Chdir": true, "Chmod": true, "Truncate": true, "OpenFile": true},
	"log":     {"Fatal": true, "Fatalf": true, "Fatalln": true},
	"exec":    {"Command": true, "CommandContext": true},
	"syscall": {"Exec": true, "Kill": true},
	"http":    {"ListenAndServe": true, "ListenAndServeTLS": true, "Get": true, "Post": true, "Head": true, "PostForm": true},
	"net":     {"Listen": true, "Dial": true, "DialTimeout": true},
}

// sideEffects looks only at calls written directly in the function body (not
// transitively). It exists to keep the run stage from deleting a user's files or
// killing its own process; the sandbox is the real defence.
func sideEffects(fd *ast.FuncDecl) string {
	var found string
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		se, ok := ce.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := se.X.(*ast.Ident); ok && badCalls[id.Name][se.Sel.Name] {
			found = "it calls " + id.Name + "." + se.Sel.Name
		}
		return true
	})
	return found
}

// ---- ranking --------------------------------------------------------------

func rank(t target.Target, fd *ast.FuncDecl, kinds []string, netish, dataish, cgo bool) (int, []string) {
	score := 1
	var why []string
	add := func(n int, s string) { score += n; why = append(why, s) }

	for _, k := range kinds {
		switch k {
		case "reader":
			add(3, "reads a stream (io.Reader) that callers usually fill with outside data")
		case "bytes":
			add(2, "takes raw bytes")
		case "string":
			add(1, "takes a string")
		case "httpresp":
			add(3, "reads an HTTP reply (*http.Response) whose status, headers and body come from outside")
		case "anyjson":
			add(1, "takes a decoded value (interface{}) that the harness builds from JSON input")
		}
		if len(why) > 0 {
			break
		}
	}
	l := strings.ToLower(t.Name)
	for _, h := range nameHints {
		if strings.Contains(l, h) {
			add(3, "name looks like input handling (\""+h+"\")")
			break
		}
	}
	if t.Returns > 0 {
		for _, rk := range []string{"error"} {
			_ = rk
		}
		add(1, "can report bad input as an error, so bad input is expected here")
	}
	idx, loops, rec := complexity(fd)
	if idx >= 3 {
		add(1+min(2, idx/8), fmt.Sprintf("indexes or slices its input in %d places", idx))
	}
	if loops >= 2 {
		add(1, fmt.Sprintf("%d loops (input-dependent work)", loops))
	}
	if rec {
		add(2, "calls itself (recursion depth can depend on the input)")
	}
	if netish {
		add(1, "package talks to the network")
	} else if dataish {
		add(1, "package decodes data formats")
	}
	if !strings.Contains(t.PkgPath, "/internal/") {
		add(1, "part of the public API of the module")
	}
	if cgo {
		add(1, "package uses cgo (C code is invisible to Go's fuzzer)")
	}
	return score, why
}

func complexity(fd *ast.FuncDecl) (idx, loops int, rec bool) {
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.IndexExpr, *ast.SliceExpr:
			idx++
		case *ast.ForStmt, *ast.RangeStmt:
			loops++
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && id.Name == fd.Name.Name {
				rec = true
			}
			if se, ok := x.Fun.(*ast.SelectorExpr); ok && se.Sel.Name == fd.Name.Name && fd.Recv != nil {
				rec = true
			}
		}
		return true
	})
	return
}

// Position helper kept for tests.
func lineOf(fset *token.FileSet, p token.Pos) int { return fset.Position(p).Line }

// ---- producers ------------------------------------------------------------

// producer is an exported function that builds a value of a package type from
// raw input: Parse(b []byte) (*T, error). It is how a method whose input is the
// receiver's state (Verify after Parse) gets a receiver the input made.
type producer struct {
	name     string
	kind     string // bytes, string or reader
	ptr, err bool
}

var producerPrefix = []string{"Parse", "Decode", "Unmarshal", "Read", "Load", "From", "New"}

// findProducers maps a type name to the best producer in the package: exactly
// one parameter ([]byte or string), results T or *T with an optional error.
// Parse beats Decode beats Unmarshal and so on; ties go to the shorter, then
// the alphabetically first name, so two runs choose the same one.
func findProducers(pkg *packages.Package) map[string]producer {
	best := map[string]producer{}
	rankOf := func(name string) int {
		for i, p := range producerPrefix {
			if strings.HasPrefix(name, p) {
				return i
			}
		}
		return -1
	}
	scope := pkg.Types.Scope()
	for _, nm := range scope.Names() {
		fn, ok := scope.Lookup(nm).(*types.Func)
		if !ok || !fn.Exported() || rankOf(nm) < 0 {
			continue
		}
		sig := fn.Type().(*types.Signature)
		if sig.Params().Len() != 1 || sig.Variadic() || sig.TypeParams().Len() > 0 || sig.Results().Len() < 1 || sig.Results().Len() > 2 {
			continue
		}
		kind := ""
		switch u := sig.Params().At(0).Type().Underlying().(type) {
		case *types.Slice:
			if isByte(u.Elem()) {
				kind = "bytes"
			}
		case *types.Basic:
			if u.Kind() == types.String {
				kind = "string"
			}
		}
		if n, ok := types.Unalias(sig.Params().At(0).Type()).(*types.Named); ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "io" && n.Obj().Name() == "Reader" {
			kind = "reader" // NewDecoder(r io.Reader): the harness hands it a bytes.Reader
		}
		if kind == "" {
			continue
		}
		rt, ptr := sig.Results().At(0).Type(), false
		if p, ok := rt.(*types.Pointer); ok {
			rt, ptr = p.Elem(), true
		}
		n, ok := rt.(*types.Named)
		if !ok || n.Obj().Pkg() != pkg.Types || !ast.IsExported(n.Obj().Name()) {
			continue
		}
		hasErr := sig.Results().Len() == 2
		if hasErr && sig.Results().At(1).Type().String() != "error" {
			continue
		}
		cand := producer{name: nm, kind: kind, ptr: ptr, err: hasErr}
		cur, have := best[n.Obj().Name()]
		if !have || rankOf(nm) < rankOf(cur.name) || (rankOf(nm) == rankOf(cur.name) && (len(nm) < len(cur.name) || (len(nm) == len(cur.name) && nm < cur.name))) {
			best[n.Obj().Name()] = cand
		}
	}
	return best
}

// valueConsumers are name prefixes of functions that take a decoded value and look it over
// (Validate(v any), Check, Eval, Match), as opposed to a decode destination (Unmarshal(data, &v)).
var valueConsumers = []string{"validate", "check", "eval", "match", "render", "convert", "normalize", "canonical", "verify", "diff", "compare", "walk", "visit", "lookup", "query", "select", "evaluate"}

// anyToInput turns the one interface{} parameter of a function that consumes a value into an
// input: the harness decodes the fuzz input as JSON into it (a nil value when it is not JSON).
// Functions that already have a bytes, string or reader parameter keep the destination reading,
// and so does every name that does not look like a consumer.
func anyToInput(name string, ps []target.Param) {
	l := strings.ToLower(name)
	ok := false
	for _, h := range valueConsumers {
		if strings.HasPrefix(l, h) {
			ok = true
			break
		}
	}
	if !ok {
		return
	}
	n := -1
	for i, p := range ps {
		switch p.Kind {
		case "bytes", "string", "reader", "anystr", "anyjson":
			return
		case "anyptr":
			if n >= 0 {
				return
			}
			n = i
		}
	}
	if n >= 0 {
		ps[n].Kind = "anyjson"
	}
}
