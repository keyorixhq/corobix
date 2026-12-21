// Package harness turns discovered targets into Go fuzz targets and checks that
// each one can actually see a failure before it is trusted.
//
// v0.1 is template-only: every harness is produced by deterministic code.
// The place where a model plugs in later is Generator (see ai.go in
// internal/ai): it may propose a harness body for a signature the templates do
// not cover, and the result goes through exactly the same Validate pipeline.
package harness

import (
	_ "embed"
	"encoding/pem"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"hash/fnv"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/keyorixhq/corobix/engine/target"
)

//go:embed guard.go.txt
var guardSource string

//go:embed guard_cpu_unix.go.txt
var guardCPUUnix string

//go:embed guard_x509.go.txt
var guardX509 string

//go:embed guard_sibling.go.txt
var guardSibling string

//go:embed confirm.go.txt
var confirmSource string

// ConfirmName is the name of the generated test that measures a kept input of
// t again outside fuzzing (see confirm.go.txt and package confirm).
func ConfirmName(t target.Target) string {
	return "TestCrbxConfirm_" + strings.TrimPrefix(t.FuzzFunc, "FuzzCrbx_")
}

//go:embed guard_cpu_other.go.txt
var guardCPUOther string

//go:embed vdiff.go.txt
var vdiffSource string

// VdiffName is the name of the generated test that prints one digest line per
// kept input of t, for the version differential (see vdiff.go.txt and package vdiff).
func VdiffName(t target.Target) string {
	return "TestCrbxVdiff_" + strings.TrimPrefix(t.FuzzFunc, "FuzzCrbx_")
}

// Statuses of a target's harness.
const (
	StatusValidated = "validated"  // compiles, seeds run, a planted panic is seen
	StatusSeedCrash = "seed-crash" // compiles and sees failures, but a seed already crashes the function
	StatusUnchecked = "unchecked"  // compiles and runs, the planted-defect check could not be applied
	StatusRejected  = "rejected"   // do not run: note says why
	StatusPending   = "pending"
)

// Dir returns the harness directory (absolute) for a target.
func Dir(root string, t target.Target) string {
	return filepath.Join(WorkDir(root), "harness", Slug(root, t))
}

var nonWord = regexp.MustCompile(`[^A-Za-z0-9]+`)

// Slug names the harness directory of a package: its directory inside the
// module, so two packages never share one.
func Slug(root string, t target.Target) string {
	rel, err := filepath.Rel(root, t.PkgDir)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		rel = "root"
	}
	s := strings.Trim(nonWord.ReplaceAllString(rel, "_"), "_")
	if s == "" {
		s = "root"
	}
	return s
}

// FuzzName is the generated fuzz function for a target.
func FuzzName(t target.Target) string {
	n := t.Name
	if t.Recv != "" {
		n = t.Recv + "_" + n
	}
	return "FuzzCrbx_" + nonWord.ReplaceAllString(n, "_")
}

// Generate writes the harness files for all targets and fills FuzzFunc and
// HarnessDir. Existing generated files are replaced; nothing outside .crbx-fz is
// touched.
func Generate(root string, targets []target.Target, opt Options) error {
	if opt.Seeds <= 0 {
		opt.Seeds = DefaultSeeds
	}
	byDir := map[string][]int{}
	for i := range targets {
		targets[i].FuzzFunc = FuzzName(targets[i])
		targets[i].HarnessDir = filepath.Join(".crbx-fz", "harness", Slug(root, targets[i]))
		byDir[Dir(root, targets[i])] = append(byDir[Dir(root, targets[i])], i)
		targets[i].Status = StatusPending
	}
	for dir, idxs := range byDir {
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "crbxfz_guard_test.go"), []byte(guardSource), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "crbxfz_confirm_test.go"), []byte(confirmSource), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "crbxfz_vdiff_test.go"), []byte(vdiffSource), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "crbxfz_cpuclock_test.go"), []byte(guardCPUUnix), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "crbxfz_cpuclock_other_test.go"), []byte(guardCPUOther), 0o644); err != nil {
			return err
		}
		if needsSiblingHelper(targets, idxs) {
			if err := os.WriteFile(filepath.Join(dir, "crbxfz_sibling_test.go"), []byte(guardSibling), 0o644); err != nil {
				return err
			}
		}
		if needsX509Helpers(targets, idxs) {
			if err := os.WriteFile(filepath.Join(dir, "crbxfz_x509_test.go"), []byte(guardX509), 0o644); err != nil {
				return err
			}
		}
		first := targets[idxs[0]]
		seeds := CollectSeeds(first.PkgDir, opt.Seeds)
		if opt.SeedDir != "" {
			own, err := SeedsFromDir(opt.SeedDir)
			if err != nil {
				return fmt.Errorf("seed dir: %w", err)
			}
			seen := map[string]bool{}
			var merged [][]byte
			for _, s := range append(own, seeds...) {
				if !seen[string(s)] {
					seen[string(s)] = true
					merged = append(merged, s)
				}
			}
			seeds = merged
		}
		if err := os.WriteFile(filepath.Join(dir, "crbxfz_seeds_test.go"), []byte(renderSeedsWith(seeds, first.PkgPath, EncoderCalls(first.PkgDir))), 0o644); err != nil {
			return err
		}
		for _, i := range idxs {
			src, err := Render(targets[i])
			if err != nil {
				targets[i].Status, targets[i].StatusNote = StatusRejected, err.Error()
				continue
			}
			if err := os.WriteFile(filepath.Join(dir, targets[i].FuzzFunc+"_test.go"), []byte(src), 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---- rendering ------------------------------------------------------------

// Render returns the Go source of the fuzz target for t.
func Render(t target.Target) (string, error) {
	var b strings.Builder
	imports := map[string]bool{"testing": true}
	body, err := renderBody(t, imports)
	if err != nil {
		return "", err
	}
	b.WriteString("// Code generated by crbx-fz. DO NOT EDIT.\n//\n// Target: " + t.ID + " (" + t.Class + ")\n// Harness shape: " + strconv.Itoa(Shape) + "\npackage crbxfzharness\n\nimport (\n")
	var names []string
	for k := range imports {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, n := range names {
		if alias, path, ok := strings.Cut(n, " "); ok {
			fmt.Fprintf(&b, "\t%s %q\n", alias, path)
			continue
		}
		fmt.Fprintf(&b, "\t%q\n", n)
	}
	fmt.Fprintf(&b, "\ttarget %q\n)\n\n", t.PkgPath)
	fmt.Fprintf(&b, "func %s(f *testing.F) {\n\tfor _, s := range crbxfzSeeds() {\n\t\tf.Add(s)\n\t}\n", t.FuzzFunc)
	fmt.Fprintf(&b, "\tf.Fuzz(func(t *testing.T, data []byte) {\n\t\tcrbxfzCall(t, %q, data, func(data []byte) {\n", t.ID)
	for _, l := range strings.Split(strings.TrimRight(body, "\n"), "\n") {
		b.WriteString("\t\t\t" + l + "\n")
	}
	b.WriteString("\t\t})\n\t})\n}\n")
	// The same body once more, for the measured confirmation of a kept input.
	fmt.Fprintf(&b, "\nfunc %s(t *testing.T) {\n\tcrbxfzConfirm(t, %q, %q, func(data []byte) {\n", ConfirmName(t), t.ID, t.FuzzFunc)
	for _, l := range strings.Split(strings.TrimRight(body, "\n"), "\n") {
		b.WriteString("\t\t" + l + "\n")
	}
	b.WriteString("\t})\n}\n")
	// And once more with the results captured, for the version differential.
	vbody, err := renderBodyMode(t, imports, true)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(&b, "\nfunc %s(t *testing.T) {\n\tcrbxfzVdiff(t, %q, %q, %v, func(data []byte) {\n", VdiffName(t), t.ID, t.FuzzFunc, t.Pair == nil)
	for _, l := range strings.Split(strings.TrimRight(vbody, "\n"), "\n") {
		b.WriteString("\t\t" + l + "\n")
	}
	b.WriteString("\t})\n}\n")
	return b.String(), nil
}

func renderBody(t target.Target, imp map[string]bool) (string, error) {
	return renderBodyMode(t, imp, false)
}

// renderBodyMode renders the call of the target. With capture the results are
// handed to crbxfzVdRes instead of being dropped.
func renderBodyMode(t target.Target, imp map[string]bool, capture bool) (string, error) {
	if t.Pair != nil {
		return renderPair(t)
	}
	var b strings.Builder
	b.WriteString("r := newcrbxfzReader(data)\n_ = r\n")
	call := "target." + t.Name
	if t.Recv != "" {
		switch {
		case t.Producer != "":
			// the receiver is built later, from part of the input (see below)
		case t.Ctor != "":
			var args []string
			for _, a := range t.CtorArgs {
				e, err := argExpr(a, imp)
				if err != nil {
					return "", err
				}
				args = append(args, e)
			}
			if t.CtorErr {
				fmt.Fprintf(&b, "recv, err := target.%s(%s)\nif err != nil {\n\treturn\n}\n", t.Ctor, strings.Join(args, ", "))
			} else {
				fmt.Fprintf(&b, "recv := target.%s(%s)\n", t.Ctor, strings.Join(args, ", "))
			}
		case len(t.RecvFields) > 0:
			var fs []string
			for _, f := range t.RecvFields {
				e, err := argExpr(f, imp)
				if err != nil {
					return "", err
				}
				fs = append(fs, f.Name+": "+e)
			}
			fmt.Fprintf(&b, "recv := target.%s{%s}\n", t.Recv, strings.Join(fs, ", "))
		default:
			fmt.Fprintf(&b, "var recv target.%s\n", t.Recv)
		}
		call = "recv." + t.Name
	}
	// Non-payload parameters first (they come from the front of the input),
	// then the payload gets whatever is left, unchanged.
	vars := make([]string, len(t.Params))
	order := []int{}
	for i, p := range t.Params {
		if !p.Payload {
			order = append(order, i)
		}
	}
	for i, p := range t.Params {
		if p.Payload {
			order = append(order, i)
		}
	}
	hasPayload := false
	for _, p := range t.Params {
		if p.Payload {
			hasPayload = true
		}
	}
	// With any parameter of its own the method reads its parameters from the input too,
	// so the producer takes a length-prefixed chunk at the front ([len16][DER][params...]):
	// a seed is then the same shape for every chained target of a library.
	// A parameter filled without reading the input (a pointer to a zero value, a typed nil,
	// a context, a callback) does not need the chunk: the producer then gets all that is
	// left, as it does for a function with no parameter. A length-prefixed chunk caps the
	// producer's input at 65535 bytes and hides growth from the cost check, which repeats
	// the input to measure it.
	chunked := hasPayload
	for _, p := range t.Params {
		switch p.Kind {
		case "anyptr", "nil", "ctx", "func":
		default:
			chunked = true
		}
	}
	producerDone := t.Producer == ""
	emitProducer := func() {
		if producerDone {
			return
		}
		producerDone = true
		// With a payload parameter of its own the method keeps the rest of the
		// input and the producer takes a chunk with a two-byte length; otherwise the
		// producer gets everything that is left.
		arg := map[bool]map[string]string{
			true:  {"bytes": "r.Chunk()", "string": "r.ChunkString()", "reader": "bytes.NewReader(r.Chunk())"},
			false: {"bytes": "r.Rest()", "string": "r.RestString()", "reader": "bytes.NewReader(r.Rest())"},
		}[chunked][t.ProducerKind]
		if t.ProducerKind == "reader" {
			imp["bytes"] = true
		}
		if t.ProducerErr {
			fmt.Fprintf(&b, "recv, err := target.%s(%s)\nif err != nil {\n\treturn\n}\n", t.Producer, arg)
		} else {
			fmt.Fprintf(&b, "recv := target.%s(%s)\n", t.Producer, arg)
		}
		if t.ProducerPtr {
			b.WriteString("if recv == nil {\n\treturn\n}\n")
		}
	}
	if chunked {
		emitProducer()
	}
	for _, i := range order {
		if t.Params[i].Payload {
			emitProducer()
		}
		e, err := argExpr(t.Params[i], imp)
		if err != nil {
			return "", err
		}
		vars[i] = fmt.Sprintf("a%d", i)
		fmt.Fprintf(&b, "%s := %s\n_ = %s\n", vars[i], e, vars[i])
	}
	emitProducer()
	args := append([]string(nil), vars...)
	for i, p := range t.Params {
		if p.Variadic {
			args[i] += "..."
		}
	}
	// emit writes the call. results is how many values the last call returns: they are
	// dropped, or with capture handed to crbxfzVdRes (f(g()) takes all of g's results).
	emit := func(expr string, results int) {
		switch {
		case capture && results > 0:
			fmt.Fprintf(&b, "crbxfzVdRes(%s)\n", expr)
		case capture:
			fmt.Fprintf(&b, "%s\ncrbxfzVdRes()\n", expr)
		case results > 0:
			fmt.Fprintf(&b, "%s%s\n", strings.TrimSuffix(strings.Repeat("_, ", results), ", ")+" = ", expr)
		default:
			fmt.Fprintf(&b, "%s\n", expr)
		}
	}
	if c := t.Chain; c != nil {
		in := map[string]string{"bytes": "r.Rest()", "string": "r.RestString()"}[c.FinalKind]
		path := ""
		for _, s := range c.Steps {
			path += "." + s + "()"
		}
		emit(fmt.Sprintf("%s(%s)%s.%s(%s)", call, strings.Join(args, ", "), path, c.Final, in), c.FinalResults)
		return b.String(), nil
	}
	emit(fmt.Sprintf("%s(%s)", call, strings.Join(args, ", ")), t.Returns)
	return b.String(), nil
}

// needsSiblingHelper reports whether any target of the directory is a sibling pair,
// whose failure helper lives in its own file so other harnesses are unchanged.
func needsSiblingHelper(targets []target.Target, idxs []int) bool {
	for _, i := range idxs {
		if p := targets[i].Pair; p != nil && p.Shape == "sibling" {
			return true
		}
	}
	return false
}

// needsX509Helpers reports whether any target of the directory has a parameter
// whose generator lives in the x509 helper file.
func needsX509Helpers(targets []target.Target, idxs []int) bool {
	var has func(ps []target.Param) bool
	has = func(ps []target.Param) bool {
		for _, p := range ps {
			switch p.Kind {
			case "oid", "cert", "certs", "certpool":
				return true
			}
			if has(p.Fields) {
				return true
			}
		}
		return false
	}
	for _, i := range idxs {
		if has(targets[i].Params) {
			return true
		}
	}
	return false
}

func conv(typ, base, expr string) string {
	if typ == base {
		return expr
	}
	return typ + "(" + expr + ")"
}

// qual returns the Go name of a type declared in package pkg ("" is the
// target package). A foreign package is imported under an alias that carries a
// short hash of its path, so two packages with the same name cannot clash.
func qual(pkg, pkgName, name string, imp map[string]bool) string {
	if pkg == "" {
		return "target." + name
	}
	h := fnv.New32a()
	h.Write([]byte(pkg))
	alias := fmt.Sprintf("p_%s_%04x", pkgName, h.Sum32()&0xffff)
	imp[alias+" "+pkg] = true
	return alias + "." + name
}

func argExpr(p target.Param, imp map[string]bool) (string, error) {
	switch p.Kind {
	case "anystr":
		return "interface{}(r.String())", nil
	case "flags":
		return qual(p.Pkg, p.PkgName, p.Type, imp) + "(r.Flags())", nil
	case "func":
		return funcLit(p.Type, imp), nil
	case "nil":
		t := qual(p.Pkg, p.PkgName, p.Type, imp)
		if p.TypePtr {
			return "(*" + t + ")(nil)", nil
		}
		return t + "(nil)", nil
	case "impl":
		if len(p.Impls) == 0 {
			return "", fmt.Errorf("interface parameter %q has no implementation", p.Type)
		}
		var cs []string
		for i, im := range p.Impls {
			amp := ""
			if im.Ptr {
				amp = "&"
			}
			cs = append(cs, fmt.Sprintf("case %d:\n\t\treturn %s%s{}", i, amp, qual(im.Pkg, im.PkgName, im.Name, imp)))
		}
		return fmt.Sprintf("func() %s {\n\tswitch r.Flags() %% %d {\n\t%s\n\t}\n\treturn nil\n}()",
			qual(p.Pkg, p.PkgName, p.Type, imp), len(p.Impls), strings.Join(cs, "\n\t")), nil
	case "presets":
		var names []string
		for _, nm := range p.Presets {
			names = append(names, qual(p.Pkg, p.PkgName, nm, imp))
		}
		return "[]" + qual(p.Pkg, p.PkgName, p.Type, imp) + "{" + strings.Join(names, ", ") + "}", nil
	case "factory":
		var args []string
		for _, a := range p.CtorArgs {
			e, err := argExpr(a, imp)
			if err != nil {
				return "", err
			}
			args = append(args, e)
		}
		fn := strings.TrimSuffix(qual(p.Pkg, p.PkgName, "X", imp), "X") + p.Ctor
		return fn + "(" + strings.Join(args, ", ") + ")", nil
	case "ctor":
		var args []string
		for _, a := range p.CtorArgs {
			e, err := argExpr(a, imp)
			if err != nil {
				return "", err
			}
			args = append(args, e)
		}
		fn := strings.TrimPrefix(qual(p.Pkg, p.PkgName, "X", imp), "") // alias.X
		fn = strings.TrimSuffix(fn, "X") + p.Ctor
		typ := qual(p.Pkg, p.PkgName, p.Type, imp)
		call := fn + "(" + strings.Join(args, ", ") + ")"
		switch {
		case p.TypePtr && p.CtorPtr:
			return call, nil
		case p.TypePtr && !p.CtorPtr:
			return fmt.Sprintf("func() *%s { v := %s; return &v }()", typ, call), nil
		case !p.TypePtr && p.CtorPtr:
			return fmt.Sprintf("func() %s { var z %s; v := %s; if v == nil { return z }; return *v }()", typ, typ, call), nil
		}
		return call, nil
	case "bytes":
		if p.Payload {
			return conv(p.Type, "[]byte", "r.Rest()"), nil
		}
		return conv(p.Type, "[]byte", "r.Bytes()"), nil
	case "string":
		if p.Payload {
			return conv(p.Type, "string", "r.RestString()"), nil
		}
		return conv(p.Type, "string", "r.String()"), nil
	case "reader":
		imp["bytes"] = true
		if p.Payload {
			return "bytes.NewReader(r.Rest())", nil
		}
		return "bytes.NewReader(r.Bytes())", nil
	case "int":
		return conv(p.Type, "int", "r.Int()"), nil
	case "uint":
		return p.Type + "(r.Uint())", nil
	case "float":
		return p.Type + "(r.Float())", nil
	case "bool":
		return conv(p.Type, "bool", "r.Bool()"), nil
	case "ctx":
		imp["context"] = true
		return "context.Background()", nil
	case "anyptr":
		return "new(interface{})", nil
	case "httpresp":
		imp["net/http"], imp["bytes"], imp["io"], imp["net/url"] = true, true, true, true
		body := "r.Bytes()"
		if p.Payload {
			body = "r.Rest()"
		}
		return "func() *http.Response { sc := 100 + int(r.Flags())%500; ct := []string{\"application/json\", \"application/xml\", \"text/plain\"}[int(r.Flags())%3]; b := " + body + "; return &http.Response{Status: http.StatusText(sc), StatusCode: sc, Header: http.Header{\"Content-Type\": {ct}}, Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b)), Request: &http.Request{Method: \"GET\", URL: &url.URL{Scheme: \"https\", Host: \"example.invalid\", Path: \"/\"}}} }()", nil
	case "anyjson":
		imp["encoding/json"] = true
		in := "r.String()"
		if p.Payload {
			in = "r.RestString()"
		}
		return "func() interface{} { var v interface{}; if json.Unmarshal([]byte(" + in + "), &v) != nil { return nil }; return v }()", nil
	case "strings":
		elem := strings.TrimPrefix(p.Type, "[]")
		if elem == "string" {
			return "r.Strings()", nil
		}
		return "func() []" + elem + " { ss := r.Strings(); o := make([]" + elem + ", len(ss)); for i, s := range ss { o[i] = " + elem + "(s) }; return o }()", nil
	case "oid":
		return "r.OID()", nil
	case "cert":
		return "r.Cert()", nil
	case "certs":
		return "r.Certs()", nil
	case "certpool":
		return "r.CertPool()", nil
	case "stdint":
		// a named integer type of the standard library, e.g. crypto/x509.SignatureAlgorithm
		i := strings.LastIndex(p.Type, ".")
		if i < 0 {
			return "", fmt.Errorf("stdint parameter %q has no package-qualified type", p.Type)
		}
		path, name := p.Type[:i], p.Type[i+1:]
		imp[path] = true
		return path[strings.LastIndex(path, "/")+1:] + "." + name + "(r.Int())", nil
	case "struct", "ptrstruct":
		var fs []string
		for _, f := range p.Fields {
			f.Payload = false
			e, err := argExpr(f, imp)
			if err != nil {
				return "", err
			}
			fs = append(fs, f.Name+": "+e)
		}
		s := p.Type + "{" + strings.Join(fs, ", ") + "}"
		if p.Kind == "ptrstruct" {
			s = "&" + s
		}
		return s, nil
	}
	return "", fmt.Errorf("no generator for parameter kind %q", p.Kind)
}

// renderPair emits the round-trip oracle: decode(encode(decode(x))) must equal
// decode(x). A decoder that rejects the input, or an encoder that refuses a
// value the decoder produced, is not a finding (encoders may legitimately be
// narrower than decoders); only "encoded, then decoded differently or not at
// all" is.
func renderPair(t target.Target) (string, error) {
	p := t.Pair
	if p.Shape == "sibling" {
		return renderSibling(t), nil
	}
	in := "data"
	if p.DataKind == "string" {
		in = "string(data)"
	}
	var b strings.Builder
	enc := func(v string) string {
		if p.EncErr {
			return fmt.Sprintf("enc, err := target.%s(%s)\nif err != nil {\n\treturn\n}\n", p.Enc, v)
		}
		return fmt.Sprintf("enc := target.%s(%s)\n", p.Enc, v)
	}
	switch p.Shape {
	case "any":
		fmt.Fprintf(&b, "var v1 interface{}\nif err := target.%s(%s, &v1); err != nil {\n\treturn\n}\n", p.Dec, in)
		b.WriteString(enc("v1"))
		fmt.Fprintf(&b, "var v2 interface{}\nif err := target.%s(enc, &v2); err != nil {\n\tt_fail(\"decode(encode(decode(x))) failed: %%v\", err)\n}\n", p.Dec)
	case "typed":
		fmt.Fprintf(&b, "v1, err := target.%s(%s)\nif err != nil {\n\treturn\n}\n", p.Dec, in)
		b.WriteString(enc("v1"))
		fmt.Fprintf(&b, "v2, err := target.%s(enc)\nif err != nil {\n\tt_fail(\"decode(encode(decode(x))) failed: %%v\", err)\n}\n", p.Dec)
	default:
		return "", fmt.Errorf("unknown pair shape %q", p.Shape)
	}
	b.WriteString("if !crbxfzEqual(v1, v2) {\n\tt_fail(\"the value changed after being encoded and decoded again\")\n}\n")
	// t_fail is local to the closure: it needs the *testing.T of the fuzz func,
	// which the crbxfzCall closure does not receive, so panic with a marked
	// message instead; the triage step classifies it as an oracle mismatch.
	out := strings.ReplaceAll(b.String(), "t_fail(", "crbxfzRoundTripFail("+strconv.Quote(t.ID)+", ")
	return out, nil
}

// renderSibling emits the sibling oracle: two forms of one entry point get the same
// data and must agree. Both accept or both reject (the error text is not compared),
// and when both accept the values must be equal.
func renderSibling(t target.Target) string {
	p := t.Pair
	conv := func(kind string) string {
		if kind == "string" {
			return "string(data)"
		}
		return "data"
	}
	vars := func(prefix string) string {
		var v []string
		for i := 0; i < p.Results; i++ {
			v = append(v, fmt.Sprintf("%s%d", prefix, i))
		}
		if p.ErrLast {
			v = append(v, prefix+"err")
		}
		return strings.Join(v, ", ")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s := target.%s(%s)\n", vars("a"), p.Enc, conv(p.DataKind))
	fmt.Fprintf(&b, "%s := target.%s(%s)\n", vars("b"), p.Dec, conv(p.DataKindB))
	if p.ErrLast {
		fmt.Fprintf(&b, "if (aerr == nil) != (berr == nil) {\n\tcrbxfzSiblingFail(%q, \"%s returned error=%%v but %s returned error=%%v\", aerr, berr)\n}\n", t.ID, p.Enc, p.Dec)
		b.WriteString("if aerr != nil {\n\treturn\n}\n")
	}
	for i := 0; i < p.Results; i++ {
		fmt.Fprintf(&b, "if !crbxfzEqual(a%d, b%d) {\n\tcrbxfzSiblingFail(%q, \"%s and %s returned different values (result %d)\")\n}\n", i, i, t.ID, p.Enc, p.Dec, i)
	}
	return b.String()
}

// ---- seeds ------------------------------------------------------------------

var genericSeeds = []string{
	"", "0", "a", "null", "{}", "[]", "[1,2,3]", `{"a":1}`, `{"a":{"b":[1,2,{"c":null}]}}`, "key: value\n",
	"a=b", "a=b;c=d", "a:1", "<a/>", "<a b=\"c\">d</a>", "1.5e3", "-1", "true", "\"x\"", "# comment\n", "[section]\nk = 1\n",
	"/a/b/c", "https://example.com/a?b=c#d", "{a}", "a,b,c\n1,2,3\n", "\x00", "\xff\xfe", "0x10", "(a (b c))",
	// Deep nesting, about 2 KB each: recursion depth and depth-dependent cost are reached only
	// from a seed of this shape (a byte fuzzer does not build a thousand levels by itself).
	strings.Repeat("[", 1000) + strings.Repeat("]", 1000),
	strings.Repeat(`{"a":`, 400) + "1" + strings.Repeat("}", 400),
	strings.Repeat("<a>", 500) + strings.Repeat("</a>", 500),
	strings.Repeat("(", 1000) + strings.Repeat(")", 1000),
}

// CollectSeeds gathers starting inputs for a package: files in its testdata
// directory, string literals from its tests (they are what the author thought
// of as typical input), then a few generic ones. Order matters because the cap
// drops the tail.
func CollectSeeds(pkgDir string, max int) [][]byte {
	var out [][]byte
	seen := map[string]bool{}
	add := func(b []byte) {
		if len(out) >= max || len(b) > 4096 || seen[string(b)] {
			return
		}
		seen[string(b)] = true
		out = append(out, b)
	}
	if ents, err := os.ReadDir(filepath.Join(pkgDir, "testdata")); err == nil {
		n := 0
		for _, e := range ents {
			if e.IsDir() || n >= 16 {
				continue
			}
			if b, err := os.ReadFile(filepath.Join(pkgDir, "testdata", e.Name())); err == nil && len(b) <= 4096 {
				add(b)
				n++
			}
		}
	}
	files, _ := filepath.Glob(filepath.Join(pkgDir, "*_test.go"))
	sort.Strings(files)
	var lits [][]byte
	var ders [][]byte // PEM blocks found in test literals, decoded: real structured inputs
	fset := token.NewFileSet()
	for _, f := range files {
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			continue
		}
		ast.Inspect(af, func(n ast.Node) bool {
			bl, ok := n.(*ast.BasicLit)
			if !ok || bl.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(bl.Value)
			if err == nil && len(s) > 400 && len(s) <= 1<<16 && strings.Contains(s, "-----BEGIN ") {
				rest := []byte(s)
				for {
					var blk *pem.Block
					blk, rest = pem.Decode(rest)
					if blk == nil {
						break
					}
					ders = append(ders, blk.Bytes)
				}
				return true
			}
			if err != nil || len(s) == 0 || len(s) > 400 {
				return true
			}
			lits = append(lits, []byte(s))
			return true
		})
	}
	// Real fixtures first, smallest first: they are what lets a chained target
	// (Parse, then a method) get past its parser.
	sort.SliceStable(ders, func(i, j int) bool { return len(ders[i]) < len(ders[j]) })
	// Each fixture twice: as is, and with the two-byte length a chained target reads
	// before its producer chunk ([len16][DER]).
	for _, d := range ders {
		if len(out) >= max/2 {
			break
		}
		add(d)
		add(append([]byte{byte(len(d) >> 8), byte(len(d))}, d...))
	}
	// Prefer literals that look like structured input over identifiers and messages.
	sort.SliceStable(lits, func(i, j int) bool { return structure(lits[i]) > structure(lits[j]) })
	budget := max - len(genericSeeds)
	if budget < 8 {
		budget = 8
	}
	for _, l := range lits {
		if len(out) >= budget {
			break
		}
		add(l)
	}
	for _, g := range genericSeeds {
		out = appendSeed(out, seen, []byte(g), max+len(genericSeeds))
	}
	// Token seeds come last and over the cap: they never push out a real fixture.
	for _, ts := range TokenSeeds(pkgDir) {
		out = appendSeed(out, seen, ts, len(out)+1)
	}
	return out
}

func appendSeed(out [][]byte, seen map[string]bool, b []byte, cap int) [][]byte {
	if len(out) >= cap || seen[string(b)] {
		return out
	}
	seen[string(b)] = true
	return append(out, b)
}

func structure(b []byte) int {
	n := 0
	for _, c := range b {
		switch c {
		case '{', '}', '[', ']', ':', '=', '<', '>', ',', ';', '/', '"', '\n', '(', ')', '%':
			n++
		}
	}
	return n
}

func renderSeeds(seeds [][]byte) string { return renderSeedsWith(seeds, "", nil) }

// renderSeedsWith renders the seed file; with encoder calls it also writes the helper
// that calls the package's own encoders when the seed list is built (see encoderseeds.go).
func renderSeedsWith(seeds [][]byte, pkgPath string, calls []EncoderCall) string {
	imports, helpers := renderEncoderHelpers(pkgPath, calls)
	var b strings.Builder
	b.WriteString("// Code generated by crbx-fz. DO NOT EDIT.\npackage crbxfzharness\n\n")
	if imports != "" {
		b.WriteString("import (\n" + imports + ")\n\n")
	}
	b.WriteString("// crbxfzSeeds are starting inputs: test data and literals from the package's own\n// tests first, generic samples after.\nfunc crbxfzSeeds() [][]byte {\n\t" + map[bool]string{true: "seeds := ", false: "return "}[helpers != ""] + "[][]byte{\n")
	for _, s := range seeds {
		fmt.Fprintf(&b, "\t\t[]byte(%s),\n", strconv.Quote(string(s)))
	}
	b.WriteString("\t}\n")
	if helpers != "" {
		b.WriteString("\tseen := map[string]bool{}\n\tfor _, s := range seeds {\n\t\tseen[string(s)] = true\n\t}\n\tn := 0\n\tfor _, s := range crbxfzEncoderSeedsOnce() {\n\t\tif n < " + strconv.Itoa(MaxEncoderSeeds) + " && !seen[string(s)] {\n\t\t\tseen[string(s)] = true\n\t\t\tseeds = append(seeds, s)\n\t\t\tn++\n\t\t}\n\t}\n")
	}
	if helpers != "" {
		b.WriteString("\treturn seeds\n")
	}
	b.WriteString("}\n")
	b.WriteString(helpers)
	return b.String()
}

// Options are the few settings Generate needs.
type Options struct {
	Seeds   int    // how many starting inputs to collect from the package's own tests (0 = DefaultSeeds)
	SeedDir string // optional: every file of at most MaxSeedBytes in this directory is a starting input, before the ones from the tests
}

// MaxSeedBytes is the largest seed file taken from a seed directory.
const MaxSeedBytes = 4096

// SeedsFromDir reads the seed files of a directory, sorted by name.
func SeedsFromDir(dir string) ([][]byte, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		if len(b) <= MaxSeedBytes {
			out = append(out, b)
		}
	}
	return out, nil
}

// DefaultSeeds is used when Options.Seeds is 0. Before it existed a zero value
// reached CollectSeeds as "collect nothing", so the package's own test data
// never became seeds and chained targets could not get past their parser.
const DefaultSeeds = 32

// WorkDir is where crbx-fz puts everything it generates for a module. It is a
// hidden directory inside the module because generated harnesses must live in
// the module to reach its internal packages; run it on a throwaway checkout.
func WorkDir(root string) string { return filepath.Join(root, ".crbx-fz") }

var funcMarker = regexp.MustCompile("«([^|»]*)\\|([^»]*)»")

// funcLit writes a callback that does nothing: the signature comes from
// discovery with foreign packages marked, the body returns the zero values.
func funcLit(sig string, imp map[string]bool) string {
	out := funcMarker.ReplaceAllStringFunc(sig, func(m string) string {
		g := funcMarker.FindStringSubmatch(m)
		if g[1] == "" {
			return "target"
		}
		h := fnv.New32a()
		h.Write([]byte(g[1]))
		alias := fmt.Sprintf("p_%s_%04x", g[2], h.Sum32()&0xffff)
		imp[alias+" "+g[1]] = true
		return alias
	})
	return out + " { return }"
}
