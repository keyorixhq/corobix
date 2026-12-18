package health

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
)

// Cost mutants (opt-in, Options.CostMutants / --cost-mutants).
//
// A logic mutant changes what the function computes; a cost mutant leaves the result
// alone and makes the function do extra work: time, memory, goroutines, disk, network.
// It asks a different question: would a COST oracle of the harness (resguard,
// boundedwork, complexity, a goroutine or file-descriptor check) notice a regression
// that costs more but is not wrong? A harness with only crash and logic oracles is
// EXPECTED to let every cost mutant survive; that is not a defect of the harness, and
// the report keeps these numbers apart from the logic kill rate.
//
// SAFETY: a cost mutant writes a temp file that it does not remove, dials 127.0.0.1:9
// and leaks goroutines. Run it only in an isolated zone (see
// INVARIANTS.d/health-cost-mutants-isolated-zone-opt-in.md).

// FamilyCost marks a cost mutant (Mutant.Family) and names its section in the report.
const FamilyCost = "cost"

// The operators of the family, in the order they are planted.
const (
	OpCostQuadTime   = "cost-quad-time"  // O(n^2) loop over the first []byte/string parameter
	OpCostAlloc      = "cost-alloc"      // 64 x len(input) bytes, kept in a package-level sink
	OpCostAllocQuad  = "cost-alloc-quad" // len(input)^2 bytes, capped at 256 MiB
	OpCostGoroutine  = "cost-goroutine"  // one goroutine per call, blocked forever
	OpCostDisk       = "cost-disk"       // a temp file of len(input) bytes, not removed
	OpCostNet        = "cost-net"        // a TCP dial to 127.0.0.1:9, error ignored
	costAllocCapText = "268435456"       // 256 MiB
	costSink         = "crbxCostSink"    // package-level sink, a sync/atomic.Value
	aliasAtomic      = "crbxCostAtomic"  // import aliases: never clash with the file's own
	aliasOS          = "crbxCostOS"
	aliasNet         = "crbxCostNet"
)

// CostOperators lists the operators in the order they are planted.
var CostOperators = []string{OpCostQuadTime, OpCostAlloc, OpCostAllocQuad, OpCostGoroutine, OpCostDisk, OpCostNet}

// costPlan is the text of one operator: the code put at the start of the body, the
// imports it needs and whether it needs the sink.
type costPlan struct {
	op, now string
	code    string
	imports []string // alias then path pairs: "alias path"
	sink    bool
}

// costPlans gives the operators that make sense for a function whose first usable
// parameter is named p ("" = none). Every statement uses only names prefixed crbx, so
// it cannot clash with or shadow a parameter, and none touches the results.
func costPlans(p string) []costPlan {
	var ps []costPlan
	if p != "" {
		ps = append(ps,
			costPlan{op: OpCostQuadTime, now: "O(n^2) loop over " + p, sink: true,
				imports: []string{aliasAtomic + " sync/atomic"},
				code:    fmt.Sprintf("{ var crbxN int64; for crbxI := 0; crbxI < len(%[1]s); crbxI++ { for crbxJ := 0; crbxJ < len(%[1]s); crbxJ++ { crbxN += int64(%[1]s[crbxI]) ^ int64(%[1]s[crbxJ]) } }; %[2]s.Store(crbxN) }", p, costSink)},
			costPlan{op: OpCostAlloc, now: "allocate 64*len(" + p + ") bytes, kept", sink: true,
				imports: []string{aliasAtomic + " sync/atomic"},
				code:    fmt.Sprintf("{ crbxL := len(%[1]s); if crbxL > %[3]s/64 { crbxL = %[3]s/64 }; crbxB := make([]byte, 64*crbxL); for crbxK := 0; crbxK < len(crbxB); crbxK += 4096 { crbxB[crbxK] = 1 }; %[2]s.Store(crbxB) }", p, costSink, costAllocCapText)},
			costPlan{op: OpCostAllocQuad, now: "allocate min(len(" + p + ")^2, 256 MiB) bytes, kept", sink: true,
				imports: []string{aliasAtomic + " sync/atomic"},
				code:    fmt.Sprintf("{ crbxL := len(%[1]s); crbxS := %[3]s; if crbxL < 16384 { crbxS = crbxL * crbxL }; crbxB := make([]byte, crbxS); for crbxK := 0; crbxK < len(crbxB); crbxK += 4096 { crbxB[crbxK] = 1 }; %[2]s.Store(crbxB) }", p, costSink, costAllocCapText)},
		)
	}
	ps = append(ps, costPlan{op: OpCostGoroutine, now: "one goroutine per call, blocked forever",
		code: "go func() { select {} }();"})
	if p != "" {
		ps = append(ps, costPlan{op: OpCostDisk, now: "temp file of len(" + p + ") bytes, not removed",
			imports: []string{aliasOS + " os"},
			code:    fmt.Sprintf("{ crbxF, crbxE := %s.CreateTemp(\"\", \"crbx-cost-*\"); if crbxE == nil { _, _ = crbxF.Write(make([]byte, len(%s))); _ = crbxF.Close() } }", aliasOS, p)})
	}
	ps = append(ps, costPlan{op: OpCostNet, now: "TCP dial to 127.0.0.1:9, error ignored",
		imports: []string{aliasNet + " net"},
		code:    fmt.Sprintf("{ crbxC, crbxE := %s.DialTimeout(\"tcp\", \"127.0.0.1:9\", 1000000000); if crbxE == nil { _ = crbxC.Close() } }", aliasNet)})
	return ps
}

// firstInputParam is the name of the first parameter of type []byte or string that has a
// usable name, "" when there is none.
func firstInputParam(fd *ast.FuncDecl) string {
	if fd.Type.Params == nil {
		return ""
	}
	for _, fld := range fd.Type.Params.List {
		if !isByteSliceOrString(fld.Type) {
			continue
		}
		for _, n := range fld.Names {
			if n.Name != "_" {
				return n.Name
			}
		}
	}
	return ""
}

func isByteSliceOrString(e ast.Expr) bool {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name == "string"
	case *ast.ArrayType:
		id, ok := t.Elt.(*ast.Ident)
		return t.Len == nil && ok && (id.Name == "byte" || id.Name == "uint8")
	}
	return false
}

// costDecl lists the cost copies of one function declaration, in the fixed order of
// CostOperators. The code goes on the line of the opening brace, so no line number of
// the file moves; the imports go on the line of the package clause and the sink at the
// very end of the file.
func costDecl(fset *token.FileSet, src []byte, f *ast.File, decl *ast.FuncDecl) []Mutant {
	line := fset.Position(decl.Body.Lbrace).Line
	var ms []Mutant
	for _, p := range costPlans(firstInputParam(decl)) {
		// The code ends in ';' so the body that follows, on the same line or not, parses.
		edits := []edit{{at: fset.Position(decl.Body.Lbrace).Offset + 1, text: " " + strings.TrimSuffix(p.code, ";") + "; "}}
		imp := ""
		for _, i := range p.imports {
			imp += fmt.Sprintf("; import %s", quoteImport(i))
		}
		if imp != "" {
			edits = append(edits, edit{at: fset.Position(f.Name.End()).Offset, text: imp})
		}
		out := applyEdits(src, edits)
		if p.sink {
			out = append(out, []byte("\nvar "+costSink+" "+aliasAtomic+".Value\n")...)
		}
		ms = append(ms, Mutant{Operator: p.op, Family: FamilyCost, Line: line, col: 1,
			Was: "(start of function)", Now: p.now, Source: out})
	}
	return ms
}

// quoteImport turns "alias path" into `alias "path"`.
func quoteImport(s string) string {
	for i := range s {
		if s[i] == ' ' {
			return s[:i] + " \"" + s[i+1:] + "\""
		}
	}
	return "\"" + s + "\""
}

func applyEdits(src []byte, edits []edit) []byte {
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].at > edits[j].at })
	out := append([]byte(nil), src...)
	for _, e := range edits {
		out = append(out[:e.at], append([]byte(e.text), out[e.at+e.del:]...)...)
	}
	return out
}

// CostMutants builds the cost copies of the function fn (receiver recv, "" for a plain
// function) declared in src. With callees it adds the copies of the functions of the
// same package that the target calls directly (the set CalleeMutants uses). At most max
// are returned (0 = all), spread over the list. The order is fixed, so two runs on one
// file give the same list.
func CostMutants(filename string, src []byte, fn, recv string, callees bool, max int) ([]Mutant, error) {
	depth := 0
	if callees {
		depth = 1
	}
	return CostMutantsDepth(filename, src, fn, recv, depth, max)
}

// CostMutantsDepth is CostMutants with the callees followed to depth levels (0 = the
// target only, 1 = the set CostMutants gives with callees).
func CostMutantsDepth(filename string, src []byte, fn, recv string, depth, max int) ([]Mutant, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	decl := findDecl(f, fn, recv)
	if decl == nil {
		return nil, fmt.Errorf("function %s not found in %s", display(recv, fn), filename)
	}
	ms := costDecl(fset, src, f, decl)
	if depth > 0 {
		cs, err := calleeDeclsDepth(filename, src, fn, recv, depth)
		if err != nil {
			return nil, err
		}
		for _, c := range cs {
			// The file clause is needed for the imports, so the file is parsed again.
			cfs := token.NewFileSet()
			cf, err := parser.ParseFile(cfs, c.path, c.src, parser.SkipObjectResolution)
			if err != nil {
				continue
			}
			d := findDecl(cf, c.decl.Name.Name, recvName(c.decl))
			if d == nil {
				continue
			}
			for _, m := range costDecl(cfs, c.src, cf, d) {
				m.File, m.Callee, m.CalleeDepth = c.path, c.name, c.mutantDepth()
				ms = append(ms, m)
			}
		}
	}
	return spread(ms, max), nil
}

// OpCount is the verdicts of one cost operator.
type OpCount struct {
	Killed       int `json:"killed"`
	Survived     int `json:"survived"`
	NotBuilt     int `json:"not_built"`
	Inconclusive int `json:"inconclusive"`
}

// CostReport is the cost class of a run. It is separate from the logic counts of Report
// (Mutants, Killed, Survived ...), which never include a cost mutant.
type CostReport struct {
	Class    string `json:"class"`   // always "cost"
	Mutants  int    `json:"mutants"` // run (compiled): killed + survived + inconclusive
	Killed   int    `json:"killed"`
	Survived int    `json:"survived"`
	NotBuilt int    `json:"not_built"`
	Unsure   int    `json:"inconclusive"`
	// ByOperator holds the counts per operator that was planted.
	ByOperator map[string]OpCount `json:"by_operator"`
	Note       string             `json:"note"`
}

const noteCost = "Cost mutants add work that does not change the result (time, memory, goroutines, disk, network). A killed cost mutant means a cost oracle of the harness fired; a harness with only crash and logic oracles is EXPECTED to let them all survive, so a survivor here is not a defect of the harness unless it is meant to bound cost. These counts are not part of the logic kill rate. Not verified: that the extra work was large enough for a given oracle's limit (it is proportional to the input size, so seeds of a few bytes cost almost nothing), and that the fuzz time was long enough to reach an input that does."

// costReportOf sums up the cost outcomes of results; nil when there are none.
func costReportOf(results []Outcome) *CostReport {
	var c *CostReport
	for _, o := range results {
		if o.Family != FamilyCost {
			continue
		}
		if c == nil {
			c = &CostReport{Class: FamilyCost, ByOperator: map[string]OpCount{}, Note: noteCost}
		}
		oc := c.ByOperator[o.Operator]
		switch o.Verdict {
		case NotBuilt:
			c.NotBuilt++
			oc.NotBuilt++
		case Killed:
			c.Killed++
			oc.Killed++
		case Inconclusive:
			c.Unsure++
			oc.Inconclusive++
		default:
			c.Survived++
			oc.Survived++
		}
		c.ByOperator[o.Operator] = oc
	}
	if c != nil {
		c.Mutants = c.Killed + c.Survived + c.Unsure
	}
	return c
}
