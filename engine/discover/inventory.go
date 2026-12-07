package discover

import (
	"fmt"
	"go/ast"
	"go/types"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

// Status of an exported function or method in the inventory.
const (
	StatusFuzzable    = "fuzzable"     // crbx-fz can drive it
	StatusNotFuzzable = "not_fuzzable" // in the API, but crbx-fz cannot or should not drive it (reason says why)
	StatusExcluded    = "excluded"     // not part of the public API surface, or not analysable (reason says why)
)

// InvEntry is one exported function or method and what became of it.
type InvEntry struct {
	ID     string `json:"id"`
	Pkg    string `json:"pkg"`
	Kind   string `json:"kind"` // func or method
	File   string `json:"file"`
	Line   int    `json:"line"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"` // required unless fuzzable
	Class  string `json:"input_class,omitempty"`
}

// InventorySchema names the document version written by Inventory.
const InventorySchema = "api-inventory/1"

// Totals must satisfy Exported == Fuzzable + NotFuzzable + Excluded; Check
// enforces it, so nothing can be dropped without a reason being counted.
type Totals struct {
	Exported    int `json:"exported"`
	Fuzzable    int `json:"fuzzable"`
	NotFuzzable int `json:"not_fuzzable"`
	Excluded    int `json:"excluded"`
}

// Inventory is the accounting of every exported function and method of a module.
// Types, constants and variables are not listed: they carry no call to fuzz.
type Inventory struct {
	Schema  string     `json:"schema"`
	Module  string     `json:"module"`
	Commit  string     `json:"commit,omitempty"`
	Tool    string     `json:"tool"`
	Symbols []InvEntry `json:"symbols"`
	Totals  Totals     `json:"totals"`
	Note    string     `json:"note"`
}

// BuildInventory turns a scan result into the inventory document. Entries are
// sorted by id so two runs on the same commit give identical output.
func BuildInventory(res *Result, commit, tool string) (Inventory, error) {
	inv := Inventory{Schema: InventorySchema, Module: res.Module, Commit: commit, Tool: tool,
		Symbols: append([]InvEntry(nil), res.Inv...),
		Note:    "functions and methods only; existing test coverage is not part of this document (a separate stage)"}
	sort.SliceStable(inv.Symbols, func(i, j int) bool {
		if inv.Symbols[i].ID != inv.Symbols[j].ID {
			return inv.Symbols[i].ID < inv.Symbols[j].ID
		}
		return inv.Symbols[i].File < inv.Symbols[j].File
	})
	for _, e := range inv.Symbols {
		inv.Totals.Exported++
		switch e.Status {
		case StatusFuzzable:
			inv.Totals.Fuzzable++
		case StatusNotFuzzable:
			inv.Totals.NotFuzzable++
		case StatusExcluded:
			inv.Totals.Excluded++
		}
	}
	return inv, inv.Check()
}

// Check fails when a symbol has no valid status, lacks the reason it needs, or
// the totals do not add up.
func (inv Inventory) Check() error {
	var errs []string
	seen := map[string]bool{}
	var f, n, x int
	for _, e := range inv.Symbols {
		key := e.ID + "|" + e.File
		if seen[key] {
			errs = append(errs, "duplicate symbol "+e.ID)
		}
		seen[key] = true
		switch e.Status {
		case StatusFuzzable:
			f++
		case StatusNotFuzzable:
			n++
		case StatusExcluded:
			x++
		default:
			errs = append(errs, fmt.Sprintf("%s: unknown status %q", e.ID, e.Status))
		}
		if e.Status != StatusFuzzable && strings.TrimSpace(e.Reason) == "" {
			errs = append(errs, e.ID+": "+e.Status+" without a reason")
		}
	}
	t := inv.Totals
	if t.Exported != len(inv.Symbols) || t.Fuzzable != f || t.NotFuzzable != n || t.Excluded != x || t.Exported != t.Fuzzable+t.NotFuzzable+t.Excluded {
		errs = append(errs, fmt.Sprintf("totals %+v do not match the %d symbols (fuzzable %d, not_fuzzable %d, excluded %d)", t, len(inv.Symbols), f, n, x))
	}
	if len(errs) > 0 {
		return fmt.Errorf("inventory: %s", strings.Join(errs, "; "))
	}
	return nil
}

func declKind(fd *ast.FuncDecl) string {
	if fd.Recv != nil && len(fd.Recv.List) > 0 {
		return "method"
	}
	return "func"
}

// declID is pkg.Func or pkg.Type.Method, the same form target IDs use.
func declID(pkg *packages.Package, fd *ast.FuncDecl) string {
	if fd.Recv != nil && len(fd.Recv.List) > 0 {
		rt := types.ExprString(fd.Recv.List[0].Type)
		rt = strings.TrimLeft(rt, "*")
		if i := strings.IndexByte(rt, '['); i >= 0 {
			rt = rt[:i]
		}
		return pkg.Name + "." + rt + "." + fd.Name.Name
	}
	return pkg.Name + "." + fd.Name.Name
}
