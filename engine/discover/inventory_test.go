package discover

import (
	"os"
	"path/filepath"
	"testing"
)

const invExtra = `package lib

func Map[T any](x T) T { return x }

func Join(parts ...string) string { return "" }

type hiddenT struct{}

func (hiddenT) Exported(b []byte) {}

func NoArgs() int { return 1 }
`

func inventoryOf(t *testing.T) (*Result, Inventory) {
	t.Helper()
	dir := t.TempDir()
	for name, src := range map[string]string{
		"go.mod":   "module example.com/lib\n\ngo 1.22\n",
		"lib.go":   libSrc,
		"extra.go": invExtra,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Scan(Options{Root: dir, Max: 0})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := BuildInventory(res, "abc", "test")
	if err != nil {
		t.Fatal(err)
	}
	return res, inv
}

func TestInventoryAccountsForEverySymbol(t *testing.T) {
	_, inv := inventoryOf(t)
	status := map[string]InvEntry{}
	for _, e := range inv.Symbols {
		status[e.ID] = e
	}
	want := map[string]string{
		"lib.Parse": StatusFuzzable, "lib.Read": StatusFuzzable, "lib.Dec.Feed": StatusFuzzable,
		"lib.Decode": StatusFuzzable, "lib.Encode": StatusFuzzable,
		"lib.Wipe": StatusNotFuzzable, "lib.ParseChan": StatusNotFuzzable, "lib.MustParse": StatusNotFuzzable,
		"lib.Bag.Put": StatusNotFuzzable, "lib.Map": StatusNotFuzzable, "lib.Join": StatusNotFuzzable,
		"lib.NoArgs": StatusNotFuzzable, "lib.hiddenT.Exported": StatusExcluded,
	}
	for id, st := range want {
		e, ok := status[id]
		if !ok {
			t.Errorf("%s is missing from the inventory", id)
			continue
		}
		if e.Status != st {
			t.Errorf("%s: status %s, want %s (%s)", id, e.Status, st, e.Reason)
		}
	}
	if _, ok := status["lib.hidden"]; ok {
		t.Error("an unexported function must not be counted")
	}
	if inv.Totals.Exported != len(want) {
		t.Errorf("exported %d, want %d: %+v", inv.Totals.Exported, len(want), inv.Totals)
	}
	if inv.Totals.Exported != inv.Totals.Fuzzable+inv.Totals.NotFuzzable+inv.Totals.Excluded {
		t.Errorf("totals do not add up: %+v", inv.Totals)
	}
}

func TestInventoryAgreesWithTargets(t *testing.T) {
	res, inv := inventoryOf(t)
	fuzzable := map[string]bool{}
	for _, e := range inv.Symbols {
		if e.Status == StatusFuzzable {
			fuzzable[e.ID] = true
		}
	}
	for _, tg := range res.Targets {
		if tg.Pair != nil {
			continue // a round-trip pair is built from two symbols that are listed on their own
		}
		if !fuzzable[tg.ID] {
			t.Errorf("target %s is not fuzzable in the inventory", tg.ID)
		}
	}
	for id := range fuzzable {
		var found bool
		for _, tg := range res.Targets {
			if tg.ID == id {
				found = true
			}
		}
		if !found {
			t.Errorf("%s is fuzzable in the inventory but is no target", id)
		}
	}
}

func TestInventoryCheckCatchesGaps(t *testing.T) {
	_, inv := inventoryOf(t)
	bad := inv
	bad.Symbols = append([]InvEntry(nil), inv.Symbols...)
	bad.Symbols[0].Status = StatusNotFuzzable
	bad.Symbols[0].Reason = ""
	if bad.Check() == nil {
		t.Fatal("a not_fuzzable symbol without a reason must fail")
	}
	short := inv
	short.Symbols = inv.Symbols[1:]
	if short.Check() == nil {
		t.Fatal("a dropped symbol must make the totals fail")
	}
}
