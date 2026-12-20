package oraclekit

import (
	"math"
	"math/big"
	"testing"
	"time"
)

func TestRender(t *testing.T) {
	same := [][2]any{
		{math.NaN(), math.NaN()},
		{map[string]int{"a": 1, "b": 2}, map[string]int{"b": 2, "a": 1}},
		{*new(big.Int), *big.NewInt(0)},
		{time.Unix(5, 0), time.Unix(5, 0).In(time.FixedZone("x", 3600))},
		{[]any{1, "a", nil}, []any{1, "a", nil}},
	}
	for i, p := range same {
		if !SameValue(p[0], p[1]) {
			t.Errorf("pair %d should render alike: %s vs %s", i, Render(p[0]), Render(p[1]))
		}
	}
	diff := [][2]any{
		{1, int64(1)}, {"1", 1}, {[]any{1}, []any{1, 2}}, {map[string]int{"a": 1}, map[string]int{"a": 2}},
		{*big.NewInt(1), *big.NewInt(2)},
	}
	for i, p := range diff {
		if SameValue(p[0], p[1]) {
			t.Errorf("pair %d should differ: %s", i, Render(p[0]))
		}
	}
}
