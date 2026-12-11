package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

func tokStr(n int) string {
	if n < 0 {
		return "unknown"
	}
	return strconv.Itoa(n)
}

func costStr(sum float64, known bool) string {
	if !known {
		return "unknown"
	}
	return strconv.FormatFloat(sum, 'f', 6, 64)
}

func yn(s St) string {
	return map[St]string{Skip: "-", Pass: "yes", Fail: "no"}[s]
}

// WriteReport writes one TSV row per function and a totals line.
func WriteReport(w io.Writer, rows []FuncResult) {
	fmt.Fprintln(w, "lib\tid\trole\tbuilds\tvalidates\tkill_rate\tplanted_caught\tattempts\ttokens_in\ttokens_out\tcost\tverdict\treason")
	counts := map[string]int{}
	anomalies, tin, tout, cost, costKnown := 0, 0, 0, 0.0, true
	tokKnown := true
	for _, r := range rows {
		kr := "-"
		if r.KillKnown {
			kr = strconv.FormatFloat(r.KillRate, 'f', 2, 64)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\n", r.Lib, r.ID, r.Role, yn(r.Builds), yn(r.Valid), kr,
			yn(r.Planted), r.Attempts, tokStr(r.TokensIn), tokStr(r.TokensOut), costStr(r.CostSum, r.CostKnown), r.Verdict, oneLine(r.Reason))
		counts[r.Verdict]++
		if strings.HasPrefix(r.Reason, "ANOMALY") {
			anomalies++
		}
		if r.TokensIn < 0 {
			tokKnown = false
		}
		tin += r.TokensIn
		tout += r.TokensOut
		cost += r.CostSum
		costKnown = costKnown && r.CostKnown
	}
	ti, to := "unknown", "unknown"
	if tokKnown {
		ti, to = strconv.Itoa(tin), strconv.Itoa(tout)
	}
	fmt.Fprintf(w, "# totals functions=%d success=%d failure=%d compile-only=%d rejected-control=%d control-anomalies=%d tokens_in=%s tokens_out=%s cost=%s\n",
		len(rows), counts[VSuccess], counts[VFailure], counts[VCompileOnly], counts[VRejectedCtrl], anomalies, ti, to, costStr(cost, costKnown))
}
