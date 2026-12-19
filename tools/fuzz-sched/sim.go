package main

import (
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"sort"
	"text/tabwriter"
)

// The simulator replays SYNTHETIC targets. It shows how the scheduling rule behaves on
// three invented target shapes; it says nothing about real fuzz targets.

type bug struct {
	afterOwnSec float64 // latent until the target has had this much fuzz time
	hazard      float64 // P(found) per core-minute once active
}

type simTarget struct {
	name string
	rate func(own float64) float64 // new-interesting per core-minute at own fuzz-seconds
	bugs []bug
}

// Scenario is a named set of synthetic targets.
type Scenario struct {
	Name    string
	Targets []simTarget
	// Meta is the prior input a scenario hands the scheduler (nil = neutral).
	Meta map[string]Meta
}

func saturating(name string, r0, tau float64) simTarget {
	return simTarget{name: name, rate: func(o float64) float64 { return 0.01 + r0*math.Exp(-o/tau) }}
}

func steady(name string, r float64, bugs ...bug) simTarget {
	return simTarget{name: name, rate: func(float64) float64 { return r }, bugs: bugs}
}

// lateBurst is quiet for burstAfter own-seconds, then bursts and decays; the burst
// unlocks a latent bug.
func lateBurst(name string, burstAfter, r0, tau float64) simTarget {
	return simTarget{
		name: name,
		rate: func(o float64) float64 {
			if o < burstAfter {
				return 0.02
			}
			return 0.02 + r0*math.Exp(-(o-burstAfter)/tau)
		},
		bugs: []bug{{afterOwnSec: burstAfter, hazard: 0.01}},
	}
}

func parsers() []simTarget {
	return []simTarget{
		saturating("FuzzParseA", 8, 3600), saturating("FuzzParseB", 6, 3600),
		saturating("FuzzParseC", 5, 5400), saturating("FuzzParseD", 4, 3600),
		saturating("FuzzParseE", 3, 7200), saturating("FuzzParseF", 2.5, 3600),
	}
}

func stateful() []simTarget {
	return []simTarget{
		steady("FuzzStateSeqA", 0.5, bug{3600, 0.0003}),
		steady("FuzzStateSeqB", 0.3),
	}
}

// Scenarios returns the fixed scenario set used by the tests and by `fuzz-sched sim`.
func Scenarios() []Scenario {
	mixed := append(append(parsers(), stateful()...), lateBurst("FuzzLateBurst", 10800, 12, 10800))
	// wrongPrior marks the parsers (which saturate) as the riskiest: the bandit has to
	// recover from a prior that points the wrong way.
	wrong := map[string]Meta{}
	for _, t := range parsers() {
		wrong[t.name] = Meta{SinkKind: "deserialize", TrustBoundary: "external", ChurnLines: 5000}
	}
	return []Scenario{
		{Name: "saturating-parsers", Targets: parsers()},
		{Name: "stateful-slow-steady", Targets: append(stateful(), parsers()[:2]...)},
		{Name: "late-burst", Targets: append(parsers()[:4], lateBurst("FuzzLateBurst", 10800, 12, 10800))},
		{Name: "mixed", Targets: mixed},
		{Name: "mixed-wrong-prior", Targets: mixed, Meta: wrong},
	}
}

// Strategy is how slices are chosen in a simulated run.
type Strategy string

const (
	StaticRR   Strategy = "static-rr"
	BanditUCB  Strategy = "ucb1"
	BanditEXP3 Strategy = "exp3"
)

type SimResult struct {
	Scenario       string
	Strategy       Strategy
	NewInteresting int
	Crashes        int
	Reward         float64
	Share          map[string]float64 // fraction of budget per target
}

func poisson(rng *rand.Rand, lambda float64) int {
	if lambda <= 0 {
		return 0
	}
	if lambda > 40 {
		return max(0, int(math.Round(lambda+math.Sqrt(lambda)*rng.NormFloat64())))
	}
	l, k, p := math.Exp(-lambda), 0, 1.0
	for {
		p *= rng.Float64()
		if p <= l {
			return k
		}
		k++
	}
}

// Simulate runs one strategy on one scenario for budgetSec of schedule time. The
// environment draws for a target's k-th slice depend only on (seed, target, k), so every
// strategy sees the same luck per pull and results are paired.
func Simulate(cfg Config, sc Scenario, st Strategy, seed uint64, budgetSec, cores int) (SimResult, error) {
	names := make([]string, len(sc.Targets))
	byName := map[string]*simTarget{}
	for i := range sc.Targets {
		names[i] = sc.Targets[i].name
		byName[names[i]] = &sc.Targets[i]
	}
	sort.Strings(names)
	own := map[string]float64{}
	pulls := map[string]int{}
	found := map[string]map[int]bool{}
	res := SimResult{Scenario: sc.Name, Strategy: st, Share: map[string]float64{}}
	hist := History{Version: historyVersion}
	for spent, step := 0, 0; spent < budgetSec; step++ {
		var target string
		sec := cfg.SliceSeconds
		if st == StaticRR {
			target = names[step%len(names)]
		} else {
			p, err := MakePlan(cfg, string(st), hist, names, sc.Meta, seed)
			if err != nil {
				return res, err
			}
			target, sec = p.Target, p.Seconds
		}
		sec = min(sec, budgetSec-spent)
		t := byName[target]
		r := rand.New(rand.NewPCG(seed^0x9E3779B97F4A7C15, hashName(target)<<20|uint64(pulls[target])))
		coreMin := float64(sec) * float64(cores) / 60
		ni := poisson(r, t.rate(own[target]+float64(sec)/2)*coreMin)
		crashes := 0
		for bi, b := range t.bugs {
			if found[target] == nil {
				found[target] = map[int]bool{}
			}
			if !found[target][bi] && own[target] >= b.afterOwnSec && r.Float64() < 1-math.Exp(-b.hazard*coreMin) {
				found[target][bi] = true
				crashes++
			}
		}
		s := Slice{Seq: step + 1, Target: target, Seconds: sec, Cores: cores, NewInteresting: ni, Crashes: crashes}
		hist.Slices = append(hist.Slices, s)
		own[target] += float64(sec)
		pulls[target]++
		spent += sec
		res.NewInteresting += ni
		res.Crashes += crashes
		res.Reward += Reward(s, cfg.Reward)
		res.Share[target] += float64(sec) / float64(budgetSec)
	}
	return res, nil
}

func hashName(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(s[i])) * 1099511628211
	}
	return h & 0xFFFFFFFFFFF
}

// SimSummary is the mean over seeds for one (scenario, strategy).
type SimSummary struct {
	Scenario                string
	Strategy                Strategy
	NewInteresting, Crashes float64
	Reward                  float64
	MinShare                float64 // smallest per-target share of the budget, worst seed
	Wins                    int     // seeds where reward beat static-rr
}

// RunSim runs every scenario x strategy over seeds 1..nSeeds.
func RunSim(cfg Config, nSeeds, budgetSec, cores int) ([]SimSummary, error) {
	var out []SimSummary
	for _, sc := range Scenarios() {
		base := make([]float64, nSeeds)
		for _, st := range []Strategy{StaticRR, BanditUCB, BanditEXP3} {
			sum := SimSummary{Scenario: sc.Name, Strategy: st, MinShare: 1}
			for s := 0; s < nSeeds; s++ {
				r, err := Simulate(cfg, sc, st, uint64(s+1), budgetSec, cores)
				if err != nil {
					return nil, err
				}
				sum.NewInteresting += float64(r.NewInteresting) / float64(nSeeds)
				sum.Crashes += float64(r.Crashes) / float64(nSeeds)
				sum.Reward += r.Reward / float64(nSeeds)
				for _, sh := range r.Share {
					sum.MinShare = math.Min(sum.MinShare, sh)
				}
				if len(r.Share) < len(sc.Targets) {
					sum.MinShare = 0
				}
				if st == StaticRR {
					base[s] = r.Reward
				} else if r.Reward > base[s] {
					sum.Wins++
				}
			}
			out = append(out, sum)
		}
	}
	return out, nil
}

func WriteSim(w io.Writer, rows []SimSummary, nSeeds, budgetSec, cores int) {
	fmt.Fprintf(w, "SYNTHETIC targets only: this is not a measurement of real fuzz targets.\n")
	fmt.Fprintf(w, "budget %dh x %d cores per run, mean over %d seeds (same per-pull luck for every strategy)\n\n", budgetSec/3600, cores, nSeeds)
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "scenario\tstrategy\tnew-interesting\tdistinct crashes\ttotal reward\tmin target share\tseeds beating static")
	for _, r := range rows {
		wins := "-"
		if r.Strategy != StaticRR {
			wins = fmt.Sprintf("%d/%d", r.Wins, nSeeds)
		}
		fmt.Fprintf(tw, "%s\t%s\t%.0f\t%.2f\t%.1f\t%.3f\t%s\n", r.Scenario, r.Strategy, r.NewInteresting, r.Crashes, r.Reward, r.MinShare, wins)
	}
	tw.Flush()
}
