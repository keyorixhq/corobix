package main

import (
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func mustCfg(t *testing.T) Config {
	t.Helper()
	c, err := LoadConfig("")
	if err != nil {
		t.Fatalf("embedded config: %v", err)
	}
	return c
}

func TestRewardBoundsAndBonus(t *testing.T) {
	rc := mustCfg(t).Reward
	if r := Reward(Slice{Seconds: 600, Cores: 4}, rc); r != 0 {
		t.Fatalf("no finds must reward 0, got %v", r)
	}
	lo := Reward(Slice{Seconds: 600, Cores: 4, NewInteresting: 5}, rc)
	hi := Reward(Slice{Seconds: 600, Cores: 4, NewInteresting: 500}, rc)
	if !(0 < lo && lo < hi && hi <= 1) {
		t.Fatalf("reward must be increasing and bounded: %v %v", lo, hi)
	}
	// per core-minute: same finds on twice the core-time is half the rate
	if Reward(Slice{Seconds: 600, Cores: 8, NewInteresting: 5}, rc) >= lo {
		t.Fatal("more core-minutes for the same finds must lower the reward")
	}
	c := Reward(Slice{Seconds: 600, Cores: 4, Crashes: 1}, rc)
	if c != rc.CrashBonus {
		t.Fatalf("crash-only slice = bonus, got %v", c)
	}
	if Reward(Slice{Seconds: 600, Cores: 4, NewInteresting: 5000, Crashes: 3}, rc) != 1 {
		t.Fatal("reward must be capped at 1")
	}
}

func TestConfigRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"version": strings.Replace(string(defaultWeights), `"version": 1`, `"version": 2`, 1),
		"unknown": strings.Replace(string(defaultWeights), `"algo"`, `"algoo"`, 1),
		"algo":    strings.Replace(string(defaultWeights), `"ucb1",`, `"greedy",`, 1),
	} {
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(p); err == nil {
			t.Errorf("%s: config must be rejected", name)
		}
	}
	if _, err := LoadConfig(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing config file must be an error, not a silent default")
	}
}

func TestPriorComponentsAndNeutralDefault(t *testing.T) {
	p := mustCfg(t).Prior
	n, err := p.Factors("FuzzNone", Meta{})
	if err != nil || n.Score != 1 {
		t.Fatalf("no meta must score exactly 1 (neutral): %+v %v", n, err)
	}
	cov := 0.5
	c, err := p.Factors("FuzzX", Meta{ChurnLines: 1000, SinkKind: "deserialize", TrustBoundary: "external", Survivors: 10, Coverage: &cov})
	if err != nil {
		t.Fatal(err)
	}
	want := (1 + 0.5) * 1.5 * 1.5 * (1 + 0.5) * 0.5
	if math.Abs(c.Score-want) > 1e-12 || c.Churn != 1.5 || c.Sink != 1.5 || c.Trust != 1.5 || c.Survivors != 1.5 || c.Uncovered != 0.5 {
		t.Fatalf("components wrong: %+v want score %v", c, want)
	}
	// caps, unknown table keys, floor on full coverage
	full := 1.0
	c, _ = p.Factors("FuzzY", Meta{ChurnLines: 1e9, SinkKind: "no-such-kind", TrustBoundary: "???", Coverage: &full})
	if c.Churn != 2 || c.Sink != 1 || c.Trust != 1 || c.Uncovered != p.CoverageFloor {
		t.Fatalf("cap/default/floor wrong: %+v", c)
	}
	bad := 1.5
	for _, m := range []Meta{{ChurnLines: -1}, {Survivors: math.NaN()}, {Coverage: &bad}} {
		if _, err := p.Factors("FuzzZ", m); err == nil {
			t.Errorf("meta %+v must be rejected", m)
		}
	}
}

func TestPriorsNormalised(t *testing.T) {
	p := mustCfg(t).Prior
	rows, err := p.Priors([]string{"FuzzB", "FuzzA"}, map[string]Meta{"FuzzA": {SinkKind: "deserialize"}})
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].Target != "FuzzA" || rows[0].Prior != 1 || rows[1].Prior >= 1 {
		t.Fatalf("normalisation/sort wrong: %+v", rows)
	}
}

func names(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "Fuzz" + string(rune('A'+i))
	}
	return out
}

func TestPlanDeterministic(t *testing.T) {
	cfg := mustCfg(t)
	tg := names(5)
	h := History{Slices: []Slice{
		{Seq: 1, Target: "FuzzA", Seconds: 900, Cores: 4, NewInteresting: 30},
		{Seq: 2, Target: "FuzzB", Seconds: 900, Cores: 4},
	}}
	for _, algo := range []string{"ucb1", "exp3"} {
		a, err := MakePlan(cfg, algo, h, tg, nil, 7)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := MakePlan(cfg, algo, h, tg, nil, 7)
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s: same inputs and seed must give the same plan", algo)
		}
	}
}

func TestFloorServesEveryTargetFirstHighestPriorFirst(t *testing.T) {
	cfg := mustCfg(t)
	tg := names(4)
	meta := map[string]Meta{"FuzzC": {SinkKind: "deserialize", TrustBoundary: "external"}}
	var h History
	var order []string
	for i := 0; i < 4; i++ {
		p, err := MakePlan(cfg, "ucb1", h, tg, meta, 1)
		if err != nil {
			t.Fatal(err)
		}
		if p.Reason != "floor" || p.Seconds != cfg.Floor.Seconds {
			t.Fatalf("cold start must serve the floor: %+v", p)
		}
		order = append(order, p.Target)
		h.Slices = append(h.Slices, Slice{Seq: i + 1, Target: p.Target, Seconds: p.Seconds, Cores: 4})
	}
	if order[0] != "FuzzC" {
		t.Errorf("highest prior must be served first, order %v", order)
	}
	p, _ := MakePlan(cfg, "ucb1", h, tg, meta, 1)
	if p.Reason != "ucb1" || p.Seconds != cfg.SliceSeconds {
		t.Errorf("after the floor is met the bandit decides: %+v", p)
	}
}

func TestFloorInfeasibleIsAnError(t *testing.T) {
	cfg := mustCfg(t)
	cfg.Floor = FloorCfg{Seconds: 600, WindowSeconds: 1000}
	if _, err := MakePlan(cfg, "", History{}, names(3), nil, 1); err == nil || !strings.Contains(err.Error(), "infeasible") {
		t.Fatalf("want infeasible-floor error, got %v", err)
	}
	if _, err := MakePlan(cfg, "", History{}, nil, nil, 1); err == nil {
		t.Fatal("empty target list must be an error")
	}
}

func TestPriorOrdersFirstPicksWithoutFloor(t *testing.T) {
	cfg := mustCfg(t)
	cfg.Floor.Seconds = 0
	meta := map[string]Meta{"FuzzD": {SinkKind: "deserialize", TrustBoundary: "external", ChurnLines: 4000}}
	p, err := MakePlan(cfg, "ucb1", History{}, names(4), meta, 1)
	if err != nil {
		t.Fatal(err)
	}
	if p.Target != "FuzzD" {
		t.Fatalf("with no history the prior decides: %+v", p.Target)
	}
}

func TestUCB1FollowsRewardOverPrior(t *testing.T) {
	cfg := mustCfg(t)
	cfg.Floor.Seconds = 0
	meta := map[string]Meta{"FuzzA": {SinkKind: "deserialize", TrustBoundary: "external"}} // prior favours A
	var h History
	seq := 0
	add := func(tg string, ni int) {
		seq++
		h.Slices = append(h.Slices, Slice{Seq: seq, Target: tg, Seconds: 900, Cores: 4, NewInteresting: ni})
	}
	for i := 0; i < 30; i++ {
		add("FuzzA", 0)
		add("FuzzB", 60)
	}
	p, err := MakePlan(cfg, "ucb1", h, []string{"FuzzA", "FuzzB"}, meta, 1)
	if err != nil {
		t.Fatal(err)
	}
	if p.Target != "FuzzB" {
		t.Fatalf("observed reward must overtake the prior: %+v", p.Target)
	}
}

func TestEXP3ProbabilitiesAndFloorOnProbability(t *testing.T) {
	cfg := mustCfg(t)
	cfg.Floor.Seconds = 0
	var h History
	for i := 0; i < 50; i++ {
		h.Slices = append(h.Slices, Slice{Seq: i + 1, Target: "FuzzA", Seconds: 900, Cores: 4, NewInteresting: 200, Crashes: i % 2})
	}
	p, err := MakePlan(cfg, "exp3", h, names(4), nil, 3)
	if err != nil {
		t.Fatal(err)
	}
	sum := 0.0
	for _, a := range p.Arms {
		sum += a.Index
		if a.Index < cfg.EXP3.Gamma/4-1e-12 {
			t.Errorf("%s probability %v below gamma/K", a.Target, a.Index)
		}
	}
	if math.Abs(sum-1) > 1e-9 {
		t.Fatalf("probabilities sum to %v", sum)
	}
	if p.Arms[0].Index <= p.Arms[1].Index {
		t.Fatal("the rewarding arm must have the highest probability")
	}
}

func TestIgnoresSlicesOfUnknownTargetsAndZeroSeconds(t *testing.T) {
	cfg := mustCfg(t)
	cfg.Floor.Seconds = 0
	h := History{Slices: []Slice{{Seq: 1, Target: "FuzzGone", Seconds: 900, Cores: 4, NewInteresting: 99}, {Seq: 2, Target: "FuzzA", Seconds: 0, NewInteresting: 99}}}
	p, err := MakePlan(cfg, "ucb1", h, names(2), nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range p.Arms {
		if a.Pulls != 0 {
			t.Errorf("%s counted a slice that must be ignored", a.Target)
		}
	}
	if _, err := MakePlan(cfg, "ucb1", History{Slices: []Slice{{Target: "FuzzA", Seconds: 9, NewInteresting: -1}}}, names(2), nil, 1); err == nil {
		t.Error("negative counts must be rejected")
	}
}

// --- simulator: properties of the SYNTHETIC scenarios, not of real targets ---

func TestSimDeterministicAndPaired(t *testing.T) {
	cfg := mustCfg(t)
	sc := Scenarios()[3]
	a, err := Simulate(cfg, sc, BanditUCB, 5, 48*3600, 4)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Simulate(cfg, sc, BanditUCB, 5, 48*3600, 4)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("same seed must replay identically")
	}
	rr, _ := Simulate(cfg, sc, StaticRR, 5, 48*3600, 4)
	sum := 0.0
	for _, v := range rr.Share {
		sum += v
	}
	if math.Abs(sum-1) > 1e-9 || len(rr.Share) != len(sc.Targets) {
		t.Fatalf("static baseline must spend the whole budget on every target: %v", rr.Share)
	}
}

func TestSimNeverStarvesBelowFloor(t *testing.T) {
	cfg := mustCfg(t)
	const budget = 168 * 3600
	minSec := cfg.Floor.Seconds * (budget / cfg.Floor.WindowSeconds)
	for _, sc := range Scenarios() {
		for _, st := range []Strategy{BanditUCB, BanditEXP3} {
			r, err := Simulate(cfg, sc, st, 11, budget, 4)
			if err != nil {
				t.Fatal(err)
			}
			for tg, share := range r.Share {
				if share*budget < float64(minSec)-1 {
					t.Errorf("%s/%s: %s got %.0fs, floor guarantees %ds", sc.Name, st, tg, share*budget, minSec)
				}
			}
			if len(r.Share) != len(sc.Targets) {
				t.Errorf("%s/%s: a target was never run", sc.Name, st)
			}
		}
	}
}

// On the invented "stateful target with slow steady finds" and "mixed" scenarios the
// bandit out-earns static round-robin on every fixed seed. This pins the simulator's
// behaviour; it is NOT evidence about real fuzz targets.
func TestSimBanditBeatsStaticOnSyntheticSteadyAndMixed(t *testing.T) {
	cfg := mustCfg(t)
	rows, err := RunSim(cfg, 8, 168*3600, 4)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]SimSummary{}
	for _, r := range rows {
		by[r.Scenario+"/"+string(r.Strategy)] = r
	}
	for _, sc := range []string{"stateful-slow-steady", "mixed"} {
		if by[sc+"/ucb1"].Reward <= by[sc+"/static-rr"].Reward || by[sc+"/ucb1"].Wins != 8 {
			t.Errorf("%s: ucb1 %+v vs static %+v", sc, by[sc+"/ucb1"], by[sc+"/static-rr"])
		}
	}
}
