package main

import (
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
)

const historyVersion = 1

// Slice is one finished fuzz slice. Seq is the global order (assigned by `record`);
// when all Seq are equal the array order is kept.
type Slice struct {
	Seq            int    `json:"seq"`
	Target         string `json:"target"`
	Seconds        int    `json:"seconds"`
	Cores          int    `json:"cores"`
	NewInteresting int    `json:"new_interesting"`
	Execs          int64  `json:"execs"`
	Crashes        int    `json:"crashes"`
	CorpusTotal    int    `json:"corpus_total"`
}

type History struct {
	Version int     `json:"version"`
	Slices  []Slice `json:"slices"`
}

// Reward maps a slice to [0,1]: squash(new-interesting per core-minute) + crash bonus.
// The squash 1-exp(-rate/scale) keeps UCB1/EXP3's bounded-reward assumption and stops
// one 100x burst from drowning every other signal.
func Reward(s Slice, rc RewardCfg) float64 {
	cores := max(1, s.Cores)
	coreMin := float64(s.Seconds) * float64(cores) / 60
	if coreMin <= 0 {
		return 0
	}
	r := 1 - math.Exp(-(float64(s.NewInteresting)/coreMin)/rc.Scale)
	if s.Crashes > 0 {
		r += rc.CrashBonus
	}
	return math.Min(1, r)
}

// ArmInfo is one target's row in the plan: prior, observed statistics, and the value the
// selection rule used (UCB index or EXP3 probability).
type ArmInfo struct {
	Target     string  `json:"target"`
	Prior      float64 `json:"prior"`
	Pulls      int     `json:"pulls"`
	Mean       float64 `json:"mean_reward"`
	Index      float64 `json:"index"` // ucb1: index; exp3: selection probability
	FloorOwed  int     `json:"floor_owed_seconds"`
	SecondsRun int     `json:"seconds_in_floor_window"`
}

type Plan struct {
	Target  string    `json:"target"`
	Seconds int       `json:"seconds"`
	Reason  string    `json:"reason"` // floor | ucb1 | exp3
	Arms    []ArmInfo `json:"arms"`
}

// MakePlan is a pure function of its inputs: same history, targets, meta, config, algo and
// seed give the same plan. history.Slices of targets not in `targets` are ignored.
func MakePlan(cfg Config, algo string, hist History, targets []string, meta map[string]Meta, seed uint64) (Plan, error) {
	targets = uniqSorted(targets)
	if len(targets) == 0 {
		return Plan{}, fmt.Errorf("no targets given: pass the runner's target list")
	}
	if algo == "" {
		algo = cfg.Algo
	}
	if algo != "ucb1" && algo != "exp3" {
		return Plan{}, fmt.Errorf("unknown algo %q (ucb1|exp3)", algo)
	}
	if hist.Version != 0 && hist.Version != historyVersion {
		return Plan{}, fmt.Errorf("history version %d not supported (this build reads %d)", hist.Version, historyVersion)
	}
	if len(targets)*cfg.Floor.Seconds > cfg.Floor.WindowSeconds {
		return Plan{}, fmt.Errorf("floor infeasible: %d targets x %ds floor > %ds window; lower floor.seconds or raise floor.window_seconds",
			len(targets), cfg.Floor.Seconds, cfg.Floor.WindowSeconds)
	}
	priors, err := cfg.Prior.Priors(targets, meta)
	if err != nil {
		return Plan{}, err
	}
	idx := make(map[string]int, len(targets))
	for i, t := range targets {
		idx[t] = i
	}
	slices := make([]Slice, 0, len(hist.Slices))
	for _, s := range hist.Slices {
		if _, ok := idx[s.Target]; !ok || s.Seconds <= 0 {
			continue
		}
		if s.NewInteresting < 0 || s.Crashes < 0 || s.Cores < 0 {
			return Plan{}, fmt.Errorf("history: negative value in slice seq=%d target=%s", s.Seq, s.Target)
		}
		slices = append(slices, s)
	}
	sort.SliceStable(slices, func(i, j int) bool { return slices[i].Seq < slices[j].Seq })

	arms := make([]ArmInfo, len(targets))
	rewards := make([][]float64, len(targets))
	for i, t := range targets {
		arms[i] = ArmInfo{Target: t, Prior: priors[i].Prior}
	}
	for _, s := range slices {
		i := idx[s.Target]
		rewards[i] = append(rewards[i], Reward(s, cfg.Reward))
	}

	// Floor: trailing window of schedule time; anyone below the floor is served first,
	// highest prior first. This is what keeps a currently-quiet target (late burst) alive.
	acc := 0
	for i := len(slices) - 1; i >= 0 && acc < cfg.Floor.WindowSeconds; i-- {
		acc += slices[i].Seconds
		arms[idx[slices[i].Target]].SecondsRun += slices[i].Seconds
	}
	owed := -1
	for i := range arms {
		if d := cfg.Floor.Seconds - arms[i].SecondsRun; d > 0 {
			arms[i].FloorOwed = d
			if owed < 0 || arms[i].Prior > arms[owed].Prior {
				owed = i
			}
		}
	}
	for i := range arms {
		arms[i].Pulls = len(rewards[i])
		arms[i].Mean = mean(rewards[i])
	}
	// Stream position = newest Seq, not len(slices): the history is trimmed to a fixed
	// length by `record`, and a constant position would replay the same draw every slice.
	last := 0
	if n := len(slices); n > 0 {
		last = slices[n-1].Seq
	}
	rng := rand.New(rand.NewPCG(seed, uint64(last)))
	if owed >= 0 {
		sec := min(cfg.SliceSeconds, max(cfg.MinSliceSeconds, arms[owed].FloorOwed))
		return Plan{Target: arms[owed].Target, Seconds: sec, Reason: "floor", Arms: arms}, nil
	}

	var pick int
	if algo == "ucb1" {
		pick = pickUCB1(cfg.UCB1, arms, rewards, rng)
	} else {
		pick = pickEXP3(cfg, arms, slices, idx, rng)
	}
	return Plan{Target: arms[pick].Target, Seconds: cfg.SliceSeconds, Reason: algo, Arms: arms}, nil
}

// pickUCB1: index = mean + c*sqrt(2 ln(T+1)/(n+m0)), with mean = (m0*priorMean*prior + sum)/(m0+n).
// The prior is m0 pseudo-pulls of mean priorMean*prior, so its influence fades as 1/n:
// it sets the starting order only. window>0 keeps the last `window` rewards per arm
// (sliding-window UCB, for targets whose reward changes over time).
func pickUCB1(c UCB1Cfg, arms []ArmInfo, rewards [][]float64, rng *rand.Rand) int {
	total := 0
	for _, r := range rewards {
		total += len(r)
	}
	best, ties := math.Inf(-1), []int{}
	for i := range arms {
		r := rewards[i]
		if c.Window > 0 && len(r) > c.Window {
			r = r[len(r)-c.Window:]
		}
		sum := 0.0
		for _, v := range r {
			sum += v
		}
		n := float64(len(r))
		m := (c.PriorPulls*c.PriorMean*arms[i].Prior + sum) / (c.PriorPulls + n)
		idx := m + c.C*math.Sqrt(2*math.Log(float64(total)+1)/(c.PriorPulls+n))
		arms[i].Index = idx
		switch {
		case idx > best+1e-12:
			best, ties = idx, []int{i}
		case idx >= best-1e-12:
			ties = append(ties, i)
		}
	}
	return ties[rng.IntN(len(ties))]
}

// pickEXP3 replays the history to rebuild the weights (log domain), so no state file is
// needed. Initial weights are the prior scores; p = (1-g)*w/sum(w) + g/K; update
// w_i *= exp(g * (r/p_i) / K).
func pickEXP3(cfg Config, arms []ArmInfo, slices []Slice, idx map[string]int, rng *rand.Rand) int {
	k := float64(len(arms))
	g := cfg.EXP3.Gamma
	logw := make([]float64, len(arms))
	for i := range arms {
		logw[i] = math.Log(arms[i].Prior)
	}
	probs := func() []float64 {
		mx := math.Inf(-1)
		for _, v := range logw {
			mx = math.Max(mx, v)
		}
		p := make([]float64, len(logw))
		sum := 0.0
		for i, v := range logw {
			p[i] = math.Exp(v - mx)
			sum += p[i]
		}
		for i := range p {
			p[i] = (1-g)*p[i]/sum + g/k
		}
		return p
	}
	for _, s := range slices {
		i := idx[s.Target]
		logw[i] += g * (Reward(s, cfg.Reward) / probs()[i]) / k
	}
	p := probs()
	u := rng.Float64()
	for i := range p {
		arms[i].Index = p[i]
	}
	cum := 0.0
	for i := range p {
		if cum += p[i]; u < cum {
			return i
		}
	}
	return len(p) - 1
}

func mean(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := 0.0
	for _, x := range v {
		s += x
	}
	return s / float64(len(v))
}

func uniqSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
