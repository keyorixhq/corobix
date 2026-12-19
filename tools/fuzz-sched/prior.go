package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
)

//go:embed weights.v1.json
var defaultWeights []byte

const configVersion = 1

type Config struct {
	Version         int       `json:"version"`
	Algo            string    `json:"algo"`
	SliceSeconds    int       `json:"slice_seconds"`
	MinSliceSeconds int       `json:"min_slice_seconds"`
	Floor           FloorCfg  `json:"floor"`
	Reward          RewardCfg `json:"reward"`
	UCB1            UCB1Cfg   `json:"ucb1"`
	EXP3            EXP3Cfg   `json:"exp3"`
	Prior           PriorCfg  `json:"prior"`
}

type FloorCfg struct {
	Seconds       int `json:"seconds"`
	WindowSeconds int `json:"window_seconds"`
}

type RewardCfg struct {
	Scale      float64 `json:"scale_new_interesting_per_core_min"`
	CrashBonus float64 `json:"crash_bonus"`
}

type UCB1Cfg struct {
	C          float64 `json:"c"`
	Window     int     `json:"window"`
	PriorMean  float64 `json:"prior_mean"`
	PriorPulls float64 `json:"prior_pulls"`
}

type EXP3Cfg struct {
	Gamma float64 `json:"gamma"`
}

type PriorCfg struct {
	ChurnWeight    float64            `json:"churn_weight"`
	ChurnCapLines  float64            `json:"churn_cap_lines"`
	SurvivorWeight float64            `json:"survivor_weight"`
	SurvivorCap    float64            `json:"survivor_cap"`
	CoverageFloor  float64            `json:"coverage_floor"`
	SinkKind       map[string]float64 `json:"sink_kind"`
	TrustBoundary  map[string]float64 `json:"trust_boundary"`
}

// LoadConfig reads the versioned weights file; path "" selects the embedded default.
// Unknown fields and unknown versions are errors: a typo must not silently fall back.
func LoadConfig(path string) (Config, error) {
	raw := defaultWeights
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config %s: %w", path, err)
		}
		raw = b
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if c.Version != configVersion {
		return Config{}, fmt.Errorf("config version %d not supported (this build reads version %d)", c.Version, configVersion)
	}
	return c, c.validate()
}

func (c Config) validate() error {
	switch {
	case c.Algo != "ucb1" && c.Algo != "exp3":
		return fmt.Errorf("config: algo %q must be ucb1 or exp3", c.Algo)
	case c.SliceSeconds <= 0 || c.MinSliceSeconds <= 0 || c.MinSliceSeconds > c.SliceSeconds:
		return fmt.Errorf("config: need 0 < min_slice_seconds <= slice_seconds")
	case c.Floor.Seconds < 0 || c.Floor.WindowSeconds <= 0:
		return fmt.Errorf("config: floor.seconds must be >= 0 and floor.window_seconds > 0")
	case c.Reward.Scale <= 0 || c.Reward.CrashBonus < 0:
		return fmt.Errorf("config: reward scale must be > 0 and crash_bonus >= 0")
	case c.UCB1.C < 0 || c.UCB1.Window < 0 || c.UCB1.PriorMean < 0 || c.UCB1.PriorPulls <= 0:
		return fmt.Errorf("config: bad ucb1 parameters")
	case c.EXP3.Gamma <= 0 || c.EXP3.Gamma > 1:
		return fmt.Errorf("config: exp3.gamma must be in (0,1]")
	case c.Prior.ChurnCapLines <= 0 || c.Prior.SurvivorCap <= 0 || c.Prior.CoverageFloor <= 0 || c.Prior.CoverageFloor > 1:
		return fmt.Errorf("config: bad prior caps (caps > 0, 0 < coverage_floor <= 1)")
	}
	for _, m := range []map[string]float64{c.Prior.SinkKind, c.Prior.TrustBoundary} {
		for k, v := range m {
			if v <= 0 || math.IsNaN(v) {
				return fmt.Errorf("config: prior factor %q must be > 0", k)
			}
		}
	}
	if _, ok := c.Prior.SinkKind["default"]; !ok {
		return fmt.Errorf("config: prior.sink_kind needs a \"default\" entry")
	}
	if _, ok := c.Prior.TrustBoundary["unknown"]; !ok {
		return fmt.Errorf("config: prior.trust_boundary needs an \"unknown\" entry")
	}
	return nil
}

// Meta holds the optional per-target prior inputs. Every field is optional; an absent
// field contributes the neutral factor 1.0 (never a penalty), so a target with no meta
// scores 1.0.
type Meta struct {
	// ChurnLines: lines changed in the target's package since its last saturation verdict.
	ChurnLines float64 `json:"churn_lines"`
	// SinkKind: kind from scripts/fuzzing/sinkmap/SINKS.tsv in keyorix (deserialize, fs-path, ...).
	SinkKind string `json:"sink_kind"`
	// TrustBoundary: external | authenticated | internal | unknown. targets.conf has no
	// such column yet (TRIAGE-CRASHER-1 columns not landed), so absent means "unknown" (1.0).
	TrustBoundary string `json:"trust_boundary"`
	// Survivors: surviving mutants in the target's package (optional mutation-testing input).
	Survivors float64 `json:"mutation_survivors"`
	// Coverage: fraction 0..1 of the package covered by the corpus; nil = unknown = 0.
	Coverage *float64 `json:"coverage"`
}

// Components is one target's prior score with every factor visible.
type Components struct {
	Target    string  `json:"target"`
	Churn     float64 `json:"churn"`
	Sink      float64 `json:"sink"`
	Trust     float64 `json:"trust"`
	Survivors float64 `json:"survivors"`
	Uncovered float64 `json:"uncovered"`
	Score     float64 `json:"score"`
	Prior     float64 `json:"prior"` // Score / max Score over all targets, in (0,1]
}

// Factors computes the transparent product
//
//	churn x sink x trust x survivors x uncovered
//
// where churn = 1 + w*min(1, lines/cap), survivors likewise, sink and trust are table
// lookups, uncovered = max(coverage_floor, 1-coverage).
func (p PriorCfg) Factors(target string, m Meta) (Components, error) {
	if m.ChurnLines < 0 || m.Survivors < 0 || math.IsNaN(m.ChurnLines) || math.IsNaN(m.Survivors) {
		return Components{}, fmt.Errorf("meta for %s: churn_lines and mutation_survivors must be >= 0", target)
	}
	cov := 0.0
	if m.Coverage != nil {
		cov = *m.Coverage
		if math.IsNaN(cov) || cov < 0 || cov > 1 {
			return Components{}, fmt.Errorf("meta for %s: coverage %v outside [0,1]", target, cov)
		}
	}
	sink, ok := p.SinkKind[m.SinkKind]
	if !ok {
		sink = p.SinkKind["default"]
	}
	trust, ok := p.TrustBoundary[m.TrustBoundary]
	if !ok {
		trust = p.TrustBoundary["unknown"]
	}
	c := Components{
		Target:    target,
		Churn:     1 + p.ChurnWeight*math.Min(1, m.ChurnLines/p.ChurnCapLines),
		Sink:      sink,
		Trust:     trust,
		Survivors: 1 + p.SurvivorWeight*math.Min(1, m.Survivors/p.SurvivorCap),
		Uncovered: math.Max(p.CoverageFloor, 1-cov),
	}
	c.Score = c.Churn * c.Sink * c.Trust * c.Survivors * c.Uncovered
	return c, nil
}

// Priors scores every target (sorted by name) and normalises by the maximum.
func (p PriorCfg) Priors(targets []string, meta map[string]Meta) ([]Components, error) {
	out := make([]Components, 0, len(targets))
	maxScore := 0.0
	for _, t := range targets {
		c, err := p.Factors(t, meta[t])
		if err != nil {
			return nil, err
		}
		maxScore = math.Max(maxScore, c.Score)
		out = append(out, c)
	}
	for i := range out {
		out[i].Prior = out[i].Score / maxScore
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out, nil
}
