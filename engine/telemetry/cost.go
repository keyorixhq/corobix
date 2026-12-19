package telemetry

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
)

// CostFile is the cost block of one run. It sits next to manifest.json and is a
// file of its own, so manifest.json (schema 1) and every reader of it stay as they
// were: a run recorded without a price has no cost.json at all.
const CostFile = "cost.json"

// CostSchema is the version in cost.json. A change that a reader of version 1
// would misread needs a new number.
const CostSchema = 1

// Cost is cost.json. Every field but Schema is optional, and an absent field
// means "not recorded", never zero.
//
// Server money is in EUR, model money is in USD at API list price (what the
// tokens would cost on the API, not what was paid). They are never added.
type Cost struct {
	Schema           int      `json:"schema"`
	ServerEURPerHour *float64 `json:"server_eur_per_hour,omitempty"`
	Hours            *float64 `json:"hours,omitempty"`
	ServerEUR        *float64 `json:"server_eur,omitempty"`
	ModelUSDEquiv    *float64 `json:"model_usd_equiv,omitempty"`
	TokensIn         *int64   `json:"tokens_in,omitempty"`
	TokensOut        *int64   `json:"tokens_out,omitempty"`
	TriageMinutes    *float64 `json:"triage_minutes,omitempty"` // a person's time, added by `crbx-fz note-triage`
	CurrencyNote     string   `json:"currency_note,omitempty"`
}

const maxCurrencyNote = 200

// Plain words only, like every other free text in a telemetry directory.
var currencyNoteRE = regexp.MustCompile(`^[A-Za-z0-9 _.,:;/@#+%()=-]*$`)

func okAmount(p *float64) bool { return p == nil || (*p >= 0 && *p < 1e12) } // also refuses NaN

func (c Cost) check() error {
	if c.Schema != CostSchema {
		return fmt.Errorf("cost: schema %d, this reads %d", c.Schema, CostSchema)
	}
	for _, p := range []*float64{c.ServerEURPerHour, c.Hours, c.ServerEUR, c.ModelUSDEquiv, c.TriageMinutes} {
		if !okAmount(p) {
			return errors.New("cost: a negative or absurd amount")
		}
	}
	for _, n := range []*int64{c.TokensIn, c.TokensOut} {
		if n != nil && *n < 0 {
			return errors.New("cost: negative token count")
		}
	}
	if len(c.CurrencyNote) > maxCurrencyNote || !currencyNoteRE.MatchString(c.CurrencyNote) {
		return errors.New("cost: bad currency_note")
	}
	return nil
}

// ReadCost reads dir/cost.json. ok is false, with no error, when there is none.
func ReadCost(dir string) (c Cost, ok bool, err error) {
	b, err := os.ReadFile(filepath.Join(dir, CostFile))
	if errors.Is(err, fs.ErrNotExist) {
		return Cost{}, false, nil
	}
	if err != nil {
		return Cost{}, false, err
	}
	if err := decodeStrict(b, &c); err != nil {
		return Cost{}, false, fmt.Errorf("%s: %w", CostFile, err)
	}
	if err := c.check(); err != nil {
		return Cost{}, false, err
	}
	return c, true, nil
}

// WriteCost replaces dir/cost.json; a reader sees the old one or the new one.
func WriteCost(dir string, c Cost) error {
	c.Schema = CostSchema
	if err := c.check(); err != nil {
		return err
	}
	b, err := encode(c, "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, CostFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, CostFile))
}

// readOrNewCost is the cost block of dir, or an empty one when there is none.
func readOrNewCost(dir string) (Cost, error) {
	c, _, err := ReadCost(dir)
	c.Schema = CostSchema
	return c, err
}

// AddTriage adds minutes of a person's time to dir/cost.json and returns the new total.
func AddTriage(dir string, minutes float64) (float64, error) {
	if !(minutes > 0 && minutes <= 1e5) {
		return 0, errors.New("minutes must be more than 0 and at most 100000")
	}
	c, err := readOrNewCost(dir)
	if err != nil {
		return 0, err
	}
	total := minutes
	if c.TriageMinutes != nil {
		total += *c.TriageMinutes
	}
	total = math.Round(total*100) / 100
	c.TriageMinutes = &total
	return total, WriteCost(dir, c)
}

// WallHours is the time between the start and the end of the run in the manifest;
// ok is false for a run with no end (still going, or the recorder was killed).
func (m Manifest) WallHours() (h float64, ok bool) {
	if m.End == "" {
		return 0, false
	}
	return between(m.Start, m.End).Hours(), true
}

// WriteServerCost records what the machine cost for the run that m describes, when
// m has a price and an end. Whatever else is already in cost.json is kept.
func (w *Writer) WriteServerCost(m Manifest) error {
	hours, ok := m.WallHours()
	if w == nil || m.PricePerHour == nil || !ok {
		return nil
	}
	c, err := readOrNewCost(w.dir)
	if err != nil {
		return err
	}
	eur := hours * *m.PricePerHour
	rate := *m.PricePerHour
	c.ServerEURPerHour, c.Hours, c.ServerEUR = &rate, &hours, &eur
	return WriteCost(w.dir, c)
}
