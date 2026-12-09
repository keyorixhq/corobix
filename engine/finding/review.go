package finding

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Review holds the three pre-report checks a person makes (catch patterns 4, 7
// and 11 in docs/patterns/catch-patterns.md). It is additive to
// crbx-fz.finding/v1: absent means nobody has reviewed yet. Only a person sets
// it (SetReview); the engine never fills it in, and the reportable gate does
// not depend on it.
type Review struct {
	// Reach: who can reach the faulty code through the library with default
	// configuration (pattern 4: state the blast radius, then try to knock it down).
	Reach     string `json:"reach"`
	ReachNote string `json:"reach_note,omitempty"`
	// ContractChecked: the documented options and the current release were
	// consulted before calling this a defect (pattern 7).
	ContractChecked bool   `json:"contract_checked"`
	ContractNote    string `json:"contract_note,omitempty"`
	// OracleFiredForIntendedReason: re-derived why the oracle fired and a clean
	// input trips it on the intended property alone (pattern 11).
	OracleFiredForIntendedReason string `json:"oracle_fired_for_intended_reason"`
	ReviewedBy                   string `json:"reviewed_by"`
	ReviewedAt                   string `json:"reviewed_at"` // YYYY-MM-DD
}

const (
	ReachDefault    = "default_path"
	ReachNonDefault = "non_default_path"
	ReachNone       = "not_reachable"
	ReachUnknown    = "unknown"

	OracleYes       = "yes"
	OracleNo        = "no"
	OracleUnchecked = "unchecked"

	MaxReviewNote = 200
)

var (
	reaches = map[string]bool{ReachDefault: true, ReachNonDefault: true, ReachNone: true, ReachUnknown: true}
	oracles = map[string]bool{OracleYes: true, OracleNo: true, OracleUnchecked: true}
)

// ValidateReview checks the vocabulary and that notes are one short line.
// A nil review is valid.
func ValidateReview(r *Review) error {
	if r == nil {
		return nil
	}
	var errs []string
	bad := func(f string, a ...interface{}) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if !reaches[r.Reach] {
		bad("review.reach %q must be default_path, non_default_path, not_reachable or unknown", r.Reach)
	}
	if !oracles[r.OracleFiredForIntendedReason] {
		bad("review.oracle_fired_for_intended_reason %q must be yes, no or unchecked", r.OracleFiredForIntendedReason)
	}
	for name, note := range map[string]string{"reach_note": r.ReachNote, "contract_note": r.ContractNote} {
		if len(note) > MaxReviewNote || strings.ContainsAny(note, "\n\r") {
			bad("review.%s must be one line of at most %d bytes", name, MaxReviewNote)
		}
	}
	if strings.TrimSpace(r.ReviewedBy) == "" {
		bad("review.reviewed_by is required")
	}
	if _, err := time.Parse("2006-01-02", r.ReviewedAt); err != nil {
		bad("review.reviewed_at %q is not YYYY-MM-DD", r.ReviewedAt)
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// SetReview records a person's review. Unlike Confirm it can be repeated: the
// last review wins.
func SetReview(rec *Record, who string, rv Review, now time.Time) error {
	rv.ReviewedBy = strings.TrimSpace(who)
	if rv.ReviewedBy == "" {
		return errors.New("review: the name of the person is required")
	}
	rv.ReviewedAt = now.UTC().Format("2006-01-02")
	if err := ValidateReview(&rv); err != nil {
		return err
	}
	rec.Review = &rv
	return nil
}
