package finding

import (
	"strings"
	"testing"
	"time"
)

var day = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func TestSetReview(t *testing.T) {
	var r Record
	err := SetReview(&r, "Andrei", Review{Reach: ReachNonDefault, ReachNote: "only with option X", ContractChecked: true,
		OracleFiredForIntendedReason: OracleYes}, day)
	if err != nil {
		t.Fatal(err)
	}
	if r.Review == nil || r.Review.ReviewedBy != "Andrei" || r.Review.ReviewedAt != "2026-12-09" {
		t.Fatalf("%+v", r.Review)
	}
}

func TestSetReviewRejects(t *testing.T) {
	cases := map[string]struct {
		who string
		rv  Review
		msg string
	}{
		"no name":        {"", Review{Reach: ReachNone, OracleFiredForIntendedReason: OracleNo}, "name of the person"},
		"bad reach":      {"a", Review{Reach: "everywhere", OracleFiredForIntendedReason: OracleNo}, "review.reach"},
		"bad oracle":     {"a", Review{Reach: ReachNone, OracleFiredForIntendedReason: "maybe"}, "oracle_fired"},
		"multiline note": {"a", Review{Reach: ReachNone, OracleFiredForIntendedReason: OracleNo, ReachNote: "a\nb"}, "one line"},
		"long note":      {"a", Review{Reach: ReachNone, OracleFiredForIntendedReason: OracleNo, ContractNote: strings.Repeat("x", 201)}, "one line"},
	}
	for name, c := range cases {
		var r Record
		err := SetReview(&r, c.who, c.rv, day)
		if err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: err = %v, want containing %q", name, err, c.msg)
		}
		if r.Review != nil {
			t.Errorf("%s: a rejected review must not be stored", name)
		}
	}
}

func TestReviewDoesNotChangeGate(t *testing.T) {
	var r Record
	if err := SetReview(&r, "a", Review{Reach: ReachDefault, OracleFiredForIntendedReason: OracleYes}, day); err != nil {
		t.Fatal(err)
	}
	if err := Reportable(r); err == nil {
		t.Fatal("a review alone must not make a record reportable")
	}
}

func TestValidateReviewNil(t *testing.T) {
	if err := ValidateReview(nil); err != nil {
		t.Fatal(err)
	}
}
