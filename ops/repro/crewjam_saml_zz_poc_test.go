package saml

import (
	"encoding/xml"
	"testing"
	"time"
)

func TestZZNilSubjectConditions(t *testing.T) {
	sp := &ServiceProvider{IDPMetadata: &EntityDescriptor{EntityID: "idp"}}
	now := time.Now()
	for name, a := range map[string]*Assertion{
		"nil Subject":    {IssueInstant: now, Issuer: Issuer{Value: "idp"}},
		"nil Conditions": {IssueInstant: now, Issuer: Issuer{Value: "idp"}, Subject: &Subject{}},
	} {
		func() {
			defer func() { t.Logf("%s: recovered=%v", name, recover()) }()
			err := sp.validateAssertion(a, nil, now)
			t.Logf("%s: returned err=%v (no panic)", name, err)
		}()
	}
}

func TestZZNameIDNamespace(t *testing.T) {
	x := `<saml:Subject xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:evil="urn:evil"><evil:NameID>attacker@evil</evil:NameID></saml:Subject>`
	var s Subject
	if err := xml.Unmarshal([]byte(x), &s); err != nil {
		t.Fatal(err)
	}
	t.Logf("foreign-namespace NameID parsed: %v", s.NameID != nil)
	if s.NameID != nil {
		t.Logf("NameID.Value=%q", s.NameID.Value)
	}
}
