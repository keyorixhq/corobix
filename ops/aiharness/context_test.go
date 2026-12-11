package main

import (
	"strings"
	"testing"
)

func TestPromptNeverHasTheBody(t *testing.T) {
	f, err := FindFunction(mini, "mini.Parse")
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildPrompt(mini, f, "testdata/mini/note.txt", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"CANARY_BODY_LITERAL_7f3a", "CANARY_COMMENT_IN_BODY_9c1d", "CANARY_METHOD_BODY_41aa", "errors.New", "too long"} {
		if strings.Contains(p, canary) {
			t.Errorf("prompt holds %q from a body", canary)
		}
	}
	for _, want := range []string{
		"func Parse(b []byte, l Limits) (int, error)",
		"type Limits struct",         // the type the signature mentions
		"Parse counts the letters a", // doc comment
		"TestParseCounts",            // a caller in a test
		"Max bound",                  // the note
		`"example.com/mini"`,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt lacks %q", want)
		}
	}
	if strings.Contains(p, "unrelated") || strings.Contains(p, "TestOther") {
		t.Error("prompt holds a type or a test that has nothing to do with the function")
	}
}

func TestMethodContext(t *testing.T) {
	f, err := FindFunction(mini, "mini.Limits.Apply")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.Signature(), "func (l *Limits) Apply(s string) string") || strings.Contains(f.Signature(), "l.Name + s") {
		t.Errorf("signature: %q", f.Signature())
	}
	tys := strings.Join(f.MentionedTypes(), "\n")
	if !strings.Contains(tys, "type Limits struct") || strings.Contains(tys, "CANARY_METHOD_BODY") {
		t.Errorf("types: %q", tys)
	}
}

func TestFindFunctionErrors(t *testing.T) {
	for _, id := range []string{"mini.Nope", "nope.Parse", "Parse", "a.b.c.d"} {
		if _, err := FindFunction(mini, id); err == nil {
			t.Errorf("%s: want an error", id)
		}
	}
}

func TestFeedbackIsCut(t *testing.T) {
	var lines []string
	for i := 0; i < 100; i++ {
		lines = append(lines, "line")
	}
	if got := strings.Count(FirstLines(strings.Join(lines, "\n"), maxFeedbackLines), "\n") + 1; got != 40 {
		t.Errorf("kept %d lines", got)
	}
}
