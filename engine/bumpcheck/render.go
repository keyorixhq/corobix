package bumpcheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// WriteJSON writes the report (sorted, indented, no time stamps: the same input
// gives the same bytes).
func WriteJSON(r Report) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.Encode(r)
	return buf.Bytes()
}

func cell(s string) string {
	return strings.NewReplacer("|", "/", "\n", " ", "\r", " ").Replace(s)
}

// Markdown is the text for a pull request comment.
func Markdown(r Report) []byte {
	var b strings.Builder
	b.WriteString("### Dependency bump check\n\n")
	fmt.Fprintf(&b, "> %s\n\n", Lead)
	if len(r.Modules) == 0 {
		b.WriteString("No module changed its version.\n")
	} else {
		b.WriteString("| Library | Old → New | Kind | State | Targets checked | Inputs replayed | Differing inputs | Changed functions reached |\n")
		b.WriteString("|---|---|---|---|---|---|---|---|\n")
		for _, m := range r.Modules {
			fmt.Fprintf(&b, "| %s | %s → %s | %s | %s | %d | %d | %d | %d of %d |\n",
				cell(m.Library), cell(m.Old), cell(m.New), m.Kind, m.State, m.Targets, m.Inputs, m.Differing, m.Reached, m.Changed)
		}
		var rows []Target
		for _, t := range r.Targets {
			rows = append(rows, t)
		}
		if len(rows) > 0 {
			b.WriteString("\n| Target | Library | State | Inputs replayed | Differing input digests | Kinds of difference | Note |\n")
			b.WriteString("|---|---|---|---|---|---|---|\n")
			for _, t := range rows {
				var ks []string
				for _, k := range sortedKeys(t.Classes) {
					ks = append(ks, fmt.Sprintf("%s %d", k, t.Classes[k]))
				}
				fmt.Fprintf(&b, "| %s | %s | %s | %d | %s | %s | %s |\n", cell(t.Target), cell(t.Library), t.State, t.Inputs,
					cell(strings.Join(t.Digests, " ")), cell(strings.Join(ks, ", ")), cell(t.Reason))
			}
		}
		for _, m := range r.Modules {
			if m.State == StateError && m.Reason != "" {
				fmt.Fprintf(&b, "\n%s: %s\n", cell(m.Library), cell(m.Reason))
			}
		}
	}
	if len(r.Added) > 0 {
		fmt.Fprintf(&b, "\nAdded (nothing to compare): %s\n", cell(strings.Join(r.Added, ", ")))
	}
	if len(r.Removed) > 0 {
		fmt.Fprintf(&b, "\nRemoved (nothing to compare): %s\n", cell(strings.Join(r.Removed, ", ")))
	}
	b.WriteString("\nOnly inputs we already keep were replayed, and only where they reach changed code; new branches in the new version are not seen.\n")
	return []byte(b.String())
}

func sortedKeys(m map[string]int) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	for i := 1; i < len(ks); i++ {
		for j := i; j > 0 && ks[j] < ks[j-1]; j-- {
			ks[j], ks[j-1] = ks[j-1], ks[j]
		}
	}
	return ks
}
