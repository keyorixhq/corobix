package jsonschemawave1

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// KNOWN-FINDING SKIP: jsonschema-go-1 (google/jsonschema-go v0.4.3, still
// present on default branch 794ce5e4). Validation recurses without bound on
// a schema whose $ref chain returns to the same subschema without moving to
// a child instance location, and the Go runtime aborts the process. That is
// a known, separately recorded finding; this pre-check exists only so the
// google targets stop rediscovering it and keep exploring everything else.
// Remove it when a fixed jsonschema-go is pinned: TestKnownFinding
// JSONSchemaGo1Canary turns red at that point and says so.
//
// Narrowness: nonConsumingRefLoop reports loop=true ONLY for a cycle made
// entirely of same-instance edges ($ref, allOf/anyOf/oneOf members, not,
// if/then/else, dependentSchemas), among subschemas reachable from the root.
// A cycle that passes through any instance-consuming keyword (properties,
// patternProperties, additionalProperties, items, prefixItems, contains,
// propertyNames, unevaluated*, additionalItems) is NOT reported, because
// validation descends into the instance and terminates.
//
// Second spelling (logged 2026-11-04 from the Mac smoke run): a root schema
// without $id whose $ref is exactly "//" resolves to the root itself, an
// empty scheme-relative reference, and loops the same way. Only that exact
// spelling is treated as a root self-reference; every other non-"#" reference
// stays not-analysable and reaches the library.
//
// What it does not analyse (returns analyzable=false, and the schema is NOT
// skipped, so it still reaches jsonschema-go): nested $id, $anchor,
// $dynamicAnchor, $dynamicRef/$recursiveRef, and any $ref that is not a
// local JSON pointer it can resolve. Loops through those would surface as a
// crash for triage (a variant of, or new relative to, jsonschema-go-1).
func nonConsumingRefLoop(schemaJSON []byte) (loop, analyzable bool) {
	var root any
	if err := json.Unmarshal(schemaJSON, &root); err != nil {
		return false, true // not a schema the library will accept either
	}
	a := &loopAnalyzer{root: root, nodes: map[string]bool{}, nc: map[string][]string{}, all: map[string][]string{}, ok: true}
	if m, isObj := root.(map[string]any); isObj {
		_, a.rootHasID = m["$id"]
	}
	a.visit("", root, true)
	if !a.ok {
		return false, false
	}
	// reachable from root over every edge kind
	reach := map[string]bool{}
	var walk func(string)
	walk = func(p string) {
		if reach[p] {
			return
		}
		reach[p] = true
		for _, q := range a.all[p] {
			walk(q)
		}
	}
	walk("")
	// cycle among reachable nodes using only same-instance edges
	const white, grey, black = 0, 1, 2
	color := map[string]int{}
	var dfs func(string) bool
	dfs = func(p string) bool {
		color[p] = grey
		for _, q := range a.nc[p] {
			if !reach[q] {
				continue
			}
			switch color[q] {
			case grey:
				return true
			case white:
				if dfs(q) {
					return true
				}
			}
		}
		color[p] = black
		return false
	}
	for p := range reach {
		if color[p] == white && dfs(p) {
			return true, true
		}
	}
	return false, true
}

type loopAnalyzer struct {
	root  any
	nodes map[string]bool
	nc    map[string][]string // same-instance edges
	all   map[string][]string // every edge, for reachability
	ok    bool
	// rootHasID: the root declares $id, so "//" is resolved against it and is
	// no longer a plain self-reference (not analysed).
	rootHasID bool
}

var (
	sameInstanceArrays = []string{"allOf", "anyOf", "oneOf"}
	sameInstanceSingle = []string{"not", "if", "then", "else"}
	consumingSingle    = []string{"additionalProperties", "items", "contains", "propertyNames", "unevaluatedItems", "unevaluatedProperties", "additionalItems"}
	consumingMaps      = []string{"properties", "patternProperties"}
	containerMaps      = []string{"$defs", "definitions"} // hold subschemas, apply nothing
)

func (a *loopAnalyzer) edge(from, to string, sameInstance bool) {
	a.all[from] = append(a.all[from], to)
	if sameInstance {
		a.nc[from] = append(a.nc[from], to)
	}
}

func esc(k string) string {
	return strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1")
}

func (a *loopAnalyzer) visit(ptr string, v any, isRoot bool) {
	a.nodes[ptr] = true
	m, isObj := v.(map[string]any)
	if !isObj {
		return // boolean schema (or junk): a leaf
	}
	m = a.canonicalKeys(m)
	for _, k := range []string{"$anchor", "$dynamicAnchor", "$dynamicRef", "$recursiveRef", "$recursiveAnchor"} {
		if _, has := m[k]; has {
			a.ok = false
		}
	}
	if _, has := m["$id"]; has && !isRoot {
		a.ok = false
	}
	if r, has := m["$ref"]; has {
		s, isStr := r.(string)
		target, resolved := a.resolveLocal(s)
		if !isStr || !resolved {
			a.ok = false
		} else {
			a.edge(ptr, target, true)
		}
	}
	child := func(kw string, sameInstance bool) {
		if c, has := m[kw]; has {
			p := ptr + "/" + esc(kw)
			a.edge(ptr, p, sameInstance)
			a.visit(p, c, false)
		}
	}
	for _, kw := range sameInstanceSingle {
		child(kw, true)
	}
	for _, kw := range consumingSingle {
		child(kw, false)
	}
	for _, kw := range sameInstanceArrays {
		if arr, has := m[kw].([]any); has {
			for i, c := range arr {
				p := ptr + "/" + kw + "/" + strconv.Itoa(i)
				a.edge(ptr, p, true)
				a.visit(p, c, false)
			}
		}
	}
	if arr, has := m["prefixItems"].([]any); has {
		for i, c := range arr {
			p := ptr + "/prefixItems/" + strconv.Itoa(i)
			a.edge(ptr, p, false)
			a.visit(p, c, false)
		}
	}
	if arr, has := m["items"].([]any); has { // draft-07 tuple form
		for i, c := range arr {
			p := ptr + "/items/" + strconv.Itoa(i)
			a.edge(ptr, p, false)
			a.visit(p, c, false)
		}
	}
	if mm, has := m["dependentSchemas"].(map[string]any); has {
		for k, c := range mm {
			p := ptr + "/dependentSchemas/" + esc(k)
			a.edge(ptr, p, true)
			a.visit(p, c, false)
		}
	}
	for _, kw := range consumingMaps {
		if mm, has := m[kw].(map[string]any); has {
			for k, c := range mm {
				p := ptr + "/" + esc(kw) + "/" + esc(k)
				a.edge(ptr, p, false)
				a.visit(p, c, false)
			}
		}
	}
	for _, kw := range containerMaps {
		if mm, has := m[kw].(map[string]any); has {
			for k, c := range mm {
				a.visit(ptr+"/"+esc(kw)+"/"+esc(k), c, false) // no edge: only $ref reaches these
			}
		}
	}
}

// resolveLocal resolves "#" or "#/json/pointer" against the document root
// and returns the canonical pointer of the target if it is a subschema
// (object or boolean).
func (a *loopAnalyzer) resolveLocal(ref string) (string, bool) {
	if ref == "//" && !a.rootHasID {
		return "", true // jsonschema-go-1, second spelling: the root itself
	}
	if !strings.HasPrefix(ref, "#") {
		return "", false
	}
	frag, err := url.PathUnescape(ref[1:])
	if err != nil {
		return "", false
	}
	if frag == "" {
		return "", true
	}
	if !strings.HasPrefix(frag, "/") {
		return "", false // plain-name fragment = anchor: not analysed
	}
	cur := a.root
	var canon strings.Builder
	for _, tok := range strings.Split(frag[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch c := cur.(type) {
		case map[string]any:
			nxt, has := c[tok]
			if !has {
				return "", false
			}
			cur = nxt
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(c) {
				return "", false
			}
			cur = c[i]
		default:
			return "", false
		}
		canon.WriteString("/" + esc(tok))
	}
	switch cur.(type) {
	case map[string]any, bool:
		return canon.String(), true
	}
	return "", false
}

// canonicalKeys returns m with every keyword spelled the way the analyzer
// looks it up. jsonschema-go decodes schemas with encoding/json, which matches
// object keys to fields case-insensitively, so {"$REF":"#"} is a $ref (the
// jsonschema-go-1 variant found on pve01 on 2026-11-05). If two keys fold to
// the same keyword the schema is not analysed and reaches the library.
func (a *loopAnalyzer) canonicalKeys(m map[string]any) map[string]any {
	var out map[string]any
	seen := map[string]bool{}
	for k, v := range m {
		canon, isKw := keywordFold[strings.ToLower(k)]
		if !isKw {
			continue
		}
		if seen[canon] {
			a.ok = false
		}
		seen[canon] = true
		if k == canon {
			continue
		}
		if out == nil {
			out = make(map[string]any, len(m))
			for k2, v2 := range m {
				out[k2] = v2
			}
		}
		delete(out, k)
		out[canon] = v
	}
	if out == nil {
		return m
	}
	return out
}

var keywordFold = func() map[string]string {
	all := []string{"$anchor", "$dynamicAnchor", "$dynamicRef", "$recursiveRef", "$recursiveAnchor", "$id", "$ref",
		"prefixItems", "items", "dependentSchemas"}
	all = append(all, sameInstanceArrays...)
	all = append(all, sameInstanceSingle...)
	all = append(all, consumingSingle...)
	all = append(all, consumingMaps...)
	all = append(all, containerMaps...)
	m := map[string]string{}
	for _, k := range all {
		m[strings.ToLower(k)] = k
	}
	return m
}()
