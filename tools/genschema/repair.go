package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// plainKeys are the keywords a definition may hold to be merged into an object
// that refers to it beside its own properties.
var plainKeys = map[string]bool{
	"$comment":             true,
	"additionalProperties": true,
	"description":          true,
	"properties":           true,
	"required":             true,
	"title":                true,
	"type":                 true,
}

// repairer rewrites the two forms in which cue export writes a schema that JSON
// Schema reads differently from CUE (ADR-017, amendment 2026-12-13). An object
// that refers to a definition beside its own properties or
// additionalProperties is closed over its own properties alone, so it rejects
// the fields of the definition: the definition's properties and required
// fields are merged into it, a property both declare becomes the allOf of the
// two schemas, and the $ref goes. An object that holds patternProperties
// without additionalProperties accepts any other key: it is closed. A $ref of
// that form that the merge cannot carry fails the generation.
type repairer struct {
	defs map[string]any
	done map[string]bool
	n    int
}

// repair rewrites doc in place and returns the number of objects it rewrote.
func repair(doc map[string]any) (int, error) {
	r := &repairer{defs: object(doc["$defs"]), done: map[string]bool{}}
	for _, name := range slices.Sorted(maps.Keys(r.defs)) {
		if _, err := r.def(name); err != nil {
			return 0, err
		}
	}
	if err := r.node(doc); err != nil {
		return 0, err
	}
	return r.n, nil
}

// def returns the definition name of $defs, repaired before its first use.
func (r *repairer) def(name string) (map[string]any, error) {
	d := object(r.defs[name])
	if d == nil {
		return nil, fmt.Errorf("$ref #/$defs/%s names no definition", name)
	}
	if !r.done[name] {
		r.done[name] = true
		if err := r.node(d); err != nil {
			return nil, fmt.Errorf("#%s: %w", name, err)
		}
	}
	return d, nil
}

// node repairs v and every schema below it, $defs aside, which def repairs:
// it closes an object that holds patternProperties without
// additionalProperties and merges into an object the definition it refers to
// beside its own properties.
func (r *repairer) node(v any) error {
	if list, isList := v.([]any); isList {
		for _, e := range list {
			if err := r.node(e); err != nil {
				return err
			}
		}
		return nil
	}
	x := object(v)
	if x == nil {
		return nil
	}
	for _, k := range slices.Sorted(maps.Keys(x)) {
		if k == "$defs" {
			continue
		}
		if err := r.node(x[k]); err != nil {
			return err
		}
	}
	_, patterns := x["patternProperties"]
	_, set := x["additionalProperties"]
	if patterns && !set {
		x["additionalProperties"] = false
		r.n++
	}
	return r.merge(x)
}

// merge folds the definition x refers to into x, when x holds the $ref beside
// properties or additionalProperties. The schemas of the definition's
// properties are shared, not copied: nothing changes the export after the
// repair.
func (r *repairer) merge(x map[string]any) error {
	ref, isRef := x["$ref"].(string)
	_, props := x["properties"]
	_, extra := x["additionalProperties"]
	if !isRef || (!props && !extra) {
		return nil
	}
	t, err := r.target(ref)
	if err != nil {
		return err
	}
	merged := map[string]any{}
	maps.Copy(merged, object(t["properties"]))
	for k, v := range object(x["properties"]) {
		if inherited, shared := merged[k]; shared {
			merged[k] = map[string]any{"allOf": []any{inherited, v}}
			continue
		}
		merged[k] = v
	}
	x["properties"] = merged
	required := map[string]bool{}
	for _, item := range slices.Concat(array(t["required"]), array(x["required"])) {
		if s, isString := item.(string); isString {
			required[s] = true
		}
	}
	if len(required) > 0 {
		names := make([]any, 0, len(required))
		for _, s := range slices.Sorted(maps.Keys(required)) {
			names = append(names, s)
		}
		x["required"] = names
	}
	if _, typed := x["type"]; !typed {
		x["type"] = "object"
	}
	delete(x, "$ref")
	r.n++
	return nil
}

// target returns the definition ref names, repaired, when the merge can carry
// it: a definition of this export that holds plain keywords only and, if it
// states a type, is an object.
func (r *repairer) target(ref string) (map[string]any, error) {
	name, local := strings.CutPrefix(ref, "#/$defs/")
	if !local {
		return nil, fmt.Errorf("$ref %s beside properties is not a definition of this export", ref)
	}
	t, err := r.def(name)
	if err != nil {
		return nil, err
	}
	for _, k := range slices.Sorted(maps.Keys(t)) {
		if !plainKeys[k] {
			return nil, fmt.Errorf("$ref %s beside properties names a definition that holds %q, which a merge cannot carry", ref, k)
		}
	}
	if typ, set := t["type"]; set && typ != "object" {
		return nil, fmt.Errorf("$ref %s beside properties names a definition of type %v", ref, typ)
	}
	return t, nil
}

// array returns v as a JSON array, or nil when it is none.
func array(v any) []any {
	a, ok := v.([]any)
	if !ok {
		return nil
	}
	return a
}
