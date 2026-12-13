package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const repairSchema = `{
  "type": "object",
  "properties": {
    "trust": {"$ref": "#/$defs/Cert", "type": "object", "additionalProperties": false, "properties": {"mode": {"const": "rootca"}}},
    "secrets": {"type": "object", "patternProperties": {"^[a-z]+$": {"type": "string"}}},
    "closed": {"type": "object", "patternProperties": {"^[a-z]+$": {"type": "string"}}, "additionalProperties": false},
    "ref": {"$ref": "#/$defs/Cert", "description": "kept"}
  },
  "$defs": {
    "Cert": {"type": "object", "additionalProperties": false, "required": ["cert"], "properties": {"cert": {"type": "string"}, "mode": {"enum": ["leaf", "rootca"]}}},
    "Base": {"type": "object", "additionalProperties": false, "required": ["fp"], "properties": {"fp": {"type": "string"}}},
    "Mid": {"$ref": "#/$defs/Base", "description": "mid", "type": "object", "additionalProperties": false, "required": ["ca"], "properties": {"ca": {"type": "string"}}},
    "Top": {"$ref": "#/$defs/Mid", "additionalProperties": false, "required": ["type"], "properties": {"type": {"const": "tls"}}}
  }
}
`

// at returns the value the names lead to below doc, or nil.
func at(doc map[string]any, names ...string) any {
	var v any = doc
	for _, name := range names {
		v = object(v)[name]
	}
	return v
}

// TestRunRepairs merges the definition an object refers to beside its own
// properties -- through a chain of two, and into a property both declare as an
// allOf -- closes a map of patterns alone, and leaves a closed map and a $ref
// beside a description alone.
func TestRunRepairs(t *testing.T) {
	tree := openTree(t, map[string]string{"a.json": repairSchema})
	if err := run(tree, []string{"a.json=#Root"}); err != nil {
		t.Fatal(err)
	}
	b, err := tree.ReadFile("a.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		want  any
		names []string
	}{
		{nil, []string{"$defs", "Top", "$ref"}},
		{"object", []string{"$defs", "Top", "type"}},
		{[]any{"ca", "fp", "type"}, []string{"$defs", "Top", "required"}},
		{map[string]any{"type": "string"}, []string{"$defs", "Top", "properties", "fp"}},
		{map[string]any{"type": "string"}, []string{"$defs", "Top", "properties", "ca"}},
		{nil, []string{"$defs", "Mid", "$ref"}},
		{"mid", []string{"$defs", "Mid", "description"}},
		{[]any{"ca", "fp"}, []string{"$defs", "Mid", "required"}},
		{nil, []string{"properties", "trust", "$ref"}},
		{[]any{"cert"}, []string{"properties", "trust", "required"}},
		{false, []string{"properties", "trust", "additionalProperties"}},
		{map[string]any{"type": "string"}, []string{"properties", "trust", "properties", "cert"}},
		{
			map[string]any{"allOf": []any{map[string]any{"enum": []any{"leaf", "rootca"}}, map[string]any{"const": "rootca"}}},
			[]string{"properties", "trust", "properties", "mode"},
		},
		{false, []string{"properties", "secrets", "additionalProperties"}},
		{false, []string{"properties", "closed", "additionalProperties"}},
		{"#/$defs/Cert", []string{"properties", "ref", "$ref"}},
		{nil, []string{"properties", "ref", "properties"}},
		{map[string]any{"type": "string"}, []string{"$defs", "Base", "properties", "fp"}},
	} {
		if got := at(doc, tc.names...); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s = %#v, want %#v", strings.Join(tc.names, "."), got, tc.want)
		}
	}
}

// TestRunRepairRejects fails the generation for a $ref beside properties that
// the merge cannot carry: one outside the export, one to no definition, one to
// a definition that is not a plain object, one to a definition of another
// type, and one in a list inside a definition, which names the definition.
func TestRunRepairRejects(t *testing.T) {
	tests := []struct {
		name   string
		schema string
		want   string
	}{
		{
			name:   "not local",
			schema: `{"properties": {"a": {"$ref": "other.json#/x", "properties": {}}}}`,
			want:   "is not a definition of this export",
		},
		{
			name:   "no definition",
			schema: `{"properties": {"a": {"$ref": "#/$defs/Gone", "additionalProperties": false}}, "$defs": {}}`,
			want:   "names no definition",
		},
		{
			name:   "not a plain object",
			schema: `{"properties": {"a": {"$ref": "#/$defs/U", "properties": {}}}, "$defs": {"U": {"anyOf": [{"type": "string"}]}}}`,
			want:   `holds "anyOf", which a merge cannot carry`,
		},
		{
			name:   "another type",
			schema: `{"properties": {"a": {"$ref": "#/$defs/S", "properties": {}}}, "$defs": {"S": {"type": "string"}}}`,
			want:   "of type string",
		},
		{
			name:   "in a list inside a definition",
			schema: `{"$defs": {"A": {"allOf": [{"$ref": "#/$defs/Gone", "properties": {}}]}}}`,
			want:   "a.json: #A: $ref #/$defs/Gone names no definition",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := run(openTree(t, map[string]string{"a.json": tc.schema}), []string{"a.json=#Root"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}
