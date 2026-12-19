package main

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// formatText is a record in the format of ADR-061 D1 that recordFormat finds
// nothing in. Its one rejection runs over two lines.
const formatText = `# ADR-061: A record

## Status

Accepted.

## Context

Why.

## Decision Drivers

- DR1 First driver.
- DR2 Second driver.

## Considered Options

For the one decision:

- O1 One option. It fails the first driver. Rejected
  because of the first driver (DR1).
- O2 Another option. Chosen (D1).

## Decision

1. **Pick (O2).** Serves DR2.

## Assumptions

- A1 One assumption.

## Consequences

Some.

## Confirmation

- C-001 The claim.

## Revisit when

- Something changes.

## Principles

- Code is liability.

## Sources

- A source.

## Amendment 2026-12-19 -- a change
`

// TestRecordFormat covers every finding of ADR-061 D1 in a record, each from
// an edit of formatText. Each old string of edits is replaced by the new
// string that follows it.
func TestRecordFormat(t *testing.T) {
	tests := []struct {
		name  string
		edits []string
		want  []string
	}{
		{name: "clean"},
		{name: "none", edits: []string{"- A1 One assumption.\n", "None.\n"}},
		{name: "fenced heading", edits: []string{"Why.\n", "Why.\n\n```\n## Notes\n```\n"}},
		{
			name:  "missing section",
			edits: []string{"## Consequences\n\nSome.\n\n", ""},
			want:  []string{`section "Consequences" is missing or out of order`},
		},
		{
			name: "section out of order",
			edits: []string{
				"## Context\n\nWhy.\n\n## Decision Drivers\n\n- DR1 First driver.\n- DR2 Second driver.\n",
				"## Decision Drivers\n\n- DR1 First driver.\n- DR2 Second driver.\n\n## Context\n\nWhy.\n",
			},
			want: []string{`section "Decision Drivers" is missing or out of order`},
		},
		{
			name:  "other section",
			edits: []string{"## Consequences\n", "## Notes\n\nMore.\n\n## Consequences\n"},
			want:  []string{`section "Notes" is not a section of the format`},
		},
		{
			name: "sources before principles",
			edits: []string{
				"## Principles\n\n- Code is liability.\n\n## Sources\n\n- A source.\n",
				"## Sources\n\n- A source.\n\n## Principles\n\n- Code is liability.\n",
			},
			want: []string{`section "Sources" is not a section of the format`},
		},
		{
			name:  "one option",
			edits: []string{"- O1 One option. It fails the first driver. Rejected\n  because of the first driver (DR1).\n", ""},
			want: []string{
				"Considered Options holds fewer than two options",
				"driver DR1 is cited by no rejection and no decision",
			},
		},
		{
			name:  "rejection without driver",
			edits: []string{"the first driver (DR1).", "the first driver."},
			want: []string{
				`option O1 is chosen by no decision and cites no driver after "Rejected because"`,
				"driver DR1 is cited by no rejection and no decision",
			},
		},
		{
			name:  "option neither chosen nor rejected",
			edits: []string{"Rejected\n  because of", "Weak\n  because of"},
			want: []string{
				`option O1 is chosen by no decision and cites no driver after "Rejected because"`,
				"driver DR1 is cited by no rejection and no decision",
			},
		},
		{
			name:  "driver not numbered",
			edits: []string{"Serves DR2.", "Serves DR2, DR3."},
			want:  []string{"driver DR3 is cited, but Decision Drivers does not number it"},
		},
		{
			name:  "driver not cited",
			edits: []string{"Serves DR2.", "Serves nothing."},
			want:  []string{"driver DR2 is cited by no rejection and no decision"},
		},
		{
			name:  "assumption without number",
			edits: []string{"- A1 One assumption.\n", "- One assumption.\n"},
			want:  []string{assumptionsFinding},
		},
		{
			name:  "assumption out of sequence",
			edits: []string{"- A1 One assumption.\n", "- A2 One assumption.\n"},
			want:  []string{assumptionsFinding},
		},
		{
			name:  "no assumption",
			edits: []string{"- A1 One assumption.\n", ""},
			want:  []string{assumptionsFinding},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := recordFormat(strings.NewReplacer(tt.edits...).Replace(formatText))
			slices.Sort(got)
			slices.Sort(tt.want)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("findings = %q, want %q", got, tt.want)
			}
		})
	}
}

// frozenCounts returns the counts of every record of frozenAmendments at its
// frozen count and of a record at five revising amendments, with the counts
// of extra over them.
func frozenCounts(extra map[string]int) map[string]int {
	counts := map[string]int{"ADR-001": maxAmendments}
	maps.Copy(counts, frozenAmendments)
	maps.Copy(counts, extra)
	return counts
}

// TestAmendmentFindings covers the findings of ADR-061 D3: a record above
// five revising amendments, a frozen record at another count, and an entry of
// the frozen list whose record is superseded in full or does not exist. A
// record superseded in full is not counted.
func TestAmendmentFindings(t *testing.T) {
	tests := []struct {
		counts     map[string]int
		superseded map[string]bool
		name       string
		want       []string
	}{
		{name: "clean", counts: frozenCounts(nil)},
		{
			name:   "above five",
			counts: frozenCounts(map[string]int{"ADR-001": 6}),
			want:   []string{"ADR-001 carries 6 revising amendments, more than 5"},
		},
		{
			name:   "frozen at another count",
			counts: frozenCounts(map[string]int{"ADR-049": 15}),
			want:   []string{"ADR-049 carries 15 revising amendments, but stands frozen at 14"},
		},
		{
			name:       "superseded",
			counts:     frozenCounts(map[string]int{"ADR-001": 9}),
			superseded: map[string]bool{"ADR-001": true},
		},
		{
			name:       "frozen and superseded",
			counts:     frozenCounts(map[string]int{"ADR-049": 15}),
			superseded: map[string]bool{"ADR-049": true},
			want:       []string{"the frozen list names ADR-049, which is superseded in full or does not exist"},
		},
		{
			name:   "frozen and missing",
			counts: map[string]int{"ADR-046": 7, "ADR-049": 14, "ADR-051": 8, "ADR-055": 8},
			want:   []string{"the frozen list names ADR-040, which is superseded in full or does not exist"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := amendmentFindings(tt.counts, tt.superseded)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("findings = %q, want %q", got, tt.want)
			}
		})
	}
}

// recordsTree returns a module tree that checkRecords finds nothing in: the
// index; a record before ADR-061, not checked for the format, at five
// revising amendments beside a retrospective amendment and an amendment in
// fenced code; a record in the format; and every record of frozenAmendments
// at its frozen count.
func recordsTree() map[string]string {
	tree := map[string]string{
		"docs/ADR-INDEX.md": "## By number\n\n| 001 | One | Accepted |\n",
		"docs/ADR-001-one.md": "# One\n" + strings.Repeat("\n## Amendment -- a change\n", maxAmendments) +
			"\n## Amendment 2026-12-12 -- Considered Options (retrospective)\n\n```\n## Amendment -- quoted\n```\n",
		"docs/ADR-061-format.md": formatText,
	}
	for record, n := range frozenAmendments {
		tree["docs/"+record+"-frozen.md"] = "# Frozen\n" + strings.Repeat("\n## Amendment -- a change\n", n)
	}
	return tree
}

// recordsGate writes recordsTree, with edits applied, into a fresh directory
// and opens a gate over it, returned with the directory.
func recordsGate(t *testing.T, edits ...string) (*gate, string) {
	t.Helper()
	g, dir := tempGate(t)
	r := strings.NewReplacer(edits...)
	for rel, content := range recordsTree() {
		writeFile(t, dir, rel, r.Replace(content))
	}
	return g, dir
}

// TestCheckRecords covers checkRecords over a tree: a finding of the format
// stands at the start of its record, and a record superseded in full is not
// counted.
func TestCheckRecords(t *testing.T) {
	sixth := []string{"\n## Amendment 2026-12-12", "\n## Amendment -- a sixth change\n\n## Amendment 2026-12-12"}
	tests := []struct {
		name  string
		edits []string
		want  []string
	}{
		{name: "clean"},
		{
			name:  "format",
			edits: []string{"## Consequences\n\nSome.\n\n", ""},
			want:  []string{`docs/ADR-061-format.md:1:1: section "Consequences" is missing or out of order`},
		},
		{
			name:  "sixth amendment",
			edits: sixth,
			want:  []string{"docs: ADR-001 carries 6 revising amendments, more than 5"},
		},
		{
			name:  "superseded",
			edits: append([]string{"| Accepted |", "| Superseded by ADR-061 |"}, sixth...),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, _ := recordsGate(t, tt.edits...)
			if err := g.checkRecords(); err != nil {
				t.Fatalf("checkRecords: %v", err)
			}
			if !slices.Equal(g.found, tt.want) {
				t.Fatalf("findings = %q, want %q", g.found, tt.want)
			}
		})
	}
}

// TestCheckRecordsErrors covers what stops checkRecords with an error: no ADR
// directory, a record that cannot be read, and no index.
func TestCheckRecordsErrors(t *testing.T) {
	tests := []struct {
		prepare func(dir string) error
		name    string
	}{
		{
			name:    "no records",
			prepare: func(dir string) error { return os.RemoveAll(filepath.Join(dir, "docs")) },
		},
		{
			name:    "unreadable record",
			prepare: func(dir string) error { return os.Symlink("missing", filepath.Join(dir, "docs", "ADR-002-gone.md")) },
		},
		{
			name:    "no index",
			prepare: func(dir string) error { return os.Remove(filepath.Join(dir, "docs", "ADR-INDEX.md")) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, dir := recordsGate(t)
			if err := tt.prepare(dir); err != nil {
				t.Fatalf("prepare: %v", err)
			}
			if err := g.checkRecords(); err == nil {
				t.Fatalf("checkRecords = nil, want an error; findings %q", g.found)
			}
		})
	}
}
