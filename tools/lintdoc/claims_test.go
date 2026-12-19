package main

import (
	"slices"
	"strings"
	"testing"
)

// claimsLedger is a ledger that passes every check: C-001 in the actual
// state, C-002 in the target state, and C-009 retired.
const claimsLedger = `package claims

ledger: claims: {
	"C-001": {
		state: "is"
		sources: ["ADR-061 D1"]
		principles: ["Meaning is single-sourced"]
		adrs: ["ADR-061"]
		evidence: [{test: "pkg.TestA"}]
		roadmap: ["item-0002"]
	}
	"C-002": {
		state: "should"
		sources: ["docs/GUIDE.md#the-rule", "ADR-001 D1"]
		principles: ["Observation over declaration"]
		adrs: ["ADR-001"]
		roadmap: ["item-0001"]
	}
}
ledger: retired: ["C-009"]
`

// claimsIndex is the ADR index of claimsTree.
const claimsIndex = `## By number

| 001 | One | Accepted |
| 002 | Two | Superseded by ADR-061 |
| 061 | Format | Accepted |

## By principle

### Meaning is single-sourced

### Observation over declaration
`

// claimsTree is a module tree around claimsLedger: the records, the index,
// a documentation file, the roadmap items and the test the claims name,
// with every marker in place.
var claimsTree = map[string]string{
	"cue.mod/module.cue":             "module: \"example.com/claims\"\nlanguage: {\n\tversion: \"v0.16.0\"\n}\n",
	"contract/claims/ledger.cue":     claimsLedger,
	"docs/ADR-INDEX.md":              claimsIndex,
	"docs/ADR-001-one.md":            "# One\n",
	"docs/ADR-002-two.md":            "# Two\n",
	"docs/ADR-061-format.md":         "# Format\n\n## Decision\n\n1. First.\n\n## Confirmation\n\n- C-001 The claim.\n",
	"docs/GUIDE.md":                  "# Guide\n\n## The rule\n\nThe rule holds [C-002].\n",
	"roadmap/item-0001.md":           "open\n",
	"roadmap/completed/item-0002.md": "done\n",
	"pkg/a_test.go":                  "package pkg\n\n// TestA proves C-001.\n//\n// claim: C-001\nfunc TestA() {}\n",
}

// claimsCase is one edit of claimsTree and the findings it leads to. Each
// old string of edits is replaced by the new string that follows it.
type claimsCase struct {
	name  string
	edits []string
	want  []string
}

// claimsGate writes claimsTree, with edits applied, into a fresh directory
// and opens a gate over it.
func claimsGate(t *testing.T, edits ...string) *gate {
	t.Helper()
	g, dir := tempGate(t)
	r := strings.NewReplacer(edits...)
	for rel, content := range claimsTree {
		writeFile(t, dir, rel, r.Replace(content))
	}
	return g
}

// runClaimsCases runs checkClaims once per case, on claimsTree with the
// edits of the case, and compares the findings with the case's, both
// sorted.
func runClaimsCases(t *testing.T, tests []claimsCase) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := claimsGate(t, tt.edits...)
			if err := g.checkClaims(); err != nil {
				t.Fatalf("checkClaims: %v", err)
			}
			slices.Sort(g.found)
			slices.Sort(tt.want)
			if !slices.Equal(g.found, tt.want) {
				t.Fatalf("findings = %q, want %q", g.found, tt.want)
			}
		})
	}
}

// TestCheckClaimsNames covers the names a claim gives: a source, a
// principle, a record, an evidence entry or a roadmap item that does not
// exist is a finding.
//
// claim: C-003
func TestCheckClaimsNames(t *testing.T) {
	runClaimsCases(t, []claimsCase{
		{name: "clean"},
		{
			name:  "decision",
			edits: []string{`"ADR-061 D1"`, `"ADR-061 D2"`},
			want:  []string{`contract/claims: claim C-001 names the source "ADR-061 D2", which does not exist`},
		},
		{
			name:  "record of a decision",
			edits: []string{`"ADR-001 D1"`, `"ADR-003 D1"`},
			want:  []string{`contract/claims: claim C-002 names the source "ADR-003 D1", which does not exist`},
		},
		{
			name:  "heading",
			edits: []string{`#the-rule"`, `#no-rule"`, " [C-002]", ""},
			want:  []string{`contract/claims: claim C-002 names the source "docs/GUIDE.md#no-rule", which does not exist`},
		},
		{
			name:  "principle",
			edits: []string{`"Observation over declaration"`, `"Observation"`},
			want:  []string{`contract/claims: claim C-002 names the principle "Observation", which does not exist`},
		},
		{
			name:  "record",
			edits: []string{`"ADR-001"`, `"ADR-003"`},
			want:  []string{`contract/claims: claim C-002 names the record "ADR-003", which does not exist`},
		},
		{
			name:  "evidence",
			edits: []string{`"pkg.TestA"`, `"pkg.TestB"`, "//\n// claim: C-001\n", ""},
			want:  []string{`contract/claims: claim C-001 names the evidence "pkg.TestB", which does not exist`},
		},
		{
			name:  "roadmap item",
			edits: []string{`["item-0002"]`, `["item-0004"]`},
			want:  []string{`contract/claims: claim C-001 names the roadmap item "item-0004", which does not exist`},
		},
	})
}

// TestCheckClaimsEvidenceMarkers covers an evidence entry whose function
// carries no marker of its claim, and a marker that names no claim, marks a
// place its claim does not list, or stands in a Go comment other than the
// doc comment of a function. Fenced code and code spans hold no marker.
//
// claim: C-003
// claim: C-004
func TestCheckClaimsEvidenceMarkers(t *testing.T) {
	runClaimsCases(t, []claimsCase{
		{
			name:  "evidence without marker",
			edits: []string{"//\n// claim: C-001\n", ""},
			want:  []string{`contract/claims: claim C-001 names the evidence "pkg.TestA", which carries no marker of it`},
		},
		{
			name:  "function the claim does not list",
			edits: []string{"func TestA() {}\n", "func TestA() {}\n\n// TestB proves nothing.\n//\n// claim: C-002\nfunc TestB() {}\n"},
			want:  []string{`pkg/a_test.go:10:1: marker of C-002 marks "pkg.TestB", which the claim does not list`},
		},
		{
			name:  "comment of a variable",
			edits: []string{"func TestA() {}\n", "func TestA() {}\n\n// claim: C-001\nvar v int\n"},
			want:  []string{"pkg/a_test.go:8:1: marker of C-001 is not in the doc comment of a function"},
		},
		{
			name:  "heading the claim does not list",
			edits: []string{"The rule holds [C-002].\n", "The rule holds [C-002].\n\n## Other\n\nIt holds [C-002].\n"},
			want:  []string{`docs/GUIDE.md:9:10: marker of C-002 marks "docs/GUIDE.md#other", which the claim does not list`},
		},
		{
			name:  "record the claim does not list",
			edits: []string{"- C-001 The claim.\n", "- C-001 The claim.\n- C-002 Another claim.\n"},
			want:  []string{`docs/ADR-061-format.md:10:1: marker of C-002 marks "ADR-061", which the claim does not list`},
		},
		{
			name:  "record lists no claim of the ledger",
			edits: []string{"- C-001 The claim.\n", "- C-001 The claim.\n- C-003 A claim the ledger does not hold.\n"},
			want:  []string{"docs/ADR-061-format.md:10:1: marker of C-003 names no claim of the ledger"},
		},
		{
			name:  "no claim",
			edits: []string{"The rule holds [C-002].\n", "The rule holds [C-002] and [C-003].\n"},
			want:  []string{"docs/GUIDE.md:5:28: marker of C-003 names no claim of the ledger"},
		},
		{
			name:  "code",
			edits: []string{"The rule holds [C-002].\n", "The rule holds [C-002].\n\n```\n[C-003]\n```\n\nNot `[C-003]` either.\n"},
		},
	})
}

// TestCheckClaimsSourceMarkers covers a documentation file and a record from
// ADR-061 on that a claim is sourced in and that carry no marker of it
// there. A record before ADR-061 carries none.
//
// claim: C-004
func TestCheckClaimsSourceMarkers(t *testing.T) {
	runClaimsCases(t, []claimsCase{
		{
			name:  "documentation file",
			edits: []string{" [C-002]", ""},
			want:  []string{`contract/claims: claim C-002 is sourced in "docs/GUIDE.md#the-rule", which carries no marker of it`},
		},
		{
			name:  "record",
			edits: []string{"- C-001 The claim.\n", ""},
			want:  []string{`contract/claims: claim C-001 is sourced in "ADR-061", which carries no marker of it`},
		},
		{
			name:  "other heading",
			edits: []string{"The rule holds [C-002].\n", "## Other\n\nThe rule holds [C-002].\n"},
			want: []string{
				`contract/claims: claim C-002 is sourced in "docs/GUIDE.md#the-rule", which carries no marker of it`,
				`docs/GUIDE.md:7:16: marker of C-002 marks "docs/GUIDE.md#other", which the claim does not list`,
			},
		},
	})
}

// TestCheckClaimsTargetState covers a claim in the target state whose
// roadmap items are all done.
//
// claim: C-003
func TestCheckClaimsTargetState(t *testing.T) {
	runClaimsCases(t, []claimsCase{
		{
			name:  "done",
			edits: []string{`["item-0001"]`, `["item-0002"]`},
			want:  []string{"contract/claims: claim C-002 is in the target state, but no roadmap item it names is open"},
		},
		{
			name:  "missing",
			edits: []string{`["item-0001"]`, `["item-0003"]`},
			want: []string{
				"contract/claims: claim C-002 is in the target state, but no roadmap item it names is open",
				`contract/claims: claim C-002 names the roadmap item "item-0003", which does not exist`,
			},
		},
		{
			name:  "one open",
			edits: []string{`["item-0001"]`, `["item-0002", "item-0001"]`},
		},
	})
}

// TestCheckClaimsActualState covers a claim in the actual state that names
// a roadmap item that is not done.
//
// claim: C-003
func TestCheckClaimsActualState(t *testing.T) {
	runClaimsCases(t, []claimsCase{
		{
			name:  "open",
			edits: []string{`["item-0002"]`, `["item-0001"]`},
			want:  []string{`contract/claims: claim C-001 is in the actual state, but names the open roadmap item "item-0001"`},
		},
		{
			name:  "done and open",
			edits: []string{`["item-0002"]`, `["item-0002", "item-0001"]`},
			want:  []string{`contract/claims: claim C-001 is in the actual state, but names the open roadmap item "item-0001"`},
		},
	})
}

// TestCheckClaimsSuperseded covers a record superseded in full that a claim
// names in adrs or in a source.
func TestCheckClaimsSuperseded(t *testing.T) {
	runClaimsCases(t, []claimsCase{
		{
			name:  "adrs",
			edits: []string{`"ADR-001"`, `"ADR-002"`},
			want:  []string{`contract/claims: claim C-002 names "ADR-002", which is superseded in full`},
		},
		{
			name:  "source",
			edits: []string{`"ADR-001 D1"`, `"ADR-002 D1"`},
			want:  []string{`contract/claims: claim C-002 names "ADR-002", which is superseded in full`},
		},
	})
}

// TestCheckClaimsRetired covers a claim and a marker that use a retired id.
//
// claim: C-005
func TestCheckClaimsRetired(t *testing.T) {
	runClaimsCases(t, []claimsCase{
		{
			name:  "claim",
			edits: []string{`["C-009"]`, `["C-002", "C-009"]`},
			want: []string{
				"contract/claims: claim C-002 uses a retired id",
				"docs/GUIDE.md:5:16: marker of C-002 uses a retired id",
			},
		},
		{
			name:  "marker",
			edits: []string{"The rule holds [C-002].\n", "The rule holds [C-002] and [C-009].\n"},
			want:  []string{"docs/GUIDE.md:5:28: marker of C-009 uses a retired id"},
		},
	})
}

// TestCheckClaimsErrors covers a ledger that does not load and a Go file
// that does not parse: either stops the check with an error.
func TestCheckClaimsErrors(t *testing.T) {
	tests := []struct {
		name  string
		edits []string
	}{
		{name: "ledger", edits: []string{`["C-009"]`, `["C-009"`}},
		{name: "go file", edits: []string{"func TestA() {}\n", "func TestA() {\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := claimsGate(t, tt.edits...)
			if err := g.checkClaims(); err == nil {
				t.Fatalf("checkClaims = nil, want an error; findings %q", g.found)
			}
		})
	}
}
