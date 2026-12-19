// The entries of the claims ledger, keyed by the id of each claim
// (ADR-061 D4). The schema of an entry stands in claims.cue.

package claims

ledger: claims: {
	"C-001": {
		statement:  "Every record from ADR-061 on has the sections of decision 1, at least two considered options, a cited driver for every rejected option, and every driver cited."
		sources:    ["ADR-061 D1"]
		principles: ["Enforcement is structural, not discretionary"]
		adrs:       ["ADR-061"]
		proof:      {provable: false, reason: "a property of the tree at each commit, decided by the gate on every run"}
		state:      "is"
		evidence: [
			{check: "tools/lintdoc.recordFormat", reproduction: "Split each file docs/ADR-NNN-*.md with NNN from 061 on at its level-two headings outside fenced code. Status, Context, Decision Drivers, Considered Options, Decision, Assumptions, Consequences, Confirmation, Revisit when and Principles stand in this order, and after them only one section whose title starts with Sources, directly, and then amendments. Considered Options holds at least two items that start with - On. Each such option that no item of Decision names as (On) cites a driver DRn after the words Rejected because. Every DRn that Considered Options or Decision cites is an item - DRn of Decision Drivers, and every such driver is cited by a rejection or by an item of Decision. Assumptions holds the line None. or items that start with - A1, - A2 and on without a gap."},
		]
	}
	"C-002": {
		statement:  "No record carries more revising amendments than decision 3 allows."
		sources:    ["ADR-061 D3"]
		principles: ["Enforcement is structural, not discretionary"]
		adrs:       ["ADR-061"]
		proof:      {provable: false, reason: "a property of the tree at each commit, decided by the gate on every run"}
		state:      "is"
		evidence: [
			{check: "tools/lintdoc.amendmentFindings", reproduction: "In each file docs/ADR-NNN-*.md, count the level-two headings outside fenced code whose title starts with Amendment, leaving out one whose title reads Considered Options (retrospective) after its date. Leave out every record whose status in the table under By number in docs/ADR-INDEX.md starts with Superseded by. Every other record has at most five, except a record the map frozenAmendments in tools/lintdoc/records.go names, which has exactly the count the map gives; the map names no record that is superseded in full or does not exist."},
		]
	}
	"C-003": {
		statement:  "Every claim is either in the actual state, with at least one evidence entry that exists and names the claim back and no roadmap item that is not done, or in the target state, with at least one open roadmap item."
		sources:    ["ADR-061 D4", "ADR-061 D5"]
		principles: ["Observation over declaration"]
		adrs:       ["ADR-061"]
		proof:      {provable: false, reason: "a property of the tree at each commit, decided by the gate on every run"}
		state:      "is"
		evidence: [
			{test: "tools/lintdoc.TestCheckClaimsNames"},
			{test: "tools/lintdoc.TestCheckClaimsEvidenceMarkers"},
			{test: "tools/lintdoc.TestCheckClaimsTargetState"},
			{test: "tools/lintdoc.TestCheckClaimsActualState"},
		]
	}
	"C-004": {
		statement:  "Every claim marker names a claim that lists the marked place, and every claim sourced in a marked place carries its marker there."
		sources:    ["ADR-061 D6", "ADR-061 D5"]
		principles: ["Meaning is single-sourced"]
		adrs:       ["ADR-061"]
		proof:      {provable: false, reason: "a property of the tree at each commit, decided by the gate on every run"}
		state:      "is"
		evidence: [
			{test: "tools/lintdoc.TestCheckClaimsEvidenceMarkers"},
			{test: "tools/lintdoc.TestCheckClaimsSourceMarkers"},
		]
	}
	"C-005": {
		statement:  "No retired claim id is used."
		sources:    ["ADR-061 D4"]
		principles: ["Meaning is single-sourced"]
		adrs:       ["ADR-061"]
		proof:      {provable: false, reason: "a property of the tree at each commit, decided by the gate on every run"}
		state:      "is"
		evidence:   [{test: "tools/lintdoc.TestCheckClaimsRetired"}]
	}
}
