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
		state:      "should"
		roadmap:    ["item-0205"]
	}
	"C-002": {
		statement:  "No record carries more revising amendments than decision 3 allows."
		sources:    ["ADR-061 D3"]
		principles: ["Enforcement is structural, not discretionary"]
		adrs:       ["ADR-061"]
		proof:      {provable: false, reason: "a property of the tree at each commit, decided by the gate on every run"}
		state:      "should"
		roadmap:    ["item-0205"]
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
