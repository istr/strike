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
	"C-006": {
		statement:   "Every SSH connection strike opens to a peer offers exactly the admitted values of each list, in the order of the contract, with the host key list narrowed to the types of the declared keys of the peer. The SSH front accepts from a step container only the admitted values."
		sources:     ["ADR-062 D1", "ADR-062 D4", "ADR-062 D5", "ADR-062 D9"]
		principles:  ["Peers are declared", "Restricted by default, relaxed only with reason"]
		adrs:        ["ADR-062", "ADR-038"]
		proof:       {provable: false, reason: "a property of each connection, decided by the lists strike hands to x/crypto on every run"}
		assumptions: ["x/crypto v0.61.0 implements the listed SSH algorithms correctly (ADR-062 A1)"]
		state:       "is"
		evidence: [
			{test: "internal/front.TestUpstream_Offer"},
			{test: "internal/front.TestUpstream_OffersDeclaredAlgorithms"},
			{test: "internal/front.TestNew_NarrowedPolicy"},
			{test: "internal/capsule.TestPeerClientConfig_NarrowedPolicy"},
		]
	}
	"C-007": {
		statement:   "Every TLS connection strike opens, and every TLS connection the mediator accepts from a step container, completes only with a negotiated suite and group in the admitted sets."
		sources:     ["ADR-062 D2", "ADR-062 D5", "ADR-062 D7", "ADR-062 D9"]
		principles:  ["Peers are declared", "Enforcement is structural, not discretionary"]
		adrs:        ["ADR-062", "ADR-032"]
		proof:       {provable: false, reason: "a property of each connection, decided by the check after each handshake on every run"}
		assumptions: ["crypto/tls of Go 1.27.5 implements the listed TLS algorithms correctly (ADR-062 A1)"]
		state:       "is"
		evidence: [
			{test: "internal/transport.TestCheckAlgorithms"},
			{test: "internal/transport.TestCheckAlgorithms_NarrowedPolicy"},
			{test: "internal/transport.TestDialResolved_RefusesUnadmittedSuite"},
			{test: "internal/container.TestEngineRefusesUnadmittedSuite"},
			{test: "internal/mediator.TestServe_RefusesUnadmittedSuite"},
			{test: "internal/mediator.TestServe_RefusesUnadmittedGroup"},
			{test: "internal/registry.TestSystemTransports"},
			{test: "cmd/strike.TestCmdRunNarrowsItsConnections"},
		]
	}
	"C-008": {
		statement:  "No enum of the policy admits an algorithm that x/crypto or crypto/tls marks insecure, a SHA-1-based signature, MAC or key exchange, DSA, or a TLS suite with CBC or without forward secrecy."
		sources:    ["ADR-062 D3"]
		principles: ["Restricted by default, relaxed only with reason"]
		adrs:       ["ADR-062"]
		proof:      {provable: false, reason: "a property of the contract at each commit, decided by a test on every run"}
		state:      "is"
		evidence: [
			{test: "internal/endpoint.TestSSHOrder"},
			{test: "internal/endpoint.TestTLSCipherSuiteOrder"},
		]
	}
	"C-009": {
		statement:  "A lane in which an SSH peer has no admitted host key algorithm for its declared keys is rejected when the lane is parsed."
		sources:    ["ADR-062 D6"]
		principles: ["Enforcement is structural, not discretionary", "Peers are declared"]
		adrs:       ["ADR-062", "ADR-038"]
		proof:      {provable: false, reason: "a property of each lane, decided by the parse on every run"}
		state:      "is"
		evidence:   [{test: "internal/lane.TestValidateLane_HostKeyAlgorithm"}]
	}
	"C-010": {
		statement:  "Without a lane declaration, every list puts tier 1 before tier 2 before tier 3."
		sources:    ["ADR-062 D1", "ADR-062 D2", "ADR-062 D8"]
		principles: ["Restricted by default, relaxed only with reason", "Meaning is single-sourced"]
		adrs:       ["ADR-062"]
		proof:      {provable: false, reason: "a property of the contract at each commit, decided by a test on every run"}
		state:      "is"
		evidence: [
			{test: "internal/endpoint.TestSSHOrder"},
			{test: "internal/endpoint.TestTLSCipherSuiteOrder"},
			{test: "internal/endpoint.TestTLSGroupOrder"},
			{test: "internal/endpoint.TestFullAlgorithmPolicy"},
		]
	}
}
