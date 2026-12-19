// The claims ledger: every statement strike makes about itself that can be
// judged true or false, with the records that define it and either the
// evidence that proves or safeguards it or the roadmap items that establish
// it (ADR-061 D4). The ledger is governance data: it is neither embedded at
// runtime, nor generated into Go types, nor exported (ADR-061 D5). The
// contract lint checks it as it checks every contract package. The
// documentation lint checks that every name an entry gives exists, that each
// claim carries its markers where it is sourced and evidenced, and that each
// claim is in a state its evidence and roadmap items allow. This file holds
// the schema; the entries stand in ledger.cue, so a change of the schema
// shows apart from a new entry.

package claims

import "struct"

// #ClaimID is the id of a claim. An id is assigned once and never reused: a
// removed claim keeps its id in retired.
#ClaimID: =~"^C-[0-9]{3}$"

// #RecordID names a decision record.
#RecordID: =~"^ADR-[0-9]{3}$"

// #ItemID names a roadmap item.
#ItemID: =~"^item-[0-9]{4}$"

// #DocSource is a sentence of a documentation file: the path of the file from
// the root of the tree, and the slug of the heading above the sentence, as in
// SECURITY.md#threat-model.
#DocSource: =~"^[A-Za-z0-9_./-]+\\.md#[a-z0-9_-]+$"

// #DecisionSource is a decision of a record, as in ADR-061 D4.
#DecisionSource: =~"^ADR-[0-9]{3} D[1-9][0-9]*$"

// #Source is where strike makes a claim.
#Source: #DocSource | #DecisionSource

// #PendingStatus is the status of a proof that is not done.
#PendingStatus: "open" | "planned"

// #NotProvable is a claim no proof can establish, with the reason.
#NotProvable: {
	provable!: false
	reason!:   string & !=""
}

// #ProofPending is a provable claim whose proof is open or planned.
#ProofPending: {
	provable!: true
	approach!: string & !=""
	status!:   #PendingStatus
}

// #ProofDone is a provable claim whose proof is done, with the path of the
// proof artifact from the root of the tree.
#ProofDone: {
	provable!: true
	approach!: string & !=""
	status!:   "done"
	artifact!: string & !=""
}

// #Proof states whether a proof can establish a claim. provable and status
// are discriminators: every arm writes provable, and every provable arm
// writes status (ADR-049 rule 7).
#Proof: #NotProvable | #ProofPending | #ProofDone

// #FuncRef names a Go function without a receiver as <dir>.<Name>: the
// directory of its package from the root of the module, and the name of the
// function. go test ./<dir> -run '^<Name>$' runs a test so named; a gate check
// states in its reproduction how its result is reproduced.
#FuncRef: =~"^[a-z0-9_/-]+\\.[A-Za-z_][A-Za-z0-9_]*$"

// #TestEvidence is a test that proves or safeguards a claim.
#TestEvidence: {
	test!: #FuncRef
}

// #CheckEvidence is a gate check that safeguards a claim, with how anyone
// reproduces its result: a mechanism or an algorithm is enough.
#CheckEvidence: {
	check!:        #FuncRef
	reproduction!: string & !=""
}

// #Evidence is a test or a gate check. The function it names carries the
// marker claim: C-NNN in its doc comment.
#Evidence: #TestEvidence | #CheckEvidence

// #Common holds the fields every claim carries. sources names where strike
// makes the claim; principles names the principles it serves, as the ADR
// index names them; the first record of adrs defines the claim; assumptions
// are the conditions it depends on, and scope the configurations it holds
// in, each absent when there are none.
#Common: {
	statement!:   string & !=""
	sources!:     [#Source, ...#Source]
	principles!:  [string & !="", ...string & !=""]
	adrs!:        [#RecordID, ...#RecordID]
	proof!:       #Proof
	assumptions?: [string & !="", ...string & !=""]
	scope?:       string & !=""
}

// #ActualClaim is a claim in the actual state: evidence proves or safeguards
// it, and every item it names is done.
#ActualClaim: {
	#Common...
	state!:    "is"
	evidence!: [#Evidence, ...#Evidence]
	roadmap?:  [#ItemID, ...#ItemID]
}

// #TargetClaim is a claim in the target state: it carries no evidence and
// names the items that establish the actual state, at least one of them
// open.
#TargetClaim: {
	#Common...
	state!:   "should"
	roadmap!: [#ItemID, ...#ItemID]
}

// #Claim is a claim in the actual or the target state. state is a
// discriminator, written in both arms (ADR-049 rule 7).
#Claim: #ActualClaim | #TargetClaim

// #Ledger is the ledger: the claims, keyed by the id of each claim, and the
// ids of removed claims, so that no id is reused. Each field is absent while
// it would be empty.
#Ledger: {
	claims?: {
		[#ClaimID]: #Claim
	} & struct.MinFields(1)
	retired?: [#ClaimID, ...#ClaimID]
}

// ledger holds the entries. It is absent while the ledger holds neither a
// claim nor a retired id.
ledger?: #Ledger
