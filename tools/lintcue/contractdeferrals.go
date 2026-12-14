package main

// emptyExemptions are the two values of type _ that ADR-049 exempts by name
// (amendment of 2026-11-20), each spelled "<dir> <site> accepts <values>":
// content the contract does not own. The list is closed.
var emptyExemptions = []string{
	`attest #CycloneDXDocument.[_] accepts "" null [] {}`,
	`crossval #AttestationVector.inputs.attestation accepts "" null [] {}`,
}

// emptyDeferrals are the sites that do not yet hold ADR-049 rules (6) and (7),
// keyed by the item that owns the change. Each is spelled "<dir> <site> accepts
// <values>", the site and the values as the empty-value finding spells them.
// contract/attest is frozen for the beta line, so each of its sites changes
// only as a ratified freeze event.
var emptyDeferrals = map[string][]string{}
