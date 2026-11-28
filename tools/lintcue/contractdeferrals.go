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
var emptyDeferrals = map[string][]string{
	"item-0004": {
		`attest #Attestation.engineDependent accepts {}`,
		`attest #EngineContextPredicate.peerAttribution accepts {}`,
		`attest #EngineContextPredicate.peerAttribution.[_] accepts []`,
		`attest #EngineContextStatement.predicate accepts {}`,
		`attest #EngineContextStatement.subject accepts []`,
		`attest #EngineDependent.peerAttribution accepts {}`,
		`attest #EngineDependent.peerAttribution.[_] accepts []`,
		`attest #EngineMetadata.version accepts ""`,
		`attest #Informational.engineMetadata accepts {}`,
		`attest #Informational.provenance accepts []`,
		`attest #InformationalPredicate.engineMetadata accepts {}`,
		`attest #InformationalPredicate.provenance accepts []`,
		`attest #InformationalStatement.subject accepts []`,
		`attest #ObservedPeer.resolved accepts []`,
		`attest #ObservedSSH.hostKeyAlgo accepts ""`,
		`attest #ResolverRecord.cipherSuite accepts ""`,
		`attest #ResolverRecord.host accepts ""`,
		`attest #ResolverRecord.serverCertFingerprint accepts ""`,
		`attest #ResolverRecord.tlsVersion accepts ""`,
		`attest #ResourceDescriptor.digest accepts {}`,
		`attest #ResourceDescriptor.downloadLocation accepts ""`,
		`attest #ResourceDescriptor.mediaType accepts ""`,
		`attest #ResourceDescriptor.name accepts ""`,
		`attest #ResourceDescriptor.uri accepts ""`,
		`attest #SLSABuildDefinition.resolvedDependencies accepts []`,
		`attest #SLSABuildMetadata.invocationId accepts ""`,
		`attest #SLSABuilder.id accepts ""`,
		`attest #SLSAProvenanceStatement.subject accepts []`,
		`attest #SLSARunDetails.byproducts accepts []`,
		`attest #SLSARunDetails.byproducts.[_].digest accepts {}`,
		`attest #SLSARunDetails.byproducts.[_].downloadLocation accepts ""`,
		`attest #SLSARunDetails.byproducts.[_].mediaType accepts ""`,
		`attest #SLSARunDetails.byproducts.[_].uri accepts ""`,
		`attest #SLSARunDetails.metadata accepts {}`,
		`attest #Sealed.artifacts accepts {}`,
		`attest #Sealed.observedPeers accepts {}`,
		`attest #Sealed.peers accepts {}`,
		`attest #Sealed.peers.[_] accepts []`,
		`attest #StrikeExternalParameters.observedPeers accepts {}`,
		`attest #StrikeExternalParameters.peers accepts {}`,
		`attest #StrikeExternalParameters.peers.[_] accepts []`,
		`attest #Subject.digest accepts {}`,
		`attest #Subject.downloadLocation accepts ""`,
		`attest #Subject.mediaType accepts ""`,
		`attest #Subject.name accepts ""`,
		`attest #Subject.uri accepts ""`,
		`attest #TransparencyLogEntry.inclusionProof.checkpoint.envelope accepts ""`,
		`attest #TransparencyLogEntry.inclusionProof.hashes accepts []`,
		`attest #TransparencyLogEntry.kindVersion.kind accepts ""`,
		`attest #TransparencyLogEntry.kindVersion.version accepts ""`,
	},
}
