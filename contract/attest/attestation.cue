// strike deploy attestation schema
//
// This schema defines the output format of every deploy step.
// The attestation is the signed record that carries the supply chain
// trust chain -- it must be formally specified, not just implicitly
// defined by Go struct tags.
//
// The artifact record (record.#Artifact) and its SBOM record live in the record
// package; this file references them across packages.
//
// Validation flow:
//   deploy.Execute() -> Attestation struct -> JSON -> CUE validate
//
// This mirrors lane.cue (input validation) but covers
// the output side. Together they provide a complete CUE-defined
// contract for strike's data model.
//
// Cross-implementation note: this schema, exported as JSON Schema
// via `cue export --out jsonschema`, is the specification contract
// for any secondary implementation (Rust verifier, policy engine,
// external audit tool).

package attest

import (
	"struct"

	"github.com/istr/strike/contract/endpoint"
	"github.com/istr/strike/contract/primitive"
	"github.com/istr/strike/contract/record"
	provenancepkg "github.com/istr/strike/contract/provenance"
)

// ---------------------------------------------------------------------------
// Top-level attestation
// ---------------------------------------------------------------------------

// #Attestation is the deploy attestation envelope. The three top-level
// sections classify every recorded field by the trust the consumer must
// supply to rely on it:
//
//   sealed           - sound to any verifier without engine trust. CP makes
//                      the claim true by its own action (signing, observing
//                      against declared anchors, lane-anchoring) and binds
//                      the consumer through a signed digest the consumer
//                      itself dereferences.
//   engineDependent  - sound only to a verifier who trusts the engine.
//                      Engine-action claims (step run, egress confinement,
//                      connection routing), recorded from the engine's
//                      capsule-observed attribution.
//   informational    - recorded for audit and IoC purposes; the attestation
//                      puts forward no trust claim. Includes container-
//                      asserted content (containers are untrusted by threat
//                      model regardless of engine trust) and engine self-
//                      reports that do not participate in the source-to-
//                      deploy chain.
//
// See docs/ATTESTATION-SOUNDNESS-AND-THE-TRUST-BOUNDARY.md and
// ADR-037 for the trust-layer theory.
#Attestation: {
	sealed:           #Sealed
	engineDependent?: #EngineDependent @go(EngineDependent,optional=nillable)
	informational?:   #Informational   @go(Informational,optional=nillable)
}

// Sealed -- CP-bound claims, sound under both trust(E) and ~trust(E).
#Sealed: {
	// laneId is the stable identifier from the lane definition.
	laneId: primitive.#Identifier @go(LaneID)

	// laneDigest is the raw sha256 over the lane definition file bytes,
	// computed by CP at parse time (hash and parse read the same bytes).
	laneDigest: primitive.#Digest

	// artifacts maps artifact names to their signed provenance records. Each
	// digest is the content identity the control plane produced and verified
	// the engine export against; it is a local identity, not a registry
	// address. The consumer-dereferenceable identity (C3 sealed boundary) is
	// the pushed record below.
	artifacts?: {
		[ID=primitive.#Identifier]: record.#Artifact
	} & struct.MinFields(1) @go(Artifacts,type=map[primitive.Identifier]record.Artifact)

	// pushed is the artifact as the registry serves it: the manifest digest
	// remote.Write produced, under the declared target authority and
	// repository. A consumer dereferences by this digest and checks
	// hash(received) against it, which is the C3 sealed boundary. Present for a
	// registry deploy only, and singular by construction: exactly one artifact
	// is pushed (ADR-051 D4/D6/D9).
	pushed?: #PushedArtifact @go(Pushed,optional=nillable)

	// resolver records the DoT resolver's observed TLS identity, matched
	// against the declared anchor at the pre-flight handshake.
	resolver: #ResolverRecord

	// peers maps step name to the network peer declarations attached to
	// that step. Declared, lane-anchored.
	peers?: {
		[ID=primitive.#Identifier]: [endpoint.#Endpoint, ...endpoint.#Endpoint]
	} & struct.MinFields(1) @go(Peers,type=map[primitive.Identifier][]endpoint.Endpoint)

	// engine carries the CP-observed connection facts about the engine.
	// The engine's self-reports (version, rootless) live in
	// informational.engineMetadata.
	engine?: endpoint.#Engine

	// observedPeers records, per peer endpoint ("host:port", the port always
	// written), what the control plane observed on its connections to the
	// peer and validated against the declared anchor, the union over all
	// steps. A key/cert mismatch aborts the run
	// before any entry is written, so every entry here is a validated identity
	// (Layer V). No step attribution: which step reached a peer is an
	// engine-asserted fact and lives in engineDependent.peerAttribution.
	observedPeers?: {
		[Endpoint=endpoint.#Authority]: #ObservedPeer
	} & struct.MinFields(1) @go(ObservedPeers,type=map[endpoint.Authority]ObservedPeer)
}

// ---------------------------------------------------------------------------
// Published artifact identity (sealed.pushed)
// ---------------------------------------------------------------------------

// #PushedArtifact addresses the artifact in the registry the control plane
// wrote it to. The three parts are kept apart rather than joined into one
// reference string so each carries its own grammar: the authority is the
// declared target, the repository is the distribution-spec name, and the
// digest is the manifest digest the push produced.
#PushedArtifact: {
	// registry is the authority of the declared target, as the lane names
	// it. The push connections are observed in sealed.observedPeers under the
	// authority they dialed, with its port written.
	registry: endpoint.#Authority

	// repository is the distribution-spec repository name the payload was
	// written under.
	repository: primitive.#OCIName

	// digest is the manifest digest the registry serves the artifact under.
	digest: primitive.#Digest
}

// ---------------------------------------------------------------------------
// Observed peer identity (sealed.observedPeers)
// ---------------------------------------------------------------------------

// #ObservedIdentity is the validated channel identity union, discriminated by
// type; its Go form is the hand-written deploy.ObservedIdentity interface.
#ObservedIdentity: (#ObservedSSH | #ObservedTLS) @go(-)

// ObservedPeer is one peer endpoint the control plane connected to and
// validated against the declared anchor. Layer V: the control plane dials per
// the lane spec and verifies the presented identity itself; the engine is not
// in this path.
//
// Each list is a set: no element appears twice, and the elements are in the
// ascending byte order of their canonical JSON forms (RFC 8785). Every set
// the attestation and its statements carry is written in this order.
#ObservedPeer: {
	// resolved lists the addresses the lane's DoT resolver returned for this
	// peer's host, the union over all connections. The resolver's own
	// identity is anchored in sealed.resolver.
	resolved: [primitive.#IP, ...primitive.#IP]

	// dialed lists the addresses the control plane connected to, the union
	// over all connections.
	dialed: [primitive.#IP, ...primitive.#IP]

	// identity lists the validated channel identities, each discriminated by
	// type, the union over all connections.
	identity: [#ObservedIdentity, ...#ObservedIdentity]
}

// ObservedSSH is a validated SSH host identity. hostKeyFingerprint is the
// SHA-256 of the key the server presented that matched the declared known_hosts
// anchor; hostKeyAlgo is that key's algorithm.
#ObservedSSH: {
	type!:              "ssh" @go(Type,type=endpoint.CarriageType)
	hostKeyFingerprint: primitive.#Digest
	hostKeyAlgo:        endpoint.#HostKeyType
}

// ObservedTLS is a validated HTTPS server identity. serverCertFingerprint is
// the SHA-256 of the leaf certificate that matched the declared anchor.
#ObservedTLS: {
	endpoint.#ObservedTLSServer
	type!: "https" @go(Type,type=endpoint.CarriageType)
}

// EngineDependent -- claims sound only under trust(E). Engine-asserted: the
// binding of a network action to a step rests on the engine routing the right
// container's traffic; there is no control-plane-independent basis for it
// (ADR-037 D2, front-step-demux spike).
//
// These records are the *mediated* set: connections strike observed because
// they traversed its mediation. The set is never exhaustive, and exhaustiveness
// is not a claim a mediator can make -- a mediator certifies what passed through
// it, never that nothing else did; the complement is, by construction,
// unobservable. Engine trust does not lift this: "the container had no other
// egress path" is a separate engine proposition (confinement), not a scope of
// these records -- folding it in would be a category error. Hence there is, and
// can be, no completeness flag.
//
// peerAttribution is recorded per step from capsule-observed routing (Layer E);
// steps with no mediated connections, such as registry deploys, contribute none.
#EngineDependent: {
	// peerAttribution maps each step to the peer endpoints its mediated
	// connections reached ("host:port" keys into sealed.observedPeers).
	// Engine-asserted (Layer E). Each list is a set in the order
	// #ObservedPeer states.
	peerAttribution: {
		[ID=primitive.#Identifier]: [endpoint.#Authority, ...endpoint.#Authority]
	} & struct.MinFields(1) @go(PeerAttribution,type=map[primitive.Identifier][]endpoint.Authority)
}

// Informational -- recorded for audit and IoC purposes; no trust claim.
//
// Container-asserted content lives here because containers are untrusted
// by threat-model definition (orthogonal to trust(E)). Engine self-
// reports about itself live here because they do not participate in the
// source-to-deploy chain.
#Informational: {
	// timestamp is CP's wall-clock at deploy start. Not security-relevant
	// per SECURITY.md: the RFC3161 TSA token is the trusted time (ADR-040).
	timestamp?: primitive.#Timestamp

	// engineMetadata carries the engine's self-reports about itself.
	engineMetadata?: #EngineMetadata & struct.MinFields(1) @go(EngineMetadata,type=*EngineMetadata)

	// preStateDigest is CP's canonical SHA-256 digest of pre-deploy
	// state captures. The bytes were produced by the (untrusted) capture
	// container and relayed by the engine; CP's hash transports them,
	// it does not lift them out of the container-asserted class.
	preStateDigest: primitive.#Digest

	// postStateDigest -- symmetric to preStateDigest.
	postStateDigest: primitive.#Digest

	// provenance collects validated provenance records from transitive
	// predecessor steps. Each record is container-written at step exit
	// and engine-relayed; recorded for audit and IoC cross-check against
	// future capsule-observed peer/command records.
	provenance?: [provenancepkg.#Record, ...provenancepkg.#Record]
}

// ---------------------------------------------------------------------------
// Engine identity
// ---------------------------------------------------------------------------

// EngineMetadata -- engine self-reports about itself. Lives under
// informational.engineMetadata. These claims are the engine's word
// about its own properties; they do not participate in the source-to-
// deploy chain and are recorded only for audit context.
#EngineMetadata: {
	// rootless indicates whether the engine runs in rootless mode
	// (engine self-report).
	rootless?: bool @go(Rootless,optional=nillable)

	// version is the engine's self-reported version string
	// (engine self-report).
	version?: string & !=""
}

// ---------------------------------------------------------------------------
// Resolver identity
// ---------------------------------------------------------------------------

#ResolverRecord: {
	endpoint.#ObservedTLSServer

	// host is the resolver's authentication domain name and port, packed as
	// "adn:port". It is the identity the handshake verified, never the address
	// the connection was routed to.
	host: endpoint.#Authority

	// dialedIP is the bare IP literal the pre-flight probe connected to. It is
	// a routing fact, not an identity: anycast and NAT mean it names a route
	// rather than a host, and the identity anchor is serverCertFingerprint.
	// Every declared peer's routing target is recorded (see
	// #ObservedPeer.dialed); this is the resolver's.
	dialedIP: primitive.#IP

	// tlsVersion is the negotiated TLS version, human-readable.
	tlsVersion: string & !="" @go(TLSVersion)

	// cipherSuite is the negotiated cipher suite, human-readable.
	cipherSuite: string & !=""
}
