// Package deploy implements the deploy step type with mandatory state attestation.
//
// Every deploy produces a signed record of: what was running before,
// what changed, and what is running after. The attestation record
// IS the deploy output -- there is no deploy without state capture.
package deploy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"slices"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/container"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/lane"
	"github.com/istr/strike/internal/mediator"
	"github.com/istr/strike/internal/output"
	"github.com/istr/strike/internal/primitive"
	"github.com/istr/strike/internal/provenance"
	"github.com/istr/strike/internal/record"
	"github.com/istr/strike/internal/registry"
	"github.com/istr/strike/internal/transport"
)

// ---------------------------------------------------------------------------
// Observed peer identity (Sealed.ObservedPeers)
//
// Attestation, Sealed, EngineDependent, Informational, EngineMetadata,
// ResolverRecord, ObservedPeer, ObservedSSH, and ObservedTLS are generated
// from contract/attest into attest.gen.go. The identity union's interface and
// dispatching UnmarshalJSON stay hand-written here: gengotypes emits the
// concrete arms (ObservedSSH, ObservedTLS) but not Go interface/sum-type
// machinery for a disjunction.
//
// The identity union mirrors endpoint.Endpoint: an interface with a type
// discriminator, concrete branch structs, and a dispatching UnmarshalJSON on
// the container.

// ObservedIdentity is the validated channel identity of an observed peer,
// discriminated by IdentityType ("ssh" | "https"). Sealed layer.
type ObservedIdentity interface {
	// IdentityType returns the discriminator ("ssh", "https").
	IdentityType() endpoint.CarriageType
}

// IdentityType implements ObservedIdentity.
func (o ObservedSSH) IdentityType() endpoint.CarriageType { return o.Type }

// IdentityType implements ObservedIdentity.
func (o ObservedTLS) IdentityType() endpoint.CarriageType { return o.Type }

// UnmarshalJSON decodes an ObservedPeer, dispatching each entry of the identity
// list on its "type" discriminator. Mirrors UnmarshalEndpoint; the dispatch is
// kept inline because it has a single caller.
func (p *ObservedPeer) UnmarshalJSON(data []byte) error {
	var aux struct {
		Resolved []primitive.IP    `json:"resolved"`
		Dialed   []primitive.IP    `json:"dialed"`
		Identity []json.RawMessage `json:"identity"`
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if len(aux.Identity) == 0 {
		return fmt.Errorf("observed peer missing identity")
	}
	ids := make([]ObservedIdentity, len(aux.Identity))
	for i, raw := range aux.Identity {
		var probe struct {
			Type endpoint.CarriageType `json:"type"`
		}
		if err := json.Unmarshal(raw, &probe); err != nil {
			return fmt.Errorf("observed identity[%d]: %w", i, err)
		}
		switch probe.Type {
		case endpoint.CarriageTypeSsh:
			var id ObservedSSH
			if err := json.Unmarshal(raw, &id); err != nil {
				return fmt.Errorf("decode ssh identity[%d]: %w", i, err)
			}
			ids[i] = id
		case endpoint.CarriageTypeHttps:
			var id ObservedTLS
			if err := json.Unmarshal(raw, &id); err != nil {
				return fmt.Errorf("decode https identity[%d]: %w", i, err)
			}
			ids[i] = id
		case "":
			return fmt.Errorf("observed identity[%d] missing type discriminator", i)
		default:
			return fmt.Errorf("unknown observed identity type %q", probe.Type)
		}
	}
	p.Resolved, p.Dialed, p.Identity = aux.Resolved, aux.Dialed, ids
	return nil
}

// ResolverProbe binds the declared DoT resolver endpoint to the connection
// identity observed when the pre-flight probe dialed and verified it. The two
// are paired at the attestation producer's boundary so the declared->dialed->
// observed trust match is expressed in the internal API contract, not only
// enforced imperatively at probe time. The declared anchor is
// sealed via laneDigest, not duplicated into the sealed record; this pairing is
// the producer-side linkage and the sealed ResolverRecord carries the observed
// identity only.
type ResolverProbe struct {
	Declared endpoint.DoT
	Observed transport.ConnectionIdentity
}

// HardenedRunOpts returns a RunOpts with the standard security profile.
// Callers override specific fields (Image, Cmd, Network, Mounts) as needed.
func HardenedRunOpts() container.RunOpts {
	return container.DefaultSecureOpts()
}

// startUnitCapsule constructs and starts a capsule for one deploy
// container unit. Returns the capsule
// (always non-nil on success) for the caller to Stop. Mirrors the
// run-path dispatch: every container unit runs under pasta with a
// per-unit allowlist (empty for peer-less units).
func (d *Deployer) startUnitCapsule(ctx context.Context, name string, peers []endpoint.Endpoint) (*capsule.NetworkCapsule, error) {
	var trusts []mediator.PeerTrust
	for _, p := range peers {
		if hp, ok := p.(endpoint.TLS); ok {
			trusts = append(trusts, mediator.PeerTrust{Address: hp.Address, Trust: hp.Trust})
		}
	}
	var targets []capsule.SSHTarget
	for _, p := range peers {
		if sp, ok := p.(endpoint.SSH); ok {
			keys := make([]string, len(sp.KnownHosts))
			for j, e := range sp.KnownHosts {
				keys[j] = e.KnownHostsLine()
			}
			targets = append(targets, sshTarget(sp, keys))
		}
	}
	caps, err := capsule.New(name, trusts, targets, 0, "", d.CA, d.Dialer)
	if err != nil {
		return nil, fmt.Errorf("deploy %q: construct capsule: %w", name, err)
	}
	if err := caps.Start(ctx); err != nil {
		return nil, fmt.Errorf("deploy %q: start capsule: %w", name, err)
	}
	return caps, nil
}

func sshTarget(sp endpoint.SSH, keys []string) capsule.SSHTarget {
	t := capsule.SSHTarget{Host: sp.Address.Host, HostKeys: keys}
	if p := sp.Address.Port; p != nil && *p >= 0 && *p <= 65535 {
		t.Port = uint16(*p)
	}
	return t
}

// applyCapsule sets the pasta network options and appends the CA
// trust volume onto opts for a capsule-mediated deploy container.
func (d *Deployer) applyCapsule(opts *container.RunOpts, caps *capsule.NetworkCapsule) {
	opts.Network = "pasta"
	opts.PastaArgs = caps.PastaArgs()
	opts.DNSServers = []string{caps.ResolverAddr().Addr().String()}
	opts.TrustVolumes = append(opts.TrustVolumes, container.VolumeMount{
		Name: d.CAVolume,
		Dest: "/etc/ssl/certs",
	})
}

// captureKey is the unit name of a state-capture container.
func captureKey(stepID, captureID primitive.Identifier) string {
	return "capture:" + string(stepID) + ":" + string(captureID)
}

// Deployer executes deploy steps and produces attestations.
type Deployer struct {
	OIDC            lane.OIDCConfig // lane-declared signing identity (ADR-040 D5); carried into the sealed provenance externalParameters
	Engine          container.Engine
	DAG             *lane.DAG
	Lane            *lane.Lane // full lane, for region output-declaration lookup (ADR-051 D9)
	EngineID        *container.EngineIdentity
	CA              *transport.EphemeralCA
	Dialer          *transport.Dialer
	Reads           registry.Transports                                                                         // where a capture image and a base SBOM are read from (ADR-029 amendment 2026-11-06)
	RegistryTokens  map[string]lane.SecretString                                                                // registry token per deploy target authority, read at run start (ADR-058 amendment 2026-11-08)
	BuilderToken    lane.SecretString                                                                           // the builder's identity token, read and checked before the first step (ADR-058 D4)
	ArtifactRefs    map[primitive.Identifier]lane.ArtifactRef                                                   // deploy artifacts map: name -> image arm or region (ADR-051 D9)
	produceBundles  func(ctx context.Context, eps lane.KeylessEndpoints, statements [][]byte) ([][]byte, error) // test seam; nil selects the real keyless chain
	wait            func(ctx context.Context, d clock.Duration) error                                           // test seam; nil selects clock.Wait, the wait between the reads of the read-after-write
	SourceDate      clock.Time                                                                                  // the SBOM timestamp: the source date strike parsed when it started (ADR-015, ADR-059 D7)
	Keyless         lane.Keyless                                                                                // lane-declared keyless config (ADR-040 D2, ADR-041); .Endpoints dials Fulcio, Rekor v2, TSA; .TrustRoot/.TrustRootRef carry the verify anchor
	LaneID          primitive.Identifier
	LaneDigest      primitive.Digest     // prefixed "sha256:<hex>" over the lane file bytes; sealed as laneDigest
	StepID          primitive.Identifier // deploy step name; method-container port key and capture-key prefix
	CAVolume        string               // lane-wide CA volume name; mounted r/o at /etc/ssl/certs
	BaseSBOMSigners []lane.SBOMSigner    // ADR-040 2c: declared base-SBOM signers; lane build requires a Keyless trust root when non-empty
	ownRecords      []capsule.Records    // method + capture container records, accumulated during Execute
	Resolver        ResolverProbe        // declared resolver endpoint + the identity the pre-flight probe observed and verified
}

// collectObservedPeers builds the sealed-layer observedPeers map and the
// engine-dependent peerAttribution map for one deploy step's sub-tree, and
// folds the deploy step's state-capture declared peers into declaredPeers under
// the deploy step name (ADR-039 D4). declaredPeers is the CollectPeers result
// for this deploy step; a deploy step declares no peers of its own, so before
// the fold it holds the declarations of the predecessors only.
//
// observedPeers is keyed per "host:port" with no step attribution (sealed
// layer): each peer holds, over every connection, the addresses it resolved
// and dialed and the identities that validated against its anchor (ADR-028,
// amendment 2026-12-13). peerAttribution records, per step, the endpoints
// that step's mediated connections reached (engine-dependent layer). Both
// hold what the records hold, in the order they arrived; orderSets makes
// each list a set. Only DecisionAllowed records are ingested; deploy units
// are HTTPS-only, so their own records yield ObservedTLS.
func (d *Deployer) collectObservedPeers(
	step *lane.Step,
	declaredPeers map[primitive.Identifier][]endpoint.Endpoint,
	state *lane.Runtime,
) (map[endpoint.Authority]ObservedPeer, map[primitive.Identifier][]endpoint.Authority) {
	observed := map[endpoint.Authority]ObservedPeer{}
	attribution := map[primitive.Identifier][]endpoint.Authority{}

	// Predecessors: the declared-peer steps of the sub-tree. Only steps with
	// declared peers can have connections; the deploy step declares none, and
	// the records of its own units live in ownRecords (folded below).
	for stepID := range declaredPeers {
		if recs, ok := state.Network(stepID); ok {
			ingestRecords(stepID, recs, observed, attribution)
		}
	}

	// Deploy step's own units (method + captures): fold under the deploy step
	// name (a1). Also fold the capture declared peers into declaredPeers.
	for _, recs := range d.ownRecords {
		ingestRecords(step.ID, recs, observed, attribution)
	}
	for _, sc := range step.Deploy.Captures() {
		if len(sc.Peers) > 0 {
			declaredPeers[step.ID] = append(declaredPeers[step.ID], sc.Peers...)
		}
	}

	return observed, attribution
}

// ingestRecords adds the allowed TLS and SSH connections from recs into
// observed and attribution under stepKey.
func ingestRecords(stepKey primitive.Identifier, recs capsule.Records, observed map[endpoint.Authority]ObservedPeer, attribution map[primitive.Identifier][]endpoint.Authority) {
	for _, c := range recs.Connections {
		if c.Decision != mediator.DecisionAllowed || c.Upstream == nil {
			continue
		}
		key := c.Upstream.PeerAddress.Authority()
		id := ObservedTLS{Type: "https", ServerCertFingerprint: c.Upstream.LeafFingerprint}
		addObservedPeer(key, c.Resolved, c.Upstream.DialedAddr.Addr(), id, observed)
		attribution[stepKey] = append(attribution[stepKey], key)
	}
	for _, s := range recs.SSH {
		if s.Decision != mediator.DecisionAllowed {
			continue
		}
		sshPort := primitive.Port(s.Port)
		key := endpoint.Address{Host: primitive.Host(s.Host), Port: &sshPort}.Authority()
		id := ObservedSSH{Type: "ssh", HostKeyFingerprint: s.HostKeyFingerprint, HostKeyAlgo: endpoint.HostKeyType(s.HostKeyAlgo)}
		addObservedPeer(key, s.Resolved, s.Dialed, id, observed)
		attribution[stepKey] = append(attribution[stepKey], key)
	}
}

// addObservedPeer adds a peer observation to observed: the resolved
// addresses, the dialed address and the validated identity join what the
// peer already holds.
func addObservedPeer(key endpoint.Authority, resolved []netip.Addr, dialed netip.Addr, id ObservedIdentity, observed map[endpoint.Authority]ObservedPeer) {
	peer := observed[key]
	for _, a := range resolved {
		peer.Resolved = append(peer.Resolved, primitive.IPFromAddr(a))
	}
	peer.Dialed = append(peer.Dialed, primitive.IPFromAddr(dialed))
	peer.Identity = append(peer.Identity, id)
	observed[key] = peer
}

// orderSets writes every list of the observed peers and of the peer
// attribution as a set in the one order canonicalSet states, so the fold
// does not depend on the order in which the records arrived (ADR-052,
// amendment 2026-12-13).
func orderSets(observed map[endpoint.Authority]ObservedPeer, attribution map[primitive.Identifier][]endpoint.Authority) error {
	for key, peer := range observed {
		var err error
		if peer.Resolved, err = canonicalSet(peer.Resolved); err != nil {
			return fmt.Errorf("observed peer %s: resolved: %w", key, err)
		}
		if peer.Dialed, err = canonicalSet(peer.Dialed); err != nil {
			return fmt.Errorf("observed peer %s: dialed: %w", key, err)
		}
		if peer.Identity, err = canonicalSet(peer.Identity); err != nil {
			return fmt.Errorf("observed peer %s: identity: %w", key, err)
		}
		observed[key] = peer
	}
	for stepID, keys := range attribution {
		ordered, err := canonicalSet(keys)
		if err != nil {
			return fmt.Errorf("peer attribution of %s: %w", stepID, err)
		}
		attribution[stepID] = ordered
	}
	return nil
}

// foldPush folds the push of a registry deploy into the attestation: every
// validated push connection enters observed under the authority it dialed,
// its port explicit, with the identity verified on it, the address it
// connected to and the DoT answers for the target, and the SBOM digests of
// each artifact join its record. It returns the pushed record, the
// registry-dereferenceable identity of the artifact; the artifact records
// carry the produced identity the export was checked against. Both are
// sealed, and their divergence is the attested record of the engine's
// export re-encoding (ADR-051 D4/D6, ADR-046).
func foldPush(push *attachTarget, observed map[endpoint.Authority]ObservedPeer, artifacts map[primitive.Identifier]record.Artifact) (*PushedArtifact, error) {
	for _, c := range push.conns {
		addObservedPeer(push.peer, c.resolved, c.dialed, c.id, observed)
	}
	for name, set := range push.sboms {
		art, ok := artifacts[name]
		if !ok {
			return nil, fmt.Errorf("sbom set for unknown artifact %q", name)
		}
		s := set
		art.SBOM = &s
		artifacts[name] = art
	}
	return &PushedArtifact{
		Registry:   push.authority,
		Repository: push.repository,
		Digest:     primitive.Digest(push.subject.Digest.String()),
	}, nil
}

// buildAttestation constructs the attestation struct for step 6 of Execute,
// including observed-peer collection and peer-attribution wiring. Every list
// of the observed peers and of the peer attribution is a set in one order
// (orderSets), and an optional map or list that would be empty is nil.
func (d *Deployer) buildAttestation(
	step *lane.Step, state *lane.Runtime, push *attachTarget,
	artifactDigests map[primitive.Identifier]record.Artifact,
	provenance []provenance.Record,
	started clock.Time, preDigest, postDigest primitive.Digest,
) (*Attestation, error) {
	engineConn, engineMeta := d.engineRecords()
	declaredPeers := d.DAG.CollectPeers(step.ID)
	observedPeers, peerAttribution := d.collectObservedPeers(step, declaredPeers, state)
	var pushed *PushedArtifact
	if push != nil {
		var err error
		if pushed, err = foldPush(push, observedPeers, artifactDigests); err != nil {
			return nil, err
		}
	}
	if err := orderSets(observedPeers, peerAttribution); err != nil {
		return nil, err
	}
	// The engine-dependent layer is absent when no connection was attributed
	// to a step, as for a registry deploy, whose push is no mediated
	// connection.
	var engineDependent *EngineDependent
	if len(peerAttribution) > 0 {
		engineDependent = &EngineDependent{PeerAttribution: peerAttribution}
	}
	if len(declaredPeers) == 0 {
		declaredPeers = nil
	}
	if len(observedPeers) == 0 {
		observedPeers = nil
	}
	if len(artifactDigests) == 0 {
		artifactDigests = nil
	}
	if len(provenance) == 0 {
		provenance = nil
	}
	return &Attestation{
		Sealed: Sealed{
			LaneID:        d.LaneID,
			LaneDigest:    d.LaneDigest,
			Artifacts:     artifactDigests,
			Pushed:        pushed,
			Resolver:      d.resolverRecord(),
			Peers:         declaredPeers,
			Engine:        engineConn,
			ObservedPeers: observedPeers,
		},
		EngineDependent: engineDependent,
		Informational: &Informational{
			Timestamp:       primitive.Timestamp(started.Format(clock.RFC3339)),
			EngineMetadata:  engineMeta,
			PreStateDigest:  preDigest,
			PostStateDigest: postDigest,
			Provenance:      provenance,
		},
	}, nil
}

// Execute runs a deploy step: check the reproduction gate, capture
// pre-state, execute the deploy action, capture post-state, and build the
// attestation.
func (d *Deployer) Execute(ctx context.Context, step *lane.Step, state *lane.Runtime) (*Attestation, error) {
	if step.Deploy == nil {
		return nil, fmt.Errorf("step %q: not a deploy step", step.ID)
	}
	spec := *step.Deploy
	started := clock.Wall()

	// 0. Reproduction gate: a registry deploy that names reproducedBy stops
	// here, before anything is captured, pushed or signed, when the two
	// images differ (ADR-009).
	if gateErr := checkReproducedBy(spec.Method, d.ArtifactRefs, state); gateErr != nil {
		return nil, fmt.Errorf("step %q: %w", step.ID, gateErr)
	}

	// 1. Capture pre-state -> canonical digest. A side the recording does not
	// declare captures nothing, and its digest is that of no captures.
	pre, post := spec.CaptureSets()
	preCaptures, err := d.captureState(ctx, pre)
	if err != nil {
		if pre.Required {
			return nil, fmt.Errorf("step %q: pre-state capture failed: %w", step.ID, err)
		}
		log.Printf("WARN   deploy %s: pre-state capture failed: %v", step.ID, err)
	}
	preDigest := StateDigest(preCaptures)

	// 2. Resolve artifact digests.
	artifactDigests, err := resolveArtifactDigests(step.ID, d.ArtifactRefs, state)
	if err != nil {
		return nil, err
	}

	// 3. Collect provenance records from transitive predecessors.
	provenance := state.CollectProvenance(d.DAG, step.ID)

	// 4. Execute deploy action. For registry deploys the returned attach
	// target carries the pushed manifest descriptor; nil otherwise.
	attach, execErr := d.executeMethod(ctx, spec, state)
	if execErr != nil {
		return nil, fmt.Errorf("step %q: deploy action failed: %w", step.ID, execErr)
	}

	// 5. Capture post-state -> canonical digest.
	postCaptures, err := d.captureState(ctx, post)
	if err != nil {
		if post.Required {
			return nil, fmt.Errorf("step %q: post-state capture failed: %w", step.ID, err)
		}
		log.Printf("WARN   deploy %s: post-state capture failed: %v", step.ID, err)
	}
	postDigest := StateDigest(postCaptures)

	// 6. Build attestation.
	att, obsErr := d.buildAttestation(step, state, attach, artifactDigests, provenance, started, preDigest, postDigest)
	if obsErr != nil {
		return nil, fmt.Errorf("step %q: %w", step.ID, obsErr)
	}

	// 7. Validate attestation against CUE schema.
	if err = ValidateAttestation(att); err != nil {
		return nil, fmt.Errorf("step %q: attestation invalid: %w", step.ID, err)
	}

	// 8. Project into the output statements -- the three layer statements
	// and, for a registry deploy, the SBOM statement (ADR-059 D2) -- and
	// produce one keyless sigstore bundle per statement (ADR-040 D2/D3),
	// fail-closed.
	signed, err := d.signStatements(ctx, att, step.ID, attach)
	if err != nil {
		return nil, err
	}

	// 8b. Attach the statement bundles as OCI 1.1 referrers of the
	// pushed manifest digest (ADR-040 D3) and confirm that the registry
	// serves everything the deploy pushed (ADR-051 amendment 2026-11-08),
	// registry deploys only. Fail-closed: a deploy whose transparency
	// artifacts cannot be bound to the artifact, or are not served, fails
	// before the lane state records it.
	if attach != nil {
		if err := d.attachAndConfirm(ctx, attach, signed); err != nil {
			return nil, fmt.Errorf("step %q: %w", step.ID, err)
		}
	}

	// 9. Record in lane state.
	if err := d.recordAttestation(att, step, state, started); err != nil {
		return nil, fmt.Errorf("step %q: %w", step.ID, err)
	}

	return att, nil
}

// attachAndConfirm attaches the statement bundles as referrers of the pushed
// subject -- the three layer statements under their layer annotation, the
// SBOM statement under cosign's predicate-type annotation (ADR-059 D2) --
// then confirms by read-after-write that the registry serves the payload and
// every referrer the deploy attached (ADR-051 amendment 2026-11-08). Nothing
// is rolled back when the confirmation fails: every write is by digest and
// untagged. Errors are scrubbed of the token.
func (d *Deployer) attachAndConfirm(ctx context.Context, attach *attachTarget, signed *SignedStatements) error {
	bundles, err := registry.AttachStatementBundles(ctx, attach.ref, attach.subject, []registry.StatementBundle{
		{Statement: record.TrustLayerSealed, Bundle: signed.Sealed.Bundle},
		{Statement: record.TrustLayerEngineDependent, Bundle: signed.EngineContext.Bundle},
		{Statement: record.TrustLayerInformational, Bundle: signed.Informational.Bundle},
		{PredicateType: registry.PredicateTypeCycloneDX, Bundle: signed.SBOM.Bundle},
	}, remote.WithTransport(attach.client.rt))
	if err != nil {
		return fmt.Errorf("attach statement bundles: %w", scrub(err, attach.client.token))
	}
	wait := d.wait
	if wait == nil {
		wait = clock.Wait
	}
	referrers := slices.Concat(attach.referrers, bundles)
	if confirmErr := registry.ConfirmServed(ctx, attach.client.rt, attach.ref, attach.subject.Digest, referrers, wait); confirmErr != nil {
		return scrub(confirmErr, attach.client.token)
	}
	return nil
}

// signStatements projects the attestation into the output in-toto statements
// -- the three layer statements (ADR-040 D3) and, where attach carries the
// document of the image arm, the SBOM statement over it (ADR-059 D2) -- and
// produces one keyless sigstore bundle per statement (ADR-040 D2): one
// ephemeral key and one Fulcio certificate per deploy, then per statement
// DSSE -> RFC3161 timestamp -> Rekor v2 inclusion -> v0.3 bundle. A deploy
// signs no statement that its own reader would refuse: a statement above
// registry.MaxStatementBytes fails the deploy before the first signature
// (ADR-059 D2). Fail-closed (D-3b-2): a deploy that cannot obtain
// a certificate, a timestamp, or an inclusion proof fails; there is no
// unsigned fallback. The bundle carries the transparency proof, so no Rekor
// entry is mirrored into the collect-model. For registry deploys, the
// returned bundles are then attached as OCI referrers of the pushed manifest
// digest (Execute step 8b). Signed statements never enter the attestation
// record itself (json:"-" territory before the migration, and out of the
// contract/attest schema entirely now): they are ephemeral producer-side
// output, threaded back to the caller directly.
func (d *Deployer) signStatements(ctx context.Context, att *Attestation, stepID primitive.Identifier, attach *attachTarget) (*SignedStatements, error) {
	baseSBOMDeps, err := d.verifyBaseSBOMs(ctx, stepID)
	if err != nil {
		return nil, err
	}
	var image primitive.Identifier
	var document []byte
	if attach != nil {
		image, document = attach.image, attach.document
	}
	statements, err := StatementPayloads(att, d.OIDC, baseSBOMDeps, image, document)
	if err != nil {
		return nil, fmt.Errorf("step %q: %w", stepID, err)
	}
	names := [...]string{"sealed", "engine-context", "informational", "SBOM"}
	// Every statement is bounded before the first signature (ADR-059 D2).
	for i, stmt := range statements {
		if len(stmt) > registry.MaxStatementBytes {
			return nil, fmt.Errorf("step %q: the %s statement has %d bytes, and a deploy signs at most %d: a reader would refuse the bundle of a larger one",
				stepID, names[i], len(stmt), registry.MaxStatementBytes)
		}
	}
	produce := d.produceBundles
	if produce == nil {
		produce = func(ctx context.Context, eps lane.KeylessEndpoints, stmts [][]byte) ([][]byte, error) {
			return ProduceKeylessBundles(ctx, eps, d.Dialer, d.BuilderToken, d.OIDC, stmts)
		}
	}
	bundles, err := produce(ctx, d.Keyless.Endpoints, statements)
	if err != nil {
		return nil, fmt.Errorf("step %q: %w", stepID, err)
	}
	if len(bundles) != len(statements) {
		return nil, fmt.Errorf("step %q: keyless: got %d bundles, want %d", stepID, len(bundles), len(statements))
	}
	signed := &SignedStatements{
		Sealed:        SignedStatement{Bundle: bundles[0]},
		EngineContext: SignedStatement{Bundle: bundles[1]},
		Informational: SignedStatement{Bundle: bundles[2]},
	}
	if len(bundles) == 4 {
		signed.SBOM = SignedStatement{Bundle: bundles[3]}
	}
	return signed, nil
}

// resolveArtifactDigests resolves every deploy artifacts entry to its
// provenance record, per arm (ADR-051 D9): an image arm carries the produced
// manifest digest, a file or directory region its layer's uncompressed-
// content digest (diff_id) -- both control-plane-computed on the produce
// path. SBOM digests are folded in later from the registry push.
func resolveArtifactDigests(stepID primitive.Identifier, refs map[primitive.Identifier]lane.ArtifactRef, state *lane.Runtime) (map[primitive.Identifier]record.Artifact, error) {
	artifacts := make(map[primitive.Identifier]record.Artifact, len(refs))
	for artName, ref := range refs {
		out := primitive.Identifier("")
		if ref.Output != nil {
			out = *ref.Output
		}
		handle, resolveErr := state.Resolve(lane.OutputRef{Step: ref.Step, Output: out})
		if resolveErr != nil {
			return nil, fmt.Errorf("step %q: artifact %q: %w", stepID, artName, resolveErr)
		}
		digest, digestErr := artifactDigest(handle, ref)
		if digestErr != nil {
			return nil, fmt.Errorf("step %q: artifact %q: %w", stepID, artName, digestErr)
		}
		artifacts[artName] = record.Artifact{
			Digest: digest,
		}
	}
	return artifacts, nil
}

// artifactDigest returns the arm-appropriate content identity of a resolved
// artifact handle: the manifest digest for an image arm, the layer diff_id
// for a file or directory region (ADR-051 D9, ADR-046).
func artifactDigest(handle output.Handle, ref lane.ArtifactRef) (primitive.Digest, error) {
	if ref.Output == nil {
		if _, ok := handle.(output.ImageHandle); !ok {
			return "", fmt.Errorf("image-arm artifact resolved to a %s output", handle.HandleKind())
		}
		return output.ManifestDigest(handle)
	}
	fh, ok := handle.(output.FileHandle)
	if !ok {
		return "", fmt.Errorf("region artifact resolved to a %s output", handle.HandleKind())
	}
	return fh.LayerDiffID, nil
}

// recordAttestation marshals and records the attestation in lane state.
func (d *Deployer) recordAttestation(att *Attestation, step *lane.Step, state *lane.Runtime, started clock.Time) error {
	attJSON, err := canonicalJSON(att)
	if err != nil {
		return fmt.Errorf("marshal attestation: %w", err)
	}
	attHex := hex.EncodeToString(sha256Sum(attJSON))

	attDigest := primitive.DigestFromHex(attHex)
	elapsed := clock.Since(started)
	seconds := elapsed.Round(clock.Second) / clock.Second
	state.RecordStep(lane.StepResult{
		ID:        step.ID,
		StepType:  "deploy",
		StartedAt: primitive.Timestamp(started.Format(clock.RFC3339)),
		Duration:  primitive.Duration(fmt.Sprintf("%ds", seconds)),
		Outputs:   map[string]string{"attestation": attDigest.String()},
	})
	return nil
}

// captureState runs the capture commands of one side of the recording and
// returns the raw captures. A side the recording does not declare runs none.
func (d *Deployer) captureState(ctx context.Context, set *lane.CaptureSet) ([]captureSnap, error) {
	if set == nil {
		return nil, nil
	}
	var captures []captureSnap
	for _, sc := range set.Captures {
		snap, err := d.captureOne(ctx, sc)
		if err != nil {
			return captures, fmt.Errorf("capture %q: %w", sc.ID, err)
		}
		captures = append(captures, snap)
	}
	return captures, nil
}

// captureOne runs a state capture command inside a container.
func (d *Deployer) captureOne(ctx context.Context, sc lane.Capture) (captureSnap, error) {
	// The capture image is a lane-declared external image like a step's
	// (ADR-045): materialized by the control plane when the store does not
	// resolve it, before the capsule binds and the container is created.
	if err := (&registry.Client{Engine: d.Engine}).EnsureImage(ctx, sc.Image, d.Reads); err != nil {
		return captureSnap{}, fmt.Errorf("capture %q: %w", sc.ID, err)
	}

	var stdout, stderr bytes.Buffer

	var mounts []container.Mount
	for _, m := range sc.Mounts {
		mounts = append(mounts, container.Mount{
			Source:   m.Source,
			Target:   m.Target.String(),
			ReadOnly: true,
		})
	}

	caps, err := d.startUnitCapsule(ctx, captureKey(d.StepID, sc.ID), sc.Peers)
	if err != nil {
		return captureSnap{}, err
	}
	defer func() {
		d.ownRecords = append(d.ownRecords, caps.Records())
		if stopErr := caps.Stop(); stopErr != nil {
			log.Printf("WARN   capture %s: capsule stop: %v", sc.ID, stopErr)
		}
	}()

	if err = rejectSSHPeers(sc.Peers); err != nil {
		return captureSnap{}, err
	}

	opts := HardenedRunOpts()
	opts.Image = sc.Image
	opts.Cmd = sc.Command
	opts.Mounts = mounts
	opts.Stdout = &stdout
	opts.Stderr = &stderr
	d.applyCapsule(&opts, caps)

	exitCode, err := d.Engine.ContainerRun(ctx, opts)
	if err != nil {
		return captureSnap{}, fmt.Errorf("capture %q: %w", sc.ID, err)
	}
	if exitCode != 0 {
		return captureSnap{}, fmt.Errorf("capture %q: exit code %d: %s",
			sc.ID, exitCode, stderr.String())
	}

	return captureSnap{
		name:   string(sc.ID),
		image:  string(sc.Image),
		output: stdout.Bytes(),
	}, nil
}

// attachTarget identifies where the signed statement bundles are attached
// after signing: the pushed manifest descriptor within the deploy target
// repository (ADR-040 D3), the trust-anchored transport and the declared
// credential every referrer write reuses, the records of the validated push
// connections and the authority they dial for Sealed.ObservedPeers, the name
// and the document of the image arm, from which the SBOM statement is made
// (ADR-059 D2), and the SBOM referrers already pushed, which the
// read-after-write confirms with the statement bundles. Nil for deploy methods
// without a registry push.
type attachTarget struct {
	subject    v1.Descriptor                           // pushed manifest descriptor (the referrer subject)
	client     registryClient                          // trust-anchored transport and declared credential for referrer writes
	sboms      map[primitive.Identifier]record.SBOMSet // per-artifact SBOM document digests (ADR-051 D9)
	ref        string                                  // deploy target repository (authority/name)
	authority  endpoint.Authority                      // declared target authority (Sealed.Pushed)
	peer       endpoint.Authority                      // authority every push connection dials, its port explicit (ObservedPeers key)
	repository primitive.OCIName                       // declared target repository name (Sealed.Pushed)
	image      primitive.Identifier                    // artifacts name of the image arm, whose document is the top-level document (ADR-059 D1)
	document   []byte                                  // canonical document of the image arm, the predicate of the SBOM statement (ADR-059 D2)
	referrers  []v1.Descriptor                         // SBOM referrers already pushed, confirmed with the statement bundles (ADR-051 amendment 2026-11-08)
	conns      []pushConn                              // records of the validated push connections, in arrival order
}

// executeMethod dispatches to the appropriate deploy method. It returns a
// non-nil attach target only for registry deploys.
func (d *Deployer) executeMethod(ctx context.Context, spec lane.DeploySpec, state *lane.Runtime) (*attachTarget, error) {
	switch m := spec.Method.(type) {
	case lane.DeployRegistry:
		return d.executeRegistryDeploy(ctx, m, state)
	default:
		return nil, fmt.Errorf("deploy method %q has no execution path", spec.Method.MethodType())
	}
}

// rejectSSHPeers rejects deploy units that declare SSH peers. Deploy-path SSH
// (scp/sftp/rsync over SSH) is not yet implemented and waits on the ADR-038
// front landing those protocols. There is no setup to do in the meantime:
// no container ssh-agent socket is mounted (ADR-038 D6 -- the front
// terminates SSH and the capsule drives the host agent, so no container
// needs an agent socket).
func rejectSSHPeers(peers []endpoint.Endpoint) error {
	for _, p := range peers {
		if _, ok := p.(endpoint.SSH); ok {
			return fmt.Errorf("deploy SSH peers not yet implemented")
		}
	}
	return nil
}

func sha256Sum(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}

// engineRecords returns the sealed engine connection facts (CP-observed)
// and the informational engine metadata (engine self-reports). The metadata is
// nil when the engine reported no runtime.
func (d *Deployer) engineRecords() (endpoint.Engine, *EngineMetadata) {
	if d.EngineID == nil {
		return nil, nil
	}
	c := d.EngineID.Connection
	var conn endpoint.Engine
	switch c.Type {
	case endpoint.EngineTypeMtls:
		conn = endpoint.EngineMTLS{
			Type:                  c.Type,
			CATrustType:           c.CATrustType,
			ServerCertFingerprint: c.ServerCertFingerprint,
			ServerCertSubject:     c.ServerCertSubject,
			ServerCertIssuer:      c.ServerCertIssuer,
			ClientCertFingerprint: c.ClientCertFingerprint,
			ClientCertSubject:     c.ClientCertSubject,
		}
	case endpoint.EngineTypeTls:
		conn = endpoint.EngineTLS{
			Type:                  c.Type,
			CATrustType:           c.CATrustType,
			ServerCertFingerprint: c.ServerCertFingerprint,
			ServerCertSubject:     c.ServerCertSubject,
			ServerCertIssuer:      c.ServerCertIssuer,
		}
	default: // "unix"
		conn = endpoint.EngineUnix{Type: c.Type}
	}
	if d.EngineID.Runtime == nil {
		return conn, nil
	}
	return conn, &EngineMetadata{Rootless: &d.EngineID.Runtime.Rootless, Version: d.EngineID.Runtime.Version}
}

// resolverRecord builds the ResolverRecord from the resolver identity the
// pre-flight probe observed. The resolver is mandatory: the probe
// is an unconditional run-start gate that aborts on a declared-vs-observed
// trust mismatch before any attestation is written, so a sealed run always
// carries a verified observation. Host is the verified identity and DialedIP
// the address the probe routed to; both come from the same handshake, so
// neither is a declaration copied through. Parallel to engineRecord.
func (d *Deployer) resolverRecord() ResolverRecord {
	id := d.Resolver.Observed
	return ResolverRecord{
		Host:                  id.PeerAddress.Authority(),
		DialedIP:              primitive.IPFromAddr(id.DialedAddr.Addr()),
		ServerCertFingerprint: id.LeafFingerprint,
		TLSVersion:            tls.VersionName(id.TLSVersion),
		CipherSuite:           tls.CipherSuiteName(id.CipherSuite),
	}
}
