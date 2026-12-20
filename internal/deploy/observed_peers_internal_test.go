package deploy

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/lane"
	"github.com/istr/strike/internal/mediator"
	"github.com/istr/strike/internal/primitive"
	"github.com/istr/strike/internal/record"
	"github.com/istr/strike/internal/testutil"
	"github.com/istr/strike/internal/transport"
)

// observedPeersLane builds a four-step lane -- a build and a fetch step that
// carry the same peers, a pack step that packs their directory outputs, and a
// deploy step that names the pack step -- and returns the built DAG, its step
// index and a runtime. The deploy method is irrelevant here:
// collectObservedPeers reads recorded connections and declared peers, never
// the method.
func observedPeersLane(t *testing.T, peers []endpoint.Endpoint) (*lane.DAG, map[primitive.Identifier]*lane.Step, *lane.Runtime) {
	t.Helper()
	p := &lane.Lane{
		Name: "test-observed",
		Steps: []lane.Step{
			{
				ID:      "build",
				Image:   primitive.ImageRefPtr("alpine:3.20"),
				Args:    []string{"echo", "ok"},
				Env:     map[string]string{},
				Inputs:  []lane.InputRef{},
				Secrets: []lane.SecretRef{},
				Outputs: []lane.FileOutput{{ID: "tree"}},
				Peers:   peers,
			},
			{
				ID:      "fetch",
				Image:   primitive.ImageRefPtr("alpine:3.20"),
				Args:    []string{"echo", "ok"},
				Outputs: []lane.FileOutput{{ID: "tree"}},
				Peers:   peers,
			},
			{
				ID: "pack",
				Pack: &lane.PackSpec{
					Base: "alpine:3.20",
					Files: []lane.PackFile{
						{From: lane.OutputRef{Step: "build", Output: "tree"}, Dest: "/tree"},
						{From: lane.OutputRef{Step: "fetch", Output: "tree"}, Dest: "/fetched"},
					},
				},
			},
			{
				ID: "deploy-prod",
				Deploy: &lane.DeploySpec{
					Method:    DeployRegistryForTest(),
					Artifacts: map[primitive.Identifier]lane.ArtifactRef{"image": {Step: "pack"}},
				},
			},
		},
	}
	index, err := lane.IndexSteps(p)
	if err != nil {
		t.Fatalf("IndexSteps: %v", err)
	}
	dag, err := lane.Build(p, index)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return dag, index, lane.NewRuntime(dag)
}

func TestCollectObservedPeers(t *testing.T) {
	tlsFP := primitive.DigestFromHex(strings.Repeat("b", 64))
	sshFP := primitive.DigestFromHex(strings.Repeat("c", 64))

	tlsPeer := endpoint.TLS{
		Type:    "https",
		Address: endpoint.MustParseAuthority("api.example.com:443"),
		Trust:   testutil.AnchorTrust(),
	}
	sshPeer := endpoint.SSH{
		Type:    "ssh",
		Address: endpoint.MustParseAuthority("git.example.com"),
		KnownHosts: []endpoint.HostKey{{
			KeyType: "ssh-ed25519",
			Key:     "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
		}},
	}

	dag, index, state := observedPeersLane(t, []endpoint.Endpoint{tlsPeer, sshPeer})
	state.RecordNetwork("build", capsule.Records{
		Connections: []mediator.ConnectionRecord{{
			Decision: mediator.DecisionAllowed,
			SNI:      "api.example.com",
			Upstream: &transport.ConnectionIdentity{
				LeafFingerprint: tlsFP,
				PeerAddress:     endpoint.MustParseAuthority("api.example.com:443"),
				DialedAddr:      netip.MustParseAddrPort("93.184.216.34:443"),
			},
			Resolved: []netip.Addr{netip.MustParseAddr("93.184.216.34")},
		}},
		SSH: []capsule.SSHConnectionRecord{{
			Decision:           mediator.DecisionAllowed,
			Host:               "git.example.com",
			Port:               22,
			HostKeyFingerprint: sshFP,
			HostKeyType:        "ssh-ed25519",
			Resolved:           []netip.Addr{netip.MustParseAddr("192.0.2.1")},
			Dialed:             netip.MustParseAddr("192.0.2.1"),
		}},
	})

	step := index["deploy-prod"]
	d := &Deployer{DAG: dag, StepID: "deploy-prod"}
	observed, attribution := d.collectObservedPeers(step, dag.CollectPeers(step.ID), state)
	if len(observed) != 2 {
		t.Fatalf("observed peer count = %d, want 2", len(observed))
	}

	tlsObs, ok := observed["api.example.com:443"]
	if !ok {
		t.Fatal("missing observed peer api.example.com:443")
	}
	if len(tlsObs.Identity) != 1 {
		t.Fatalf("TLS identity count = %d, want 1", len(tlsObs.Identity))
	}
	tlsID, ok := tlsObs.Identity[0].(ObservedTLS)
	if !ok {
		t.Fatalf("identity type = %T, want ObservedTLS", tlsObs.Identity[0])
	}
	if tlsID.ServerCertFingerprint != tlsFP {
		t.Errorf("TLS fingerprint = %q, want %q", tlsID.ServerCertFingerprint, tlsFP)
	}
	if len(tlsObs.Resolved) == 0 {
		t.Error("Resolved is empty for the TLS peer")
	}
	if len(tlsObs.Dialed) != 1 || tlsObs.Dialed[0] != "93.184.216.34" {
		t.Errorf("TLS Dialed = %v, want [93.184.216.34]", tlsObs.Dialed)
	}

	sshObs, ok := observed["git.example.com:22"]
	if !ok {
		t.Fatal("missing observed peer git.example.com:22")
	}
	if len(sshObs.Identity) != 1 {
		t.Fatalf("SSH identity count = %d, want 1", len(sshObs.Identity))
	}
	sshID, ok := sshObs.Identity[0].(ObservedSSH)
	if !ok {
		t.Fatalf("identity type = %T, want ObservedSSH", sshObs.Identity[0])
	}
	if sshID.HostKeyFingerprint != sshFP {
		t.Errorf("SSH fingerprint = %q, want %q", sshID.HostKeyFingerprint, sshFP)
	}
	if sshID.HostKeyType != "ssh-ed25519" {
		t.Errorf("SSH key type = %q, want ssh-ed25519", sshID.HostKeyType)
	}
	if len(sshObs.Dialed) != 1 || sshObs.Dialed[0] != "192.0.2.1" {
		t.Errorf("SSH Dialed = %v, want [192.0.2.1]", sshObs.Dialed)
	}

	buildAttr, ok := attribution["build"]
	if !ok {
		t.Fatal("missing peer attribution for build")
	}
	if len(buildAttr) != 2 {
		t.Fatalf("build attribution count = %d, want 2", len(buildAttr))
	}
}

// TestCollectObservedPeers_HonorsSSHPort asserts the SSH record's own port
// reaches the observed key, rather than a default.
func TestCollectObservedPeers_HonorsSSHPort(t *testing.T) {
	sshFP := primitive.DigestFromHex(strings.Repeat("c", 64))
	sshPeer := endpoint.SSH{
		Type:    "ssh",
		Address: endpoint.MustParseAuthority("git.example.com:2222"),
		KnownHosts: []endpoint.HostKey{{
			KeyType: "ssh-ed25519",
			Key:     "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
		}},
	}

	dag, index, state := observedPeersLane(t, []endpoint.Endpoint{sshPeer})
	state.RecordNetwork("build", capsule.Records{
		SSH: []capsule.SSHConnectionRecord{{
			Decision:           mediator.DecisionAllowed,
			Host:               "git.example.com",
			Port:               2222,
			HostKeyFingerprint: sshFP,
			HostKeyType:        "ssh-ed25519",
			Resolved:           []netip.Addr{netip.MustParseAddr("192.0.2.1")},
			Dialed:             netip.MustParseAddr("192.0.2.1"),
		}},
	})

	step := index["deploy-prod"]
	d := &Deployer{DAG: dag, StepID: "deploy-prod"}
	observed, _ := d.collectObservedPeers(step, dag.CollectPeers(step.ID), state)
	if _, ok := observed["git.example.com:2222"]; !ok {
		t.Fatalf("observed keys = %v, want git.example.com:2222", observed)
	}
}

// TestCollectObservedPeers_CaptureWithoutPeers asserts that a state capture
// that declares no peers adds no entry for the deploy step to the declared
// peers: an entry without a peer would serialize as null, which the contract
// rejects.
func TestCollectObservedPeers_CaptureWithoutPeers(t *testing.T) {
	dag, index, state := observedPeersLane(t, nil)
	step := index["deploy-prod"]
	step.Deploy.Recording = &lane.StateRecording{
		PreState: &lane.CaptureSet{
			Captures: []lane.Capture{{
				ID:      "version",
				Image:   "images.example.com/alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000",
				Command: []string{"cat", "/version"},
			}},
		},
	}
	declared := dag.CollectPeers(step.ID)
	d := &Deployer{DAG: dag, StepID: "deploy-prod"}
	d.collectObservedPeers(step, declared, state)
	if peers, ok := declared[step.ID]; ok {
		t.Errorf("declared peers of %s = %v, want no entry", step.ID, peers)
	}
}

// TestCollectObservedPeers_RecordsEveryIdentity asserts that the same endpoint
// observed with two different validated identities records both, each once
// after orderSets: the observed peer holds the union of the identities over
// its connections.
func TestCollectObservedPeers_RecordsEveryIdentity(t *testing.T) {
	tlsPeer := endpoint.TLS{
		Type:    "https",
		Address: endpoint.MustParseAuthority("api.example.com:443"),
		Trust:   testutil.AnchorTrust(),
	}
	dag, index, state := observedPeersLane(t, []endpoint.Endpoint{tlsPeer})

	presenting := func(fp string) mediator.ConnectionRecord {
		return mediator.ConnectionRecord{
			Decision: mediator.DecisionAllowed,
			SNI:      "api.example.com",
			Upstream: &transport.ConnectionIdentity{
				LeafFingerprint: primitive.DigestFromHex(strings.Repeat(fp, 64)),
				PeerAddress:     endpoint.MustParseAuthority("api.example.com:443"),
				DialedAddr:      netip.MustParseAddrPort("93.184.216.34:443"),
			},
			Resolved: []netip.Addr{netip.MustParseAddr("93.184.216.34")},
		}
	}
	state.RecordNetwork("build", capsule.Records{
		Connections: []mediator.ConnectionRecord{presenting("b"), presenting("d"), presenting("b")},
	})

	step := index["deploy-prod"]
	d := &Deployer{DAG: dag, StepID: "deploy-prod"}
	observed, attribution := d.collectObservedPeers(step, dag.CollectPeers(step.ID), state)
	if err := orderSets(observed, attribution); err != nil {
		t.Fatalf("orderSets: %v", err)
	}
	if got := len(observed["api.example.com:443"].Identity); got != 2 {
		t.Errorf("identity count = %d, want 2", got)
	}
}

// foldAttestation folds build and fetch, the records of the two steps that
// carry peers, and units, the records of the deploy step's own units, into the
// attestation of the deploy step of observedPeersLane. It returns the
// canonical bytes of the attestation, whose digest the deploy records,
// followed by the payloads of the statements the deploy signs.
func foldAttestation(t *testing.T, peers []endpoint.Endpoint, build, fetch capsule.Records, units []capsule.Records) [][]byte {
	t.Helper()
	dag, index, state := observedPeersLane(t, peers)
	state.RecordNetwork("build", build)
	state.RecordNetwork("fetch", fetch)
	digest := primitive.DigestFromHex(strings.Repeat("a", 64))
	probe := ResolverProbe{Observed: transport.ConnectionIdentity{
		LeafFingerprint: primitive.DigestFromHex(strings.Repeat("c", 64)),
		PeerAddress:     endpoint.MustParseAuthority("one.one.one.one:853"),
		DialedAddr:      netip.MustParseAddrPort("1.1.1.1:853"),
	}}
	d := &Deployer{
		DAG:        dag,
		LaneID:     "test-observed",
		LaneDigest: digest,
		StepID:     "deploy-prod",
		OIDC:       signingOIDC,
		Resolver:   probe,
		ownRecords: units,
	}
	artifacts := map[primitive.Identifier]record.Artifact{"image": {Digest: digest}}
	att, err := d.buildAttestation(index["deploy-prod"], state, nil, artifacts, nil, clock.Unix(0, 0).UTC(), digest, digest)
	if err != nil {
		t.Fatalf("buildAttestation: %v", err)
	}
	attJSON, err := canonicalJSON(att)
	if err != nil {
		t.Fatalf("canonical attestation: %v", err)
	}
	payloads, err := StatementPayloads(att, d.OIDC, nil, "image", nil)
	if err != nil {
		t.Fatalf("StatementPayloads: %v", err)
	}
	return append([][]byte{attJSON}, payloads...)
}

// TestFoldIsOrderIndependent folds the same connection records in every order
// of the build step's records, with the deploy step's units in both orders,
// and asserts that every fold gives the same attestation bytes and the same
// statement payloads (ADR-052, amendment 2026-12-13). The fold visits the
// build and the fetch step in map order, so each case is folded five times:
// over the 60 folds both orders of the two steps occur.
func TestFoldIsOrderIndependent(t *testing.T) {
	tlsPeer := endpoint.TLS{
		Type:    "https",
		Address: endpoint.MustParseAuthority("api.example.com:443"),
		Trust:   testutil.AnchorTrust(),
	}
	conn := func(fp, dialed string, resolved ...string) mediator.ConnectionRecord {
		addrs := make([]netip.Addr, 0, len(resolved))
		for _, a := range resolved {
			addrs = append(addrs, netip.MustParseAddr(a))
		}
		return mediator.ConnectionRecord{
			Decision: mediator.DecisionAllowed,
			SNI:      "api.example.com",
			Upstream: &transport.ConnectionIdentity{
				LeafFingerprint: primitive.DigestFromHex(strings.Repeat(fp, 64)),
				PeerAddress:     endpoint.MustParseAuthority("api.example.com:443"),
				DialedAddr:      netip.AddrPortFrom(netip.MustParseAddr(dialed), 443),
			},
			Resolved: addrs,
		}
	}
	conns := []mediator.ConnectionRecord{
		conn("b", "192.0.2.1", "192.0.2.1", "192.0.2.2"),
		conn("d", "192.0.2.2", "192.0.2.2", "192.0.2.1"),
		conn("b", "192.0.2.2", "192.0.2.2"),
	}
	fetch := capsule.Records{Connections: []mediator.ConnectionRecord{conn("a", "192.0.2.4", "192.0.2.4")}}
	units := []capsule.Records{
		{Connections: []mediator.ConnectionRecord{conn("d", "192.0.2.3", "192.0.2.3")}},
		{Connections: []mediator.ConnectionRecord{conn("b", "192.0.2.1", "192.0.2.1")}},
	}
	var want [][]byte
	for _, order := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		for _, swapped := range []bool{false, true} {
			build := capsule.Records{Connections: []mediator.ConnectionRecord{conns[order[0]], conns[order[1]], conns[order[2]]}}
			own := units
			if swapped {
				own = []capsule.Records{units[1], units[0]}
			}
			for range 5 {
				got := foldAttestation(t, []endpoint.Endpoint{tlsPeer}, build, fetch, own)
				if want == nil {
					want = got
				}
				for i := range want {
					if !bytes.Equal(got[i], want[i]) {
						t.Errorf("order %v, units swapped %v: payload %d = %s, want %s", order, swapped, i, got[i], want[i])
					}
				}
			}
		}
	}
}

// TestFoldWithoutObservedConnection pins the attestation and the statements
// of a deploy that observed no connection and attributed none: every
// optional map and list that would be empty is absent, so the bytes are the
// same under every encoding of the generated types. The builder version is
// the one value a release commit changes (ADR-060), so the test writes it as
// the development version before it takes a digest.
func TestFoldWithoutObservedConnection(t *testing.T) {
	want := []string{
		"74fe49b798b8f404e6ffd5becdf4d9b717121245f4af4b5cd128c6b3909b6ec8",
		"8d30e1266133397801d5d89b4d67b03945dce11caebe20182f6584e4d615c1d2",
		"9aa876c010f91a34565728fbfa34d37230aab5e2e5e170d00120c71ab9f56752",
		"69047001aa1c13a7ff16b530f45d61327e578f274003d1026c1c69355ae83606",
	}
	got := foldAttestation(t, nil, capsule.Records{}, capsule.Records{}, nil)
	if len(got) != len(want) {
		t.Fatalf("payloads = %d, want %d", len(got), len(want))
	}
	version := []byte(`"strike":"` + string(strikeVersion) + `"`)
	for i, p := range got {
		p = bytes.ReplaceAll(p, version, []byte(`"strike":"0.0.0-devel"`))
		if sum := hex.EncodeToString(sha256Sum(p)); sum != want[i] {
			t.Errorf("payload %d = %s, sha256 %s, want sha256 %s", i, p, sum, want[i])
		}
	}
}
