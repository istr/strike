package transport_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/closer"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/primitive"
	"github.com/istr/strike/internal/testutil"
	"github.com/istr/strike/internal/transport"
)

// mustDialer constructs a Dialer for the declared resolver, failing the
// test if the declaration is rejected.
func mustDialer(t *testing.T, decl endpoint.DoT) *transport.Dialer {
	t.Helper()
	d, err := transport.NewDialer(decl, endpoint.FullAlgorithmPolicy())
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	return d
}

// dialerWith returns a Dialer that dials under policy. Its declared resolver
// has no listener, so it reaches a peer by address alone.
func dialerWith(t *testing.T, policy endpoint.AlgorithmPolicy) *transport.Dialer {
	t.Helper()
	d, err := transport.NewDialer(resolverEndpoint(t, "127.0.0.1:853", testutil.AnchorTrust()), policy)
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	return d
}

// testResolverADN is the name every declared test resolver is verified
// against. It is under the reserved .test TLD (RFC 6761) and is never
// resolved: the dial routes to the listener literal and uses this as the SNI
// and the reference identifier.
const testResolverADN primitive.Host = "resolver.test"

// resolverEndpoint declares a DoT resolver reached at the listener address
// addr and verified against testResolverADN through anchor, the root the
// presented chain must lead to. It is the only resolver declaration shape
// the schema admits.
func resolverEndpoint(t *testing.T, addr string, anchor endpoint.Certificate) endpoint.DoT {
	t.Helper()
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatalf("parse listener address %q: %v", addr, err)
	}
	port := primitive.Port(ap.Port())
	return endpoint.DoT{
		ADN:   testResolverADN,
		IP:    primitive.IPFromAddr(ap.Addr()),
		Port:  port,
		Trust: anchor,
	}
}

func TestNewDialer_RejectsEmptyResolverADN(t *testing.T) {
	_, err := transport.NewDialer(endpoint.DoT{}, endpoint.FullAlgorithmPolicy())
	if err == nil {
		t.Fatal("expected an error for a resolver declaration with no adn")
	}
	if !strings.Contains(err.Error(), "resolver adn") {
		t.Errorf("error %q must name the missing resolver adn", err)
	}
}

// TestNewDialer_RejectsUnusableResolverIP pins that a declaration lane
// validation would have rejected is refused when the Dialer is constructed
// rather than on every lookup: the dial target is projected once, so an
// unusable literal has nowhere later to surface.
func TestNewDialer_RejectsUnusableResolverIP(t *testing.T) {
	zero := primitive.Port(0)
	tests := []struct {
		name    string
		ip      primitive.IP
		wantErr string
		port    primitive.Port
	}{
		{name: "ip is a name", ip: "resolver.example", wantErr: "ip"},
		{name: "ip not canonical", ip: "::0001", wantErr: "not canonical"},
		{name: "port out of range", ip: "127.0.0.1", port: zero, wantErr: "out of range"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := transport.NewDialer(endpoint.DoT{
				ADN:  testResolverADN,
				IP:   tt.ip,
				Port: tt.port,
			}, endpoint.FullAlgorithmPolicy())
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestDialerDialPeer_ResolvesThenVerifies(t *testing.T) {
	peerCert, peerCA := testCAAndServerCert(t, "peer.example")
	peer := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{*peerCert},
		MinVersion:   tls.VersionTLS13,
	})

	resolverCert, resolverCA := testCAAndServerCert(t, "resolver.test")
	resolverAddr := startDNSTLSServer(t, resolverCert, aRecordHandler("peer.example.", [4]byte{127, 0, 0, 1}))

	ctx, cancel := context.WithTimeout(context.Background(), 5*clock.Second)
	defer cancel()
	port := primitive.Port(peer.Port())
	d := mustDialer(t, resolverEndpoint(t, resolverAddr, resolverCA))
	conn, err := d.DialPeer(ctx, "peer.example", port, peerCA)
	if err != nil {
		t.Fatalf("DialPeer: %v", err)
	}
	defer closer.Warn(conn.Conn(), "test peer conn")

	// The recorded peer is the declared identity with the dialed port, not
	// the address the resolver answered with.
	want := endpoint.Address{Host: "peer.example", Port: &port}.Authority()
	if got := conn.Identity().PeerAddress.Authority(); got != want {
		t.Errorf("PeerAddress = %q, want %q", got, want)
	}
	// The DoT answer the dial chose from travels with the connection, so a
	// caller can record the resolution beside the identity.
	if got := fmt.Sprint(conn.Resolved()); got != "[127.0.0.1]" {
		t.Errorf("Resolved = %s, want [127.0.0.1]", got)
	}
}

func TestDialerDialPeer_RejectsOutOfRangePort(t *testing.T) {
	d := mustDialer(t, resolverEndpoint(t, "127.0.0.1:853", testutil.AnchorTrust()))
	_, err := d.DialPeer(context.Background(), "peer.example", 0, testutil.AnchorTrust())
	if err == nil {
		t.Fatal("expected an error for a zero port")
	}
	if !strings.Contains(err.Error(), "out of range") {
		t.Errorf("error %q must report the port as out of range", err)
	}
}

func TestDialerDialPeer_LookupFailurePropagates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*clock.Second)
	defer cancel()
	d := mustDialer(t, resolverEndpoint(t, "127.0.0.1:1", testutil.AnchorTrust()))
	_, err := d.DialPeer(ctx, "peer.example", 443, testutil.AnchorTrust())
	if err == nil {
		t.Fatal("expected an error when the resolver is unreachable")
	}
	if !strings.Contains(err.Error(), "lookup") {
		t.Errorf("error %q must report the failed lookup", err)
	}
}
