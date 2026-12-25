package mediator_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/closer"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/mediator"
	"github.com/istr/strike/internal/primitive"
	"github.com/istr/strike/internal/testutil"
	"github.com/istr/strike/internal/transport"
)

// Helpers for test setup.

// testUpstream spins up a TLS echo server with a self-signed cert
// valid for the given SNI. Returns the leaf anchor pinning the
// server's cert, the listener address, and a cleanup function.
func testUpstream(t *testing.T, sni string) (anchor endpoint.Certificate, addr string, cleanup func()) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate upstream key: %v", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}

	now := clock.Wall()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		NotBefore:    now.Add(-clock.Minute),
		NotAfter:     now.Add(clock.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{sni},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create upstream cert: %v", err)
	}

	anchor = endpoint.CertificateFromDER(certDER, endpoint.CertificateModeLeaf)

	tlsCert := tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}

	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
	})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, acceptErr := tlsLn.Accept()
			if acceptErr != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer closer.Warn(conn, "test upstream conn")
				if _, cpErr := io.Copy(conn, conn); cpErr != nil {
					return
				}
			}()
		}
	}()

	cleanup = func() {
		closer.Warn(tlsLn, "test upstream listener")
		wg.Wait()
	}
	return anchor, ln.Addr().String(), cleanup
}

// startTCPForwarder binds a TCP listener at listenAddr and proxies every
// accepted connection to upstreamAddr, so a test can point the mediator's
// dial at a fixed address while the real upstream listens on its own
// dynamic port. Skips the test if listenAddr cannot be bound (a privileged
// port without CAP_NET_BIND_SERVICE).
func startTCPForwarder(t *testing.T, listenAddr, upstreamAddr string) {
	t.Helper()

	lc := net.ListenConfig{}
	fwdLn, fwdErr := lc.Listen(context.Background(), "tcp", listenAddr)
	if fwdErr != nil {
		t.Skipf("cannot bind %s (need CAP_NET_BIND_SERVICE or root): %v", listenAddr, fwdErr)
	}

	var fwdWg sync.WaitGroup
	fwdWg.Add(1)
	go func() {
		defer fwdWg.Done()
		for {
			c, acceptErr := fwdLn.Accept()
			if acceptErr != nil {
				return
			}
			fwdWg.Add(1)
			go func() {
				defer fwdWg.Done()
				defer closer.Warn(c, "test forwarder conn")
				d := &net.Dialer{}
				upstream, dialErr := d.DialContext(context.Background(), "tcp", upstreamAddr)
				if dialErr != nil {
					return
				}
				defer closer.Warn(upstream, "test forwarder upstream")
				var copyWg sync.WaitGroup
				copyWg.Add(2)
				go func() {
					defer copyWg.Done()
					if _, cpErr := io.Copy(upstream, c); cpErr != nil {
						return
					}
				}()
				go func() {
					defer copyWg.Done()
					if _, cpErr := io.Copy(c, upstream); cpErr != nil {
						return
					}
				}()
				copyWg.Wait()
			}()
		}
	}()
	t.Cleanup(func() {
		closer.Warn(fwdLn, "test forwarder shutdown")
		fwdWg.Wait()
	})
}

// unreachableDialer returns a Dialer whose declared DoT resolver has no
// listener, so every lookup through it fails. Tests that never reach the
// upstream, and the lookup-failure test, use it.
func unreachableDialer(t *testing.T) *transport.Dialer {
	t.Helper()
	return dialerWith(t, endpoint.FullAlgorithmPolicy())
}

// dialerWith is unreachableDialer with an algorithm policy of its own.
func dialerWith(t *testing.T, policy endpoint.AlgorithmPolicy) *transport.Dialer {
	t.Helper()
	deadPort := primitive.Port(1)
	d, err := transport.NewDialer(endpoint.DoT{
		ADN:   "resolver.test",
		IP:    "127.0.0.1",
		Port:  deadPort,
		Trust: testutil.AnchorTrust(),
	}, policy)
	if err != nil {
		t.Fatalf("transport.NewDialer: %v", err)
	}
	return d
}

// resolvingDialer returns a Dialer backed by a hermetic DoT resolver that
// answers every peer with answer.
func resolvingDialer(t *testing.T, answer string) *transport.Dialer {
	t.Helper()
	return testutil.StartDoTResolver(t, netip.MustParseAddr(answer))
}

// startMediator constructs a mediator and starts Serve in a
// goroutine. Returns the mediator and the listener address.
func startMediator(t *testing.T, stepID string, peers []mediator.PeerTrust, ca *transport.EphemeralCA, dialer *transport.Dialer) (*mediator.Mediator, string, context.CancelFunc) {
	t.Helper()

	m, err := mediator.New(stepID, peers, ca, dialer)
	if err != nil {
		t.Fatalf("mediator.New: %v", err)
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mediator: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- m.Serve(ctx, ln) }()

	t.Cleanup(func() {
		cancel()
		if sErr := <-serveErr; sErr != nil {
			t.Errorf("Serve error: %v", sErr)
		}
		closer.Warn(ln, "test mediator listener")
	})

	return m, ln.Addr().String(), cancel
}

// dialThroughMediator dials the mediator via TLS using the
// ephemeral CA as root and the given SNI. Returns the client
// tls.Conn.
func dialThroughMediator(t *testing.T, mediatorAddr, sni string, ca *transport.EphemeralCA) *tls.Conn {
	t.Helper()

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.PublicCertPEM()) {
		t.Fatal("failed to append CA cert to pool")
	}

	d := &net.Dialer{}
	raw, err := d.DialContext(context.Background(), "tcp", mediatorAddr)
	if err != nil {
		t.Fatalf("dial mediator: %v", err)
	}

	conn := tls.Client(raw, &tls.Config{
		RootCAs:    pool,
		ServerName: sni,
		MinVersion: tls.VersionTLS13,
	})
	if err := conn.HandshakeContext(context.Background()); err != nil {
		closer.Warn(raw, "test client raw (handshake failed)")
		t.Fatalf("client handshake through mediator: %v", err)
	}
	return conn
}

// newTestCA creates an EphemeralCA for testing.
func newTestCA(t *testing.T) *transport.EphemeralCA {
	t.Helper()
	ca, err := transport.New("test-lane")
	if err != nil {
		t.Fatalf("transport.New: %v", err)
	}
	t.Cleanup(func() { closer.Warn(ca, "test CA") })
	return ca
}

// waitForRecords polls m.Records() until at least n records exist
// or the context deadline expires.
func waitForRecords(ctx context.Context, m *mediator.Mediator, n int) []mediator.ConnectionRecord {
	for {
		recs := m.Records()
		if len(recs) >= n {
			return recs
		}
		if ctx.Err() != nil {
			return recs
		}
	}
}

// Tests.

func TestNew_RejectsEmptyStepID(t *testing.T) {
	ca := newTestCA(t)
	_, err := mediator.New("", nil, ca, unreachableDialer(t))
	if err == nil || !strings.Contains(err.Error(), "stepID") {
		t.Fatalf("expected stepID error, got: %v", err)
	}
}

func TestNew_RejectsNilCA(t *testing.T) {
	_, err := mediator.New("step", nil, nil, unreachableDialer(t))
	if err == nil || !strings.Contains(err.Error(), "ca") {
		t.Fatalf("expected ca error, got: %v", err)
	}
}

func TestNew_RejectsNilDialer(t *testing.T) {
	ca := newTestCA(t)
	_, err := mediator.New("step", nil, ca, nil)
	if err == nil || !strings.Contains(err.Error(), "dialer") {
		t.Fatalf("expected dialer error, got: %v", err)
	}
}

func TestNew_EmptyPeersIsValid(t *testing.T) {
	ca := newTestCA(t)
	_, err := mediator.New("step", nil, ca, unreachableDialer(t))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNew_RejectsDuplicatePeer(t *testing.T) {
	ca := newTestCA(t)
	peers := []mediator.PeerTrust{
		{Address: endpoint.MustParseAuthority("example.com"), Trust: testutil.AnchorTrust()},
		{Address: endpoint.MustParseAuthority("example.com"), Trust: testutil.AnchorTrust()},
	}
	_, err := mediator.New("step", peers, ca, unreachableDialer(t))
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate error, got: %v", err)
	}
}

func TestNew_CanonicalizesPeerHosts(t *testing.T) {
	ca := newTestCA(t)
	peers := []mediator.PeerTrust{
		{Address: endpoint.MustParseAuthority("Example.COM"), Trust: testutil.AnchorTrust()},
		{Address: endpoint.MustParseAuthority("example.com."), Trust: testutil.AnchorTrust()},
	}
	_, err := mediator.New("step", peers, ca, unreachableDialer(t))
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate error from canonicalization, got: %v", err)
	}
}

func TestNew_RejectsOutOfRangePort(t *testing.T) {
	ca := newTestCA(t)
	bad := primitive.Port(70000)
	peers := []mediator.PeerTrust{
		{
			Address: endpoint.Address{Host: "example.com", Port: &bad},
			Trust:   testutil.AnchorTrust(),
		},
	}
	_, err := mediator.New("step", peers, ca, unreachableDialer(t))
	if err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("expected out-of-range port error, got: %v", err)
	}
}

func TestServe_AllowedSNI_EndToEnd(t *testing.T) {
	ca := newTestCA(t)
	sni := "test-peer.example"

	anchor, upAddr, cleanup := testUpstream(t, sni)
	defer cleanup()

	// The peer below declares no port, so the mediator dials the default
	// (443). Bind a TCP forwarder on 127.0.0.2:443 that proxies to the
	// real test upstream on its dynamic port, to exercise the full
	// end-to-end path.
	startTCPForwarder(t, "127.0.0.2:443", upAddr)

	peers := []mediator.PeerTrust{
		{Address: endpoint.MustParseAuthority(sni), Trust: anchor},
	}

	m, mAddr, _ := startMediator(t, "e2e-step", peers, ca, resolvingDialer(t, "127.0.0.2"))
	conn := dialThroughMediator(t, mAddr, sni, ca)
	defer closer.Warn(conn, "test client conn")

	msg := []byte("hello through mediator")
	if _, writeErr := conn.Write(msg); writeErr != nil {
		t.Fatalf("write: %v", writeErr)
	}

	buf := make([]byte, len(msg))
	if _, readErr := io.ReadFull(conn, buf); readErr != nil {
		t.Fatalf("read: %v", readErr)
	}
	if string(buf) != string(msg) {
		t.Errorf("echoed = %q, want %q", buf, msg)
	}

	closer.Warn(conn, "test client conn close for records")

	pollCtx, pollCancel := context.WithTimeout(context.Background(), 2*clock.Second)
	defer pollCancel()
	recs := waitForRecords(pollCtx, m, 1)
	if len(recs) == 0 {
		t.Fatal("expected at least one record")
	}
	if recs[0].Decision != mediator.DecisionAllowed {
		t.Errorf("Decision = %q, want %q", recs[0].Decision, mediator.DecisionAllowed)
	}
	if recs[0].Upstream == nil {
		t.Error("Upstream identity is nil")
	}
	upstreamCert, parseErr := anchor.Parse()
	if parseErr != nil {
		t.Fatalf("parse upstream anchor: %v", parseErr)
	}
	sum := sha256.Sum256(upstreamCert.Raw)
	wantFP := primitive.DigestFromHex(hex.EncodeToString(sum[:]))
	if recs[0].Upstream != nil && recs[0].Upstream.LeafFingerprint != wantFP {
		t.Errorf("fingerprint = %q, want %q", recs[0].Upstream.LeafFingerprint, wantFP)
	}
	if len(recs[0].Resolved) != 1 || recs[0].Resolved[0].String() != "127.0.0.2" {
		t.Errorf("Resolved = %v, want [127.0.0.2]", recs[0].Resolved)
	}
}

func TestServe_HonorsDeclaredPort(t *testing.T) {
	ca := newTestCA(t)
	sni := "tlshost"

	anchor, upAddr, cleanup := testUpstream(t, sni)
	defer cleanup()

	// The peer declares an explicit non-default port (8443, unprivileged --
	// no CAP_NET_BIND_SERVICE needed to bind the forwarder).
	startTCPForwarder(t, "127.0.0.3:8443", upAddr)

	peers := []mediator.PeerTrust{
		{Address: endpoint.MustParseAuthority("tlshost:8443"), Trust: anchor},
	}

	m, mAddr, _ := startMediator(t, "declared-port-step", peers, ca, resolvingDialer(t, "127.0.0.3"))
	conn := dialThroughMediator(t, mAddr, sni, ca)
	defer closer.Warn(conn, "test declared-port client conn")

	msg := []byte("hello on 8443")
	if _, writeErr := conn.Write(msg); writeErr != nil {
		t.Fatalf("write: %v", writeErr)
	}
	buf := make([]byte, len(msg))
	if _, readErr := io.ReadFull(conn, buf); readErr != nil {
		t.Fatalf("read: %v", readErr)
	}

	closer.Warn(conn, "test declared-port client conn close for records")

	pollCtx, pollCancel := context.WithTimeout(context.Background(), 2*clock.Second)
	defer pollCancel()
	recs := waitForRecords(pollCtx, m, 1)
	if len(recs) == 0 {
		t.Fatal("expected at least one record")
	}
	if recs[0].Decision != mediator.DecisionAllowed {
		t.Fatalf("Decision = %q, want %q", recs[0].Decision, mediator.DecisionAllowed)
	}
	if recs[0].Upstream == nil {
		t.Fatal("Upstream identity is nil")
	}
	if got := recs[0].Upstream.PeerAddress.Authority(); got != "tlshost:8443" {
		t.Errorf("PeerAddress.Authority() = %q, want %q", got, "tlshost:8443")
	}
}

func TestServe_BareHostDefaultsPort443(t *testing.T) {
	ca := newTestCA(t)
	sni := "barehost"

	// A bare-host peer (no declared port) must default to 443. Dialing out
	// to a port needs no privilege (only binding/listening below 1024
	// does), so this is verified without a real upstream: unreachableLookup
	// resolves to 127.0.0.1 with nothing listening, and the resulting
	// dial-failure error carries the port the mediator actually targeted.
	peers := []mediator.PeerTrust{
		{Address: endpoint.MustParseAuthority(sni), Trust: testutil.AnchorTrust()},
	}

	m, mAddr, _ := startMediator(t, "barehost-step", peers, ca, resolvingDialer(t, "127.0.0.1"))

	conn := dialThroughMediator(t, mAddr, sni, ca)
	defer closer.Warn(conn, "test barehost client conn")

	buf := make([]byte, 1)
	if _, readErr := conn.Read(buf); readErr == nil {
		t.Fatal("expected read error after upstream dial failure")
	}

	pollCtx, pollCancel := context.WithTimeout(context.Background(), 2*clock.Second)
	defer pollCancel()
	recs := waitForRecords(pollCtx, m, 1)
	found := false
	for _, r := range recs {
		if r.SNI == sni && r.Decision == mediator.DecisionError && strings.Contains(r.Err, "127.0.0.1:443") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("no error record dialing default port 443; records: %+v", recs)
	}
}

func TestServe_DeniedSNI_HandshakeFails(t *testing.T) {
	ca := newTestCA(t)

	peers := []mediator.PeerTrust{
		{Address: endpoint.MustParseAuthority("allowed.example"), Trust: testutil.AnchorTrust()},
	}

	m, mAddr, _ := startMediator(t, "denied-step", peers, ca, unreachableDialer(t))

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.PublicCertPEM()) {
		t.Fatal("failed to append CA cert")
	}

	d := &net.Dialer{}
	raw, err := d.DialContext(context.Background(), "tcp", mAddr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer closer.Warn(raw, "test denied client raw")

	conn := tls.Client(raw, &tls.Config{
		RootCAs:    pool,
		ServerName: "denied.example",
		MinVersion: tls.VersionTLS13,
	})
	hsErr := conn.HandshakeContext(context.Background())
	if hsErr == nil {
		closer.Warn(conn, "test denied client conn")
		t.Fatal("expected handshake failure for denied SNI")
	}

	pollCtx, pollCancel := context.WithTimeout(context.Background(), 2*clock.Second)
	defer pollCancel()
	recs := waitForRecords(pollCtx, m, 1)
	found := false
	for _, r := range recs {
		if r.SNI == "denied.example" && r.Decision == mediator.DecisionDenied {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("no denied record for denied.example; records: %+v", recs)
	}
}

func TestServe_EmptySNI_Denied(t *testing.T) {
	// Go's stdlib TLS client requires ServerName or
	// InsecureSkipVerify and refuses to send a ClientHello
	// without either. A container using a non-Go TLS stack
	// (e.g., OpenSSL) could send a ClientHello without SNI.
	// Since we cannot produce that ClientHello from Go's client,
	// verify the defensive path by connecting with a bare TCP
	// socket and closing immediately; the mediator handles the
	// broken handshake without panicking.
	ca := newTestCA(t)

	peers := []mediator.PeerTrust{
		{Address: endpoint.MustParseAuthority("allowed.example"), Trust: testutil.AnchorTrust()},
	}

	_, mAddr, _ := startMediator(t, "emptysni-step", peers, ca, unreachableDialer(t))

	d := &net.Dialer{}
	raw, err := d.DialContext(context.Background(), "tcp", mAddr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	// Close immediately -- no TLS handshake. The mediator's
	// handleConn sees a handshake error and returns cleanly.
	closer.Warn(raw, "test empty-sni client raw")
}

func TestServe_UpstreamLookupError(t *testing.T) {
	ca := newTestCA(t)
	sni := "lookup-err.example"

	peers := []mediator.PeerTrust{
		{Address: endpoint.MustParseAuthority(sni), Trust: testutil.AnchorTrust()},
	}

	m, mAddr, _ := startMediator(t, "lookup-err-step", peers, ca, unreachableDialer(t))

	conn := dialThroughMediator(t, mAddr, sni, ca)
	defer closer.Warn(conn, "test lookup-err client")

	// The mediator allows the handshake (SNI is in the peer list)
	// but the upstream lookup fails. The mediator records an error
	// and closes the connection.
	buf := make([]byte, 1)
	_, readErr := conn.Read(buf)
	if readErr == nil {
		t.Fatal("expected read error after upstream lookup failure")
	}

	pollCtx, pollCancel := context.WithTimeout(context.Background(), 2*clock.Second)
	defer pollCancel()
	recs := waitForRecords(pollCtx, m, 1)
	found := false
	for _, r := range recs {
		if r.SNI == sni && r.Decision == mediator.DecisionError && strings.Contains(r.Err, "upstream lookup") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("no error record for lookup failure; records: %+v", recs)
	}
}

func TestServe_UpstreamDialFails(t *testing.T) {
	ca := newTestCA(t)
	sni := "dial-fail.example"

	// Lookup returns 127.0.0.1; mediator dials 127.0.0.1:443
	// which should have no listener.
	peers := []mediator.PeerTrust{
		{Address: endpoint.MustParseAuthority(sni), Trust: testutil.AnchorTrust()},
	}

	m, mAddr, _ := startMediator(t, "dial-fail-step", peers, ca, resolvingDialer(t, "127.0.0.1"))

	conn := dialThroughMediator(t, mAddr, sni, ca)
	defer closer.Warn(conn, "test dial-fail client")

	buf := make([]byte, 1)
	_, readErr := conn.Read(buf)
	if readErr == nil {
		t.Fatal("expected read error after upstream dial failure")
	}

	pollCtx, pollCancel := context.WithTimeout(context.Background(), 2*clock.Second)
	defer pollCancel()
	recs := waitForRecords(pollCtx, m, 1)
	found := false
	for _, r := range recs {
		if r.SNI == sni && r.Decision == mediator.DecisionError && strings.Contains(r.Err, "upstream dial") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("no error record for dial failure; records: %+v", recs)
	}
}

func TestServe_UpstreamHandshakeFails(t *testing.T) {
	ca := newTestCA(t)
	sni := "hs-fail.example"

	_, _, cleanup := testUpstream(t, sni)
	defer cleanup()

	// Declare an anchor the upstream cannot satisfy so the upstream
	// handshake verification fails. The dial to 127.0.0.1:443 will fail
	// (no listener on 443), producing an error record. This tests
	// that the error path records correctly. Full handshake-
	// mismatch testing requires binding port 443 (integration).
	peers := []mediator.PeerTrust{
		{Address: endpoint.MustParseAuthority(sni), Trust: testutil.AnchorTrust()},
	}

	m, mAddr, _ := startMediator(t, "hs-fail-step", peers, ca, resolvingDialer(t, "127.0.0.1"))

	conn := dialThroughMediator(t, mAddr, sni, ca)
	defer closer.Warn(conn, "test hs-fail client")

	buf := make([]byte, 1)
	_, readErr := conn.Read(buf)
	if readErr == nil {
		t.Fatal("expected read error after upstream issue")
	}

	pollCtx, pollCancel := context.WithTimeout(context.Background(), 2*clock.Second)
	defer pollCancel()
	recs := waitForRecords(pollCtx, m, 1)
	found := false
	for _, r := range recs {
		if r.SNI == sni && r.Decision == mediator.DecisionError {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("no error record; records: %+v", recs)
	}
}

func TestServe_ConcurrentConnections(t *testing.T) {
	ca := newTestCA(t)
	sni := "concurrent.example"

	// All connections hit the error path (port 443 has no listener).
	// Tests concurrency safety under -race.
	peers := []mediator.PeerTrust{
		{Address: endpoint.MustParseAuthority(sni), Trust: testutil.AnchorTrust()},
	}

	m, mAddr, _ := startMediator(t, "concurrent-step", peers, ca, resolvingDialer(t, "127.0.0.1"))

	const n = 20
	var wg sync.WaitGroup
	wg.Add(n)
	for range n {
		go func() {
			defer wg.Done()
			conn := dialThroughMediator(t, mAddr, sni, ca)
			closer.Warn(conn, "test concurrent client")
		}()
	}
	wg.Wait()

	pollCtx, pollCancel := context.WithTimeout(context.Background(), 5*clock.Second)
	defer pollCancel()
	recs := waitForRecords(pollCtx, m, n)
	if len(recs) < n {
		t.Errorf("got %d records, want at least %d", len(recs), n)
	}
}

func TestServe_ContextCancellation(t *testing.T) {
	ca := newTestCA(t)

	m, err := mediator.New("cancel-step", nil, ca, unreachableDialer(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer closer.Warn(ln, "test cancel listener")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Serve(ctx, ln) }()

	cancel()

	deadline, deadlineCancel := context.WithTimeout(context.Background(), 500*clock.Millisecond)
	defer deadlineCancel()
	select {
	case serveErr := <-done:
		if serveErr != nil {
			t.Errorf("Serve returned error: %v", serveErr)
		}
	case <-deadline.Done():
		t.Fatal("Serve did not return within 500ms after context cancellation")
	}
}

func TestServe_NilListener(t *testing.T) {
	ca := newTestCA(t)
	m, err := mediator.New("nil-ln-step", nil, ca, unreachableDialer(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if serveErr := m.Serve(context.Background(), nil); serveErr == nil {
		t.Fatal("expected error for nil listener")
	}
}

func TestClose_Idempotent(t *testing.T) {
	ca := newTestCA(t)
	m, err := mediator.New("close-step", nil, ca, unreachableDialer(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for range 3 {
		if closeErr := m.Close(); closeErr != nil {
			t.Errorf("Close returned error: %v", closeErr)
		}
	}
}

func TestClose_BeforeServe_ServeReturnsError(t *testing.T) {
	ca := newTestCA(t)
	m, err := mediator.New("close-first-step", nil, ca, unreachableDialer(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if closeErr := m.Close(); closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer closer.Warn(ln, "test close-first listener")

	serveErr := m.Serve(context.Background(), ln)
	if !errors.Is(serveErr, mediator.ErrMediatorClosed) {
		t.Errorf("Serve = %v, want ErrMediatorClosed", serveErr)
	}
}

func TestServe_CancelInterruptsInFlightProxy(t *testing.T) {
	ca := newTestCA(t)
	sni := "inflight.example"

	anchor, upAddr, cleanup := testUpstream(t, sni)
	defer cleanup()

	_, upPort, splitErr := net.SplitHostPort(upAddr)
	if splitErr != nil {
		t.Fatalf("SplitHostPort(%q): %v", upAddr, splitErr)
	}

	peers := []mediator.PeerTrust{
		{Address: endpoint.MustParseAuthority(sni + ":" + upPort), Trust: anchor},
	}
	m, err := mediator.New("inflight-step", peers, ca, resolvingDialer(t, "127.0.0.1"))
	if err != nil {
		t.Fatalf("mediator.New: %v", err)
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer closer.Warn(ln, "test inflight listener")

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- m.Serve(ctx, ln) }()

	conn := dialThroughMediator(t, ln.Addr().String(), sni, ca)
	defer closer.Warn(conn, "test inflight client conn")

	// Complete a round trip so both proxy directions are established,
	// then leave the client connected: the client-to-upstream copy can
	// only end by cancellation from here.
	msg := []byte("still connected")
	if _, writeErr := conn.Write(msg); writeErr != nil {
		t.Fatalf("write: %v", writeErr)
	}
	buf := make([]byte, len(msg))
	if _, readErr := io.ReadFull(conn, buf); readErr != nil {
		t.Fatalf("read: %v", readErr)
	}

	cancel()

	deadline, deadlineCancel := context.WithTimeout(context.Background(), 5*clock.Second)
	defer deadlineCancel()
	select {
	case serveErr := <-served:
		if serveErr != nil {
			t.Errorf("Serve returned error: %v", serveErr)
		}
	case <-deadline.Done():
		t.Fatal("Serve did not return within 5s of cancel with a proxied connection open")
	}
}

// TestServe_AdmitsContractGroups connects as a step container whose client
// offers one group at a time: every group of ADR-062 D2 completes the
// handshake.
func TestServe_AdmitsContractGroups(t *testing.T) {
	const sni = "peer.example.com"
	ca := newTestCA(t)
	peers := []mediator.PeerTrust{{Address: endpoint.Address{Host: sni}, Trust: testutil.AnchorTrust()}}
	_, addr, _ := startMediator(t, "groups-step", peers, ca, unreachableDialer(t))
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.PublicCertPEM()) {
		t.Fatal("failed to append CA cert to pool")
	}

	handshake := func(t *testing.T, group tls.CurveID) (tls.CurveID, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*clock.Second)
		defer cancel()
		d := &net.Dialer{}
		raw, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			t.Fatalf("dial mediator: %v", err)
		}
		conn := tls.Client(raw, &tls.Config{
			RootCAs:          pool,
			ServerName:       sni,
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{group},
		})
		defer closer.Warn(conn, "test client")
		err = conn.HandshakeContext(ctx)
		return conn.ConnectionState().CurveID, err
	}

	admitted := []tls.CurveID{
		tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768, tls.X25519MLKEM768,
		tls.CurveP384, tls.CurveP521, tls.CurveP256,
		tls.X25519,
	}
	for _, group := range admitted {
		t.Run(group.String(), func(t *testing.T) {
			got, err := handshake(t, group)
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			if got != group {
				t.Errorf("negotiated group = %s, want %s", got, group)
			}
		})
	}
}

// TestServe_RefusesUnadmittedGroup connects as a step container that offers one
// group outside the contract. The handshake ends without a certificate, and the
// mediator records the denial although crypto/tls, not the check of the
// negotiated group, refused the client.
//
// claim: C-007
func TestServe_RefusesUnadmittedGroup(t *testing.T) {
	const sni = "peer.example.com"
	ca := newTestCA(t)
	peers := []mediator.PeerTrust{{Address: endpoint.Address{Host: sni}, Trust: testutil.AnchorTrust()}}
	m, addr, _ := startMediator(t, "group-step", peers, ca, unreachableDialer(t))
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.PublicCertPEM()) {
		t.Fatal("failed to append CA cert to pool")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*clock.Second)
	defer cancel()
	d := &net.Dialer{}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("dial mediator: %v", err)
	}
	conn := tls.Client(raw, &tls.Config{
		RootCAs:          pool,
		ServerName:       sni,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	})
	defer closer.Warn(conn, "test client")
	if hsErr := conn.HandshakeContext(ctx); hsErr == nil {
		t.Error("a client that offers MLKEM1024 alone completed the handshake")
	}
	checkRefusalRecord(t, m, sni, "tls: ")
}

// TestServe_RefusesUnadmittedSuite connects twice as a step container. The
// first mediator runs under the full policy, and the client learns the suite it
// picks. The second runs under a policy without that suite: crypto/tls picks it
// again, and the mediator refuses the handshake and records why. The client may
// complete its own half before it sees the end of the connection, so the record
// decides. A mediator that accepted it would look the peer up, fail, and record
// an error instead.
//
// claim: C-007
func TestServe_RefusesUnadmittedSuite(t *testing.T) {
	const sni = "peer.example.com"
	ca := newTestCA(t)
	peers := []mediator.PeerTrust{{Address: endpoint.Address{Host: sni}, Trust: testutil.AnchorTrust()}}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.PublicCertPEM()) {
		t.Fatal("failed to append CA cert to pool")
	}
	// connect returns the suite of the connection once the mediator has closed it.
	connect := func(addr string) uint16 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*clock.Second)
		defer cancel()
		d := &net.Dialer{}
		raw, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			t.Fatalf("dial mediator: %v", err)
		}
		defer closer.Warn(raw, "test client raw")
		conn := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: sni, MinVersion: tls.VersionTLS13})
		if hsErr := conn.HandshakeContext(ctx); hsErr != nil {
			t.Logf("client handshake: %v", hsErr)
			return 0
		}
		var buf [1]byte
		if _, readErr := conn.Read(buf[:]); readErr == nil {
			t.Error("the mediator sent data without an upstream")
		}
		return conn.ConnectionState().CipherSuite
	}

	full, addr, _ := startMediator(t, "full-step", peers, ca, unreachableDialer(t))
	picked := tls.CipherSuiteName(connect(addr))
	if recs := full.Records(); len(recs) != 1 || recs[0].Decision != mediator.DecisionError {
		t.Fatalf("records under the full policy = %+v, want one failed upstream", recs)
	}

	policy := endpoint.FullAlgorithmPolicy()
	policy.TLS13CipherSuite = slices.DeleteFunc(policy.TLS13CipherSuite, func(suite endpoint.TLS13CipherSuite) bool {
		return string(suite) == picked
	})
	narrowed, addr, _ := startMediator(t, "narrowed-step", peers, ca, dialerWith(t, policy))
	connect(addr)
	checkRefusalRecord(t, narrowed, sni, "cipher suite "+picked+" is not admitted")
}

// checkRefusalRecord waits for the first record of m and asserts that it is the
// only one, a denial of the client for sni whose error contains want.
func checkRefusalRecord(t *testing.T, m *mediator.Mediator, sni, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*clock.Second)
	defer cancel()
	recs := waitForRecords(ctx, m, 1)
	if len(recs) != 1 {
		t.Fatalf("records = %+v, want one", recs)
	}
	if rec := recs[0]; rec.Decision != mediator.DecisionDenied || rec.SNI != sni || !strings.Contains(rec.Err, want) {
		t.Errorf("record = %+v, want a denial for %s with %q", rec, sni, want)
	}
}
