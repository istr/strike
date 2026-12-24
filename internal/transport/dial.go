package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"github.com/istr/strike/internal/closer"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/primitive"
)

// ConnectionIdentity captures the verified peer identity from
// a TLS handshake. Every TLS connection strike establishes
// (DoT resolver, TLS mediator upstream, controller direct
// calls) records this; the captured material flows into deploy
// attestations and audit records.
type ConnectionIdentity struct {
	// LeafFingerprint is the SHA-256 fingerprint of the leaf
	// certificate, formatted as "sha256:<64 lowercase hex>".
	// Empty when PeerCertificates is empty.
	LeafFingerprint primitive.Digest

	// PeerAddress is the verified identity and port the connection
	// was established to, as recorded by DialResolved.
	PeerAddress endpoint.Address

	// DialedAddr is the address and port the socket actually connected
	// to. Routing and identity are two values (RFC 8310 section 3), and
	// this is the routing half: for a resolver dial PeerAddress carries
	// the authentication domain name while this carries the declared IP.
	DialedAddr netip.AddrPort

	// PeerCertificates is the certificate chain presented by
	// the peer during the handshake. Index 0 is the leaf cert.
	// Empty if no certs were presented (which would have caused
	// verification to fail; this field is for post-success
	// inspection). Kept out of JSON: the run state is logged as JSON
	// and every record that leaves the process carries the leaf
	// fingerprint instead, so a serialized chain only floods the log.
	PeerCertificates []*x509.Certificate `json:"-"`

	// TLSVersion is the negotiated TLS version. External-peer hops
	// (DoT resolver, mediator upstream) floor at TLS 1.2 and prefer
	// 1.3; controlled hops (engine, mediator client) remain 1.3.
	// See the peer-TLS-floor ADR.
	TLSVersion uint16

	// CipherSuite is the negotiated cipher suite. TLS 1.3 has
	// a fixed set of AEAD suites; the field records which one.
	CipherSuite uint16
}

// VerifiedConn is a TLS connection whose peer has been verified
// against a declared trust anchor. Identity is captured at
// handshake time and is available via Identity(); the underlying
// verified connection is available via Conn().
type VerifiedConn struct {
	conn     *tls.Conn
	resolved []netip.Addr // the DoT answers the dial chose from; nil for a dial by address
	identity ConnectionIdentity
}

// Identity returns the connection identity captured at handshake.
func (c *VerifiedConn) Identity() ConnectionIdentity {
	return c.identity
}

// Resolved returns the addresses the lane's DoT resolver returned for the
// peer name when the connection was dialed by name (DialPeer), nil otherwise.
func (c *VerifiedConn) Resolved() []netip.Addr {
	return c.resolved
}

// Conn returns the underlying verified TLS connection.
func (c *VerifiedConn) Conn() net.Conn {
	return c.conn
}

// BuildTLSConfig produces a *tls.Config that verifies a peer
// against the supplied endpoint.Certificate, with the suites and groups
// policy admits. Minimum TLS 1.2 (external peers such as public
// registries are not always 1.3-capable; see the peer-TLS-floor ADR);
// TLS 1.3 is preferred and used whenever the peer supports it. No
// caller-facing options; the returned config is wired for exactly the
// trust mode declared.
//
// The declared certificate is the sole root in both modes, so Go checks the
// validity window, the server name and the key usage in both. In leaf mode
// the presented leaf must also equal the declared certificate byte for byte:
// a certificate the declared one issued is rejected. Leaf mode relies on Go
// accepting a certificate that is itself in the root pool; if Go stops doing
// so, the handshake fails (ADR-056, amendment 2026-12-13).
func BuildTLSConfig(trust endpoint.Certificate, policy endpoint.AlgorithmPolicy) (*tls.Config, error) {
	anchor, err := trust.Parse()
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(anchor)
	config, err := TLSConfig(policy)
	if err != nil {
		return nil, err
	}
	config.RootCAs = pool
	switch trust.Mode {
	case endpoint.CertificateModeLeaf:
		config.VerifyConnection = makeLeafVerifier(anchor.Raw, config.VerifyConnection)
	case endpoint.CertificateModeRootca:
	default:
		return nil, fmt.Errorf("transport: unknown trust mode: %q", trust.Mode)
	}
	return config, nil
}

// DialResolved opens a verified TLS connection to an already-resolved
// address, under the algorithm policy of d, and verifies the presented
// certificate against serverName. It asks no resolver.
//
// Routing and identity are two parameters, not one. A name cannot be
// passed as the destination: the parameter type is what enforces that,
// so no DNS-based routing decision can be taken here and none can be
// taken by the standard library on this path either. Callers that hold
// a name resolve it through the lane's declared resolver first --
// DialPeer does exactly that and is the usual entry point.
//
// serverName is required. It is sent as the SNI extension when it is a
// hostname and suppressed when it is an address literal (RFC 6066), and
// it is the reference identifier the certificate is verified against in
// both cases. An empty serverName is an error rather than a silent
// downgrade to an unverified name.
//
// The context governs the dial timeout; pass a context with a deadline
// if a timeout is desired.
func (d *Dialer) DialResolved(ctx context.Context, dst netip.AddrPort, serverName primitive.Host, trust endpoint.Certificate) (*VerifiedConn, error) {
	return d.dialVerified(ctx, dst, serverName, trust, nil)
}

// dialVerified is DialResolved plus the session cache the DoT resolver dial
// supplies. A nil cache is the peer case: Go then neither offers nor accepts
// a session ticket, which is the correct default for a peer no RFC obliges to
// resume. The resolver passes its dialer-owned cache, which is what satisfies
// RFC 8310 section 9's resumption-without-server-side-state requirement.
func (d *Dialer) dialVerified(ctx context.Context, dst netip.AddrPort, serverName primitive.Host, trust endpoint.Certificate, sessions tls.ClientSessionCache) (*VerifiedConn, error) {
	if serverName == "" {
		return nil, errors.New("transport: dial requires a verification name")
	}
	config, err := BuildTLSConfig(trust, d.policy)
	if err != nil {
		return nil, err
	}
	config.ServerName = serverName.String()
	config.ClientSessionCache = sessions

	raw, err := DialTCP(ctx, dst)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, config)
	if hsErr := conn.HandshakeContext(ctx); hsErr != nil {
		closer.Warn(raw, "transport: raw conn (handshake error)")
		return nil, fmt.Errorf("transport: handshake %s: %w", serverName, hsErr)
	}

	port := primitive.Port(dst.Port())
	addr := endpoint.Address{Host: serverName, Port: &port}
	identity := CaptureIdentity(conn.ConnectionState(), addr, dst)
	return &VerifiedConn{conn: conn, identity: identity}, nil
}

// makeLeafVerifier returns a VerifyConnection callback that succeeds iff check,
// the callback it replaces, does and the leaf certificate's DER bytes equal the
// declared anchor's. Go calls it on every connection, resumed ones included,
// once its own verification has passed.
func makeLeafVerifier(expected []byte, check func(tls.ConnectionState) error) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if err := check(state); err != nil {
			return err
		}
		if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, expected) {
			return errors.New("transport: peer certificate does not match the declared leaf anchor")
		}
		return nil
	}
}

// CaptureIdentity extracts the connection identity from a
// completed TLS handshake. The addr parameter populates
// PeerAddress (the verified identity and its port); dialed
// populates DialedAddr (the address the socket connected to).
func CaptureIdentity(state tls.ConnectionState, addr endpoint.Address, dialed netip.AddrPort) ConnectionIdentity {
	id := ConnectionIdentity{
		PeerCertificates: state.PeerCertificates,
		TLSVersion:       state.Version,
		CipherSuite:      state.CipherSuite,
		PeerAddress:      addr,
		DialedAddr:       dialed,
	}
	if len(state.PeerCertificates) > 0 {
		sum := sha256.Sum256(state.PeerCertificates[0].Raw)
		id.LeafFingerprint = primitive.DigestFromHex(hex.EncodeToString(sum[:]))
	}
	return id
}

// DialUnixSocket opens a validated connection to a Unix-domain
// socket. The path is resolved via EvalSymlinks, checked to be
// a socket (ModeSocket), and verified to be owned by the
// current user (uid match). Returns a *net.UnixConn connected
// to the resolved path.
//
// Error strings intentionally omit the path to avoid leaking
// host filesystem layout in logs or error chains.
func DialUnixSocket(ctx context.Context, path string) (*net.UnixConn, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("transport: resolve unix socket: %w", err)
	}
	info, err := os.Lstat(resolved)
	if err != nil {
		return nil, fmt.Errorf("transport: stat unix socket: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return nil, errors.New("transport: path is not a unix socket")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errors.New("transport: cannot determine socket owner")
	}
	if int64(st.Uid) != int64(os.Getuid()) {
		return nil, errors.New("transport: unix socket owner does not match current user")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", resolved)
	if err != nil {
		return nil, fmt.Errorf("transport: dial unix socket: %w", err)
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		closer.Warn(conn, "transport: non-unix conn cleanup")
		return nil, errors.New("transport: dialer returned non-unix connection")
	}
	return uc, nil
}

// DialTCP opens a TCP connection to dst, a resolved IP address and
// port. A name cannot be passed: callers resolve through the lane's
// DoT resolver first, so no DNS-based routing happens outside it. The
// parameter type is what enforces that, so there is no hostname case
// to reject here; an address that is not set and a zero port are.
//
// The connection carries no peer verification. DialResolved adds TLS
// to it; the capsule adds SSH, whose host key it pins.
func DialTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	if !dst.IsValid() || dst.Port() == 0 {
		return nil, errors.New("transport: dial requires a resolved address and port")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", dst.String())
	if err != nil {
		return nil, fmt.Errorf("transport: dial tcp: %w", err)
	}
	return conn, nil
}
