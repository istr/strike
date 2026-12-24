package container

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"

	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/primitive"
	nettransport "github.com/istr/strike/internal/transport"
)

// TLSConfig holds paths for TLS configuration.
//
// For TCP connections, if CAFile is set the specified CA is used exclusively
// (pinned mode). If CAFile is empty, the system CA store is used as fallback.
// CertFile and KeyFile are optional (mutual TLS). The paths come from
// CONTAINER_TLS_CA, CONTAINER_TLS_CERT and CONTAINER_TLS_KEY, which
// internal/config parses when strike starts.
type TLSConfig struct {
	CAFile   string
	CertFile string
	KeyFile  string
}

// IsPinned returns true if an explicit CA file is configured.
// When false, the system CA store is used.
func (c TLSConfig) IsPinned() bool {
	return c.CAFile != ""
}

// HasClientCert returns true if both client cert and key are configured.
func (c TLSConfig) HasClientCert() bool {
	return c.CertFile != "" && c.KeyFile != ""
}

// Configure sets the TLS configuration of t: the suites and groups policy
// admits (ADR-062 D2) with TLS 1.3 as the minimum version. If CAFile is set,
// only that CA is trusted (pinned mode). Otherwise the system CA store is used.
// Client authentication is added only if CertFile and KeyFile are both set.
func (c TLSConfig) Configure(t *http.Transport, policy endpoint.AlgorithmPolicy) error {
	cfg, err := nettransport.TLSConfig(policy)
	if err != nil {
		return err
	}
	cfg.MinVersion = tls.VersionTLS13

	if c.CAFile != "" {
		// Explicit CA -- exclusive pool (pinned mode).
		caCert, readErr := os.ReadFile(c.CAFile)
		if readErr != nil {
			return fmt.Errorf("read CA certificate: %w", readErr)
		}
		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(caCert) {
			return fmt.Errorf("no valid certificates found in %s", c.CAFile)
		}
		cfg.RootCAs = caPool
	}
	// else: cfg.RootCAs remains nil -- Go uses system CA store.

	if c.HasClientCert() {
		cert, certErr := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if certErr != nil {
			return fmt.Errorf("load client certificate: %w", certErr)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}

	t.TLSClientConfig = cfg
	return nil
}

// CertFingerprint computes the SHA-256 fingerprint of a DER-encoded
// certificate. Returns "sha256:<hex>".
func CertFingerprint(cert *x509.Certificate) primitive.Digest {
	sum := sha256.Sum256(cert.Raw)
	return primitive.DigestFromHex(hex.EncodeToString(sum[:]))
}

// TLSIdentity holds the cryptographic identity information captured from
// a TLS connection. Populated after the first successful API call.
type TLSIdentity struct {
	// ServerFingerprint is the SHA-256 fingerprint of the engine's leaf
	// certificate. Always set for TCP connections.
	ServerFingerprint primitive.Digest

	// ServerSubject is the Subject CN of the engine's certificate.
	ServerSubject string

	// ServerIssuer is the Issuer CN of the engine's certificate.
	ServerIssuer string

	// ClientFingerprint is the SHA-256 fingerprint of the controller's
	// certificate. Empty if mTLS is not configured.
	ClientFingerprint primitive.Digest

	// ClientSubject is the Subject CN of the controller's certificate.
	// Empty if mTLS is not configured.
	ClientSubject string

	// Mutual is true if both sides presented certificates.
	Mutual bool
}
