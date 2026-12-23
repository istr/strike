// Package endpoint holds the concept-tier value types for the external network
// endpoints strike contacts. The TLS trust anchor and the SSH host key are both
// generated into endpoint.gen.go; this file carries the behaviors the
// generator cannot express. Of strike's own packages it depends only on
// primitive.
package endpoint

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/primitive"
)

// minRSABits is the least size of an RSA key in SSH, the host key of a peer and
// the key strike authenticates itself with alike (ADR-062, amendment
// 2026-12-23).
const minRSABits = 3000

// Parse decodes the anchor into an X.509 certificate. Base64 and DER are
// decoded here and nowhere else, so the leaf comparison in transport and the
// mode reconciliation in lane read the same bytes the same way (ADR-056 D7).
func (c Certificate) Parse() (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(c.Cert.String())
	if err != nil {
		return nil, fmt.Errorf("endpoint: trust anchor is not standard base64: %w", err)
	}
	cert, parseErr := x509.ParseCertificate(der)
	if parseErr != nil {
		return nil, fmt.Errorf("endpoint: trust anchor is not a DER certificate: %w", parseErr)
	}
	return cert, nil
}

// CertificateFromDER is the inverse of Parse: it wraps a DER certificate as a
// declared anchor in the given mode. Callers that hold a certificate -- a test
// that just minted one, a reader of the harness PKI -- go through here rather
// than encoding the body themselves, so the encoding lives in one place on
// both sides.
func CertificateFromDER(der []byte, mode CertificateMode) Certificate {
	return Certificate{
		Mode: mode,
		Cert: primitive.Base64(base64.StdEncoding.EncodeToString(der)),
	}
}

// KnownHostsLine renders the host key as an OpenSSH known_hosts entry body:
// the key type, a space, and the base64-encoded public key.
func (k HostKey) KnownHostsLine() string {
	return string(k.KeyType) + " " + k.Key.String()
}

// Parse decodes the host key into an SSH public key and checks that the type
// its blob carries is the declared keyType, and that an RSA key has at least
// minRSABits. Base64 and the SSH wire form are decoded here, at the lane parse,
// as Certificate.Parse decodes a TLS anchor (ADR-038, amendment 2026-12-20).
func (k HostKey) Parse() (ssh.PublicKey, error) {
	blob, err := base64.StdEncoding.DecodeString(k.Key.String())
	if err != nil {
		return nil, fmt.Errorf("endpoint: host key is not standard base64: %w", err)
	}
	pub, parseErr := ssh.ParsePublicKey(blob)
	if parseErr != nil {
		return nil, fmt.Errorf("endpoint: host key is not an SSH public key: %w", parseErr)
	}
	if pub.Type() != string(k.KeyType) {
		return nil, fmt.Errorf("endpoint: host key carries type %q, keyType declares %q", pub.Type(), k.KeyType)
	}
	if sizeErr := CheckRSASize(pub); sizeErr != nil {
		return nil, sizeErr
	}
	return pub, nil
}

// CheckRSASize rejects an RSA key with fewer than minRSABits and accepts every
// other key. x/crypto bounds the size of an RSA key only from above.
func CheckRSASize(pub ssh.PublicKey) error {
	wrapped, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return nil
	}
	key, ok := wrapped.CryptoPublicKey().(*rsa.PublicKey)
	if ok && key.N.BitLen() < minRSABits {
		return fmt.Errorf("endpoint: RSA key has %d bits, want at least %d", key.N.BitLen(), minRSABits)
	}
	return nil
}
