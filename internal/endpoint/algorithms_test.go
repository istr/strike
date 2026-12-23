package endpoint_test

import (
	"slices"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/endpoint"
)

// texts returns the values of list as x/crypto takes them.
func texts[T ~string](list []T) []string {
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = string(v)
	}
	return out
}

// TestSSHOrder checks every list of SSH algorithms against the tiers of ADR-062
// D1, written out here apart from the contract, and against what x/crypto
// implements. x/crypto counts hmac-sha1 among its supported algorithms, so
// SHA-1 is checked by name as well.
func TestSSHOrder(t *testing.T) {
	supported, insecure := gossh.SupportedAlgorithms(), gossh.InsecureAlgorithms()
	signature := [][]string{
		{"ssh-mldsa-87", "ssh-mldsa-65", "ssh-mldsa44-ed25519", "ssh-mldsa-44"},
		{"ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256"},
		{"ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"},
	}
	tests := []struct {
		name      string
		got       []string
		tiers     [][]string
		supported []string
		insecure  []string
	}{
		{
			name: "key exchange",
			got:  texts(endpoint.SSHKeyExchangeOrder()),
			tiers: [][]string{
				{"mlkem768x25519-sha256"},
				{"ecdh-sha2-nistp521", "ecdh-sha2-nistp384", "diffie-hellman-group16-sha512", "ecdh-sha2-nistp256"},
				{"curve25519-sha256"},
			},
			supported: supported.KeyExchanges,
			insecure:  insecure.KeyExchanges,
		},
		{
			name: "cipher",
			got:  texts(endpoint.SSHCipherOrder()),
			tiers: [][]string{
				{},
				{"aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr", "aes192-ctr", "aes128-ctr"},
				{"chacha20-poly1305@openssh.com"},
			},
			supported: supported.Ciphers,
			insecure:  insecure.Ciphers,
		},
		{
			name: "MAC",
			got:  texts(endpoint.SSHMACOrder()),
			tiers: [][]string{
				{},
				{"hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-256"},
				{},
			},
			supported: supported.MACs,
			insecure:  insecure.MACs,
		},
		{
			name:      "signature algorithm of a host key",
			got:       texts(endpoint.SSHSignatureAlgorithmOrder()),
			tiers:     signature,
			supported: supported.HostKeys,
			insecure:  insecure.HostKeys,
		},
		{
			name:      "signature algorithm of a client key",
			got:       texts(endpoint.SSHSignatureAlgorithmOrder()),
			tiers:     signature,
			supported: supported.PublicKeyAuths,
			insecure:  insecure.PublicKeyAuths,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if want := slices.Concat(tc.tiers...); !slices.Equal(tc.got, want) {
				t.Errorf("order = %q, want %q", tc.got, want)
			}
			for _, algo := range tc.got {
				if !slices.Contains(tc.supported, algo) {
					t.Errorf("x/crypto does not support %q", algo)
				}
				if slices.Contains(tc.insecure, algo) {
					t.Errorf("x/crypto marks %q insecure", algo)
				}
				if strings.Contains(algo, "sha1") || algo == gossh.KeyAlgoRSA || strings.Contains(algo, "dss") {
					t.Errorf("%q signs or hashes with SHA-1 or DSA", algo)
				}
			}
		})
	}
}

// TestSSHOrderIsCopied checks that a caller that changes a list changes its own
// copy.
func TestSSHOrderIsCopied(t *testing.T) {
	list := endpoint.SSHCipherOrder()
	want := list[0]
	list[0] = "changed"
	if got := endpoint.SSHCipherOrder()[0]; got != want {
		t.Errorf("first cipher after a change to another copy = %q, want %q", got, want)
	}
}
