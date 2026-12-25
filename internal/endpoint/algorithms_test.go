package endpoint_test

import (
	"crypto/tls"
	"slices"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/endpoint"
)

// TestSSHOrder checks every list of SSH algorithms against the tiers of ADR-062
// D1, written out here apart from the contract, and against what x/crypto
// implements. x/crypto counts hmac-sha1 among its supported algorithms, so
// SHA-1 is checked by name as well.
//
// claim: C-008
// claim: C-010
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
			got:  endpoint.WireNames(endpoint.SSHKeyExchangeOrder()),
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
			got:  endpoint.WireNames(endpoint.SSHCipherOrder()),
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
			got:  endpoint.WireNames(endpoint.SSHMACOrder()),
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
			got:       endpoint.WireNames(endpoint.SSHSignatureAlgorithmOrder()),
			tiers:     signature,
			supported: supported.HostKeys,
			insecure:  insecure.HostKeys,
		},
		{
			name:      "signature algorithm of a client key",
			got:       endpoint.WireNames(endpoint.SSHSignatureAlgorithmOrder()),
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

// TestSSHSignatureAlgorithm_KeyType checks the key type of every admitted
// algorithm.
func TestSSHSignatureAlgorithm_KeyType(t *testing.T) {
	want := map[endpoint.SSHSignatureAlgorithm]endpoint.HostKeyType{
		endpoint.SSHSignatureAlgorithmSshMldsa87:        endpoint.HostKeyTypeSshMldsa87,
		endpoint.SSHSignatureAlgorithmSshMldsa65:        endpoint.HostKeyTypeSshMldsa65,
		endpoint.SSHSignatureAlgorithmSshMldsa44Ed25519: endpoint.HostKeyTypeSshMldsa44Ed25519,
		endpoint.SSHSignatureAlgorithmSshMldsa44:        endpoint.HostKeyTypeSshMldsa44,
		endpoint.SSHSignatureAlgorithmEcdsaSha2Nistp521: endpoint.HostKeyTypeEcdsaSha2Nistp521,
		endpoint.SSHSignatureAlgorithmEcdsaSha2Nistp384: endpoint.HostKeyTypeEcdsaSha2Nistp384,
		endpoint.SSHSignatureAlgorithmEcdsaSha2Nistp256: endpoint.HostKeyTypeEcdsaSha2Nistp256,
		endpoint.SSHSignatureAlgorithmSshEd25519:        endpoint.HostKeyTypeSshEd25519,
		endpoint.SSHSignatureAlgorithmRsaSha2512:        endpoint.HostKeyTypeSshRsa,
		endpoint.SSHSignatureAlgorithmRsaSha2256:        endpoint.HostKeyTypeSshRsa,
	}
	for _, algo := range endpoint.SSHSignatureAlgorithmOrder() {
		if got := algo.KeyType(); got != want[algo] {
			t.Errorf("%s.KeyType() = %q, want %q", algo, got, want[algo])
		}
	}
}

func TestSSHSignatureAlgorithmsOf(t *testing.T) {
	tests := []struct {
		name  string
		types []endpoint.HostKeyType
		want  []string
	}{
		{name: "no type"},
		{name: "a type outside the contract", types: []endpoint.HostKeyType{"ssh-dss"}},
		{name: "RSA", types: []endpoint.HostKeyType{endpoint.HostKeyTypeSshRsa}, want: []string{"rsa-sha2-512", "rsa-sha2-256"}},
		{
			name:  "the order of the contract, not of the types",
			types: []endpoint.HostKeyType{endpoint.HostKeyTypeSshRsa, endpoint.HostKeyTypeSshEd25519, endpoint.HostKeyTypeEcdsaSha2Nistp384},
			want:  []string{"ecdsa-sha2-nistp384", "ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := endpoint.SSHSignatureAlgorithmsOf(endpoint.SSHSignatureAlgorithmOrder(), tc.types...); !slices.Equal(got, tc.want) {
				t.Errorf("SSHSignatureAlgorithmsOf(%q) = %q, want %q", tc.types, got, tc.want)
			}
		})
	}
	t.Run("narrowed", func(t *testing.T) {
		admitted := []endpoint.SSHSignatureAlgorithm{endpoint.SSHSignatureAlgorithmSshEd25519, endpoint.SSHSignatureAlgorithmRsaSha2256}
		got := endpoint.SSHSignatureAlgorithmsOf(admitted, endpoint.HostKeyTypeSshRsa, endpoint.HostKeyTypeEcdsaSha2Nistp384)
		if want := []string{"rsa-sha2-256"}; !slices.Equal(got, want) {
			t.Errorf("SSHSignatureAlgorithmsOf = %q, want %q", got, want)
		}
	})
}

// TestTLSCipherSuiteOrder checks both lists of TLS cipher suites against the
// tiers of ADR-062 D2, written out here apart from the contract, and against
// the suites crypto/tls implements and does not mark insecure. crypto/tls
// counts suites with CBC among those, so the names are checked as well.
//
// claim: C-008
// claim: C-010
func TestTLSCipherSuiteOrder(t *testing.T) {
	tests := []struct {
		name    string
		prefix  string
		got     []string
		tiers   [][]string
		version uint16
	}{
		{
			name:   "TLS 1.2",
			prefix: "TLS_ECDHE_",
			got:    endpoint.WireNames(endpoint.TLS12CipherSuiteOrder()),
			tiers: [][]string{
				{},
				{
					"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
					"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				},
				{"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"},
			},
			version: tls.VersionTLS12,
		},
		{
			name:   "TLS 1.3",
			prefix: "TLS_",
			got:    endpoint.WireNames(endpoint.TLS13CipherSuiteOrder()),
			tiers: [][]string{
				{},
				{"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"},
				{"TLS_CHACHA20_POLY1305_SHA256"},
			},
			version: tls.VersionTLS13,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if want := slices.Concat(tc.tiers...); !slices.Equal(tc.got, want) {
				t.Errorf("order = %q, want %q", tc.got, want)
			}
			for _, name := range tc.got {
				if !slices.ContainsFunc(tls.CipherSuites(), func(s *tls.CipherSuite) bool {
					return s.Name == name && slices.Equal(s.SupportedVersions, []uint16{tc.version})
				}) {
					t.Errorf("crypto/tls lists no secure suite %q for %s alone", name, tc.name)
				}
				if !strings.HasPrefix(name, tc.prefix) || strings.Contains(name, "CBC") {
					t.Errorf("%q uses CBC or has no forward secrecy", name)
				}
			}
		})
	}
}

// TestTLSGroupOrder checks the groups against the tiers of ADR-062 D2.
//
// claim: C-010
func TestTLSGroupOrder(t *testing.T) {
	want := slices.Concat(
		[]string{"SecP384r1MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768"},
		[]string{"secp384r1", "secp521r1", "secp256r1"},
		[]string{"x25519"},
	)
	if got := endpoint.WireNames(endpoint.TLSGroupOrder()); !slices.Equal(got, want) {
		t.Errorf("order = %q, want %q", got, want)
	}
}
