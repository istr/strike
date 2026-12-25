package lane_test

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestParse_PeersAccept runs every valid_*.yaml fixture under
// testdata/peers/ through the parse and the lane validation. The fixture
// list is defined by glob, so adding a new valid_<feature>.yaml
// automatically extends coverage.
func TestParse_PeersAccept(t *testing.T) {
	matches, err := filepath.Glob("testdata/peers/valid_*.yaml")
	if err != nil {
		t.Fatalf("glob valid fixtures: %v", err)
	}
	if len(matches) == 0 {
		t.Fatal("no valid_*.yaml fixtures found under testdata/peers/")
	}

	for _, path := range matches {
		t.Run(filepath.Base(path), func(t *testing.T) {
			if err := parseAndValidate(t, path); err != nil {
				t.Errorf("parse and validate %s: unexpected error: %v", path, err)
			}
		})
	}
}

// TestParse_PeersReject exercises every invalid_*.yaml fixture and
// asserts that the parse error contains a feature-specific substring.
// Each entry pairs a fixture filename with one substring; the
// substring is intentionally short and tied to the constraint that
// must be violated, not to a particular CUE error rendering.
func TestParse_PeersReject(t *testing.T) {
	tests := []struct {
		fixture      string
		wantContains string
	}{
		{"invalid_https_empty_host.yaml", "host"},
		{"invalid_https_no_trust.yaml", "trust"},
		{"invalid_https_unknown_mode.yaml", "mode"},
		{"invalid_https_not_self_signed.yaml", "self-signed"},
		{"invalid_https_ca_false.yaml", "CA:FALSE"},
		{"invalid_https_cert_not_der.yaml", "DER certificate"},
		{"invalid_https_cert_not_base64.yaml", "trust.cert"},
		{"invalid_https_uppercase_host.yaml", "host"},
		{"invalid_https_underscore_host.yaml", "host"},
		{"invalid_missing_resolver.yaml", "resolver"},
		{"invalid_missing_oidc.yaml", "oidc"},
		{"invalid_peer_unknown_type.yaml", "type"},
		{"invalid_resolver_ip_is_hostname.yaml", "ip"},
		{"invalid_resolver_ip_not_parseable.yaml", "ip"},
		{"invalid_resolver_ip_not_canonical.yaml", "not canonical"},
		{"invalid_resolver_adn_is_ip.yaml", "adn"},
		{"invalid_resolver_leaf_trust.yaml", "rootca"},
		{"invalid_ssh_invalid_key_type.yaml", "keyType"},
		{"invalid_ssh_key_not_ssh_key.yaml", "not an SSH public key"},
		{"invalid_ssh_key_type_mismatch.yaml", "carries type"},
		{"invalid_ssh_rsa_key_too_short.yaml", "RSA key has 2048 bits"},
		{"invalid_ssh_key_with_pem_armor.yaml", "key"},
		{"invalid_ssh_hashed_known_hosts.yaml", "key"},
		{"invalid_ssh_capture_peer.yaml", `step "deploy" capture "probe" peer "git.example.com": ssh peers of a capture are not yet implemented`},
	}

	// Sanity: every invalid_*.yaml on disk must be in the table.
	matches, err := filepath.Glob("testdata/peers/invalid_*.yaml")
	if err != nil {
		t.Fatalf("glob invalid fixtures: %v", err)
	}
	have := map[string]bool{}
	for _, m := range matches {
		have[filepath.Base(m)] = true
	}
	for _, tc := range tests {
		delete(have, tc.fixture)
	}
	if len(have) > 0 {
		t.Errorf("invalid fixtures on disk not covered by table: %v", have)
	}

	for _, tc := range tests {
		t.Run(tc.fixture, func(t *testing.T) {
			path := filepath.Join("testdata", "peers", tc.fixture)
			err := parseAndValidate(t, path)
			if err == nil {
				t.Fatalf("validate(%s): expected error, got nil", path)
			}
			if !strings.Contains(err.Error(), tc.wantContains) {
				t.Errorf("validate(%s): error %q does not contain %q",
					path, err.Error(), tc.wantContains)
			}
		})
	}
}
