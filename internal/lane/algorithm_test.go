package lane_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/lane"
)

// writeAlgorithmLane writes the valid lane with one SSH peer, whose only host
// key is an Ed25519 key, with the field algorithm set to declared, and returns
// its path. An empty declared leaves the field out.
func writeAlgorithmLane(t *testing.T, declared string) string {
	t.Helper()
	raw, err := nonEmptyListBases.ReadFile("testdata/peers/valid_ssh_known_hosts.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if declared != "" {
		raw = append([]byte("algorithm: "+declared+"\n"), raw...)
	}
	path := filepath.Join(t.TempDir(), "lane.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestParse_Algorithm checks that the policy of a parsed lane admits what its
// field algorithm names, and everything when the field is absent.
func TestParse_Algorithm(t *testing.T) {
	tests := []struct {
		name     string
		declared string
		cipher   []string
		group    []string
	}{
		{
			name:   "absent",
			cipher: endpoint.WireNames(endpoint.SSHCipherOrder()),
			group:  endpoint.WireNames(endpoint.TLSGroupOrder()),
		},
		{
			name:     "SSH alone",
			declared: "{ssh: {cipher: [aes128-ctr, aes256-ctr]}}",
			cipher:   []string{"aes256-ctr", "aes128-ctr"},
			group:    endpoint.WireNames(endpoint.TLSGroupOrder()),
		},
		{
			name:     "both",
			declared: "{ssh: {cipher: [aes256-ctr], hostKey: [ssh-ed25519]}, tls: {group: [secp384r1]}}",
			cipher:   []string{"aes256-ctr"},
			group:    []string{"secp384r1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeAlgorithmLane(t, tt.declared)
			if err := parseAndValidate(t, path); err != nil {
				t.Fatalf("parse and validate: %v", err)
			}
			p, _, _, err := lane.Parse(mustFilePath(t, path))
			if err != nil {
				t.Fatal(err)
			}
			policy := p.Algorithm.Policy()
			if got := endpoint.WireNames(policy.SSHCipher); !slices.Equal(got, tt.cipher) {
				t.Errorf("ciphers = %q, want %q", got, tt.cipher)
			}
			if got := endpoint.WireNames(policy.TLSGroup); !slices.Equal(got, tt.group) {
				t.Errorf("groups = %q, want %q", got, tt.group)
			}
		})
	}
}

// TestParse_AlgorithmReject checks that the schema rejects a declaration that
// says nothing, says something twice, or names a value or a field strike does
// not know.
func TestParse_AlgorithmReject(t *testing.T) {
	tests := []struct {
		name     string
		declared string
		want     string
	}{
		{name: "empty", declared: "{}", want: "algorithm"},
		{name: "empty protocol", declared: "{ssh: {}}", want: "ssh"},
		{name: "empty list", declared: "{ssh: {cipher: []}}", want: "cipher"},
		{name: "duplicate", declared: "{ssh: {cipher: [aes256-ctr, aes128-ctr, aes256-ctr]}}", want: "cipher"},
		{name: "duplicate TLS group", declared: "{tls: {group: [secp384r1, secp384r1]}}", want: "group"},
		{name: "value outside the contract", declared: "{ssh: {cipher: [aes128-cbc]}}", want: "cipher"},
		{name: "unknown field", declared: "{ssh: {compression: [none]}}", want: "compression"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, _, err := lane.Parse(mustFilePath(t, writeAlgorithmLane(t, tt.declared)))
			if err == nil || !strings.Contains(err.Error(), "validation:") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Parse = %v, want a schema rejection that names %s", err, tt.want)
			}
		})
	}
}

// TestValidateLane_HostKeyAlgorithm checks a lane whose SSH peer declares an
// Ed25519 host key alone: it is rejected when its host key list admits no
// algorithm for that key, and the error names the peer and the field.
//
// claim: C-009
func TestValidateLane_HostKeyAlgorithm(t *testing.T) {
	err := parseAndValidate(t, writeAlgorithmLane(t, "{ssh: {hostKey: [ecdsa-sha2-nistp384, rsa-sha2-512]}}"))
	if err == nil || !strings.Contains(err.Error(), "git.example.com") || !strings.Contains(err.Error(), "algorithm.ssh.hostKey admits no algorithm") {
		t.Errorf("err = %v, want one that names the peer and algorithm.ssh.hostKey", err)
	}
	if err := parseAndValidate(t, writeAlgorithmLane(t, "{ssh: {hostKey: [ecdsa-sha2-nistp384, ssh-ed25519]}}")); err != nil {
		t.Errorf("err = %v, want none for a list with the algorithm of the declared key", err)
	}
}
