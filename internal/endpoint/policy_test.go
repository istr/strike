package endpoint_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/istr/strike/internal/endpoint"
)

// TestFullAlgorithmPolicy checks that the full policy holds every list of the
// contract, in its order, and passes Check.
func TestFullAlgorithmPolicy(t *testing.T) {
	policy := endpoint.FullAlgorithmPolicy()
	if err := policy.Check(); err != nil {
		t.Errorf("Check = %v, want no error", err)
	}
	signature := endpoint.WireNames(endpoint.SSHSignatureAlgorithmOrder())
	for _, list := range []struct {
		name string
		got  []string
		want []string
	}{
		{"SSHKeyExchange", endpoint.WireNames(policy.SSHKeyExchange), endpoint.WireNames(endpoint.SSHKeyExchangeOrder())},
		{"SSHCipher", endpoint.WireNames(policy.SSHCipher), endpoint.WireNames(endpoint.SSHCipherOrder())},
		{"SSHMAC", endpoint.WireNames(policy.SSHMAC), endpoint.WireNames(endpoint.SSHMACOrder())},
		{"SSHHostKey", endpoint.WireNames(policy.SSHHostKey), signature},
		{"SSHClientKey", endpoint.WireNames(policy.SSHClientKey), signature},
		{"TLS12CipherSuite", endpoint.WireNames(policy.TLS12CipherSuite), endpoint.WireNames(endpoint.TLS12CipherSuiteOrder())},
		{"TLS13CipherSuite", endpoint.WireNames(policy.TLS13CipherSuite), endpoint.WireNames(endpoint.TLS13CipherSuiteOrder())},
		{"TLSGroup", endpoint.WireNames(policy.TLSGroup), endpoint.WireNames(endpoint.TLSGroupOrder())},
	} {
		if !slices.Equal(list.got, list.want) {
			t.Errorf("%s = %q, want %q", list.name, list.got, list.want)
		}
	}
}

// TestAlgorithmPolicy_Check empties one list at a time: Check names the list
// that admits nothing.
func TestAlgorithmPolicy_Check(t *testing.T) {
	tests := []struct {
		empty func(*endpoint.AlgorithmPolicy)
		want  string
	}{
		{want: "SSH key exchange", empty: func(p *endpoint.AlgorithmPolicy) { p.SSHKeyExchange = nil }},
		{want: "SSH cipher", empty: func(p *endpoint.AlgorithmPolicy) { p.SSHCipher = nil }},
		{want: "SSH MAC", empty: func(p *endpoint.AlgorithmPolicy) { p.SSHMAC = nil }},
		{want: "SSH host key algorithm", empty: func(p *endpoint.AlgorithmPolicy) { p.SSHHostKey = nil }},
		{want: "SSH client key algorithm", empty: func(p *endpoint.AlgorithmPolicy) { p.SSHClientKey = nil }},
		{want: "TLS 1.2 cipher suite", empty: func(p *endpoint.AlgorithmPolicy) { p.TLS12CipherSuite = nil }},
		{want: "TLS 1.3 cipher suite", empty: func(p *endpoint.AlgorithmPolicy) { p.TLS13CipherSuite = nil }},
		{want: "TLS group", empty: func(p *endpoint.AlgorithmPolicy) { p.TLSGroup = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			policy := endpoint.FullAlgorithmPolicy()
			tt.empty(&policy)
			err := policy.Check()
			if err == nil || !strings.HasSuffix(err.Error(), "admits no "+tt.want) {
				t.Errorf("Check = %v, want an error that names the %s", err, tt.want)
			}
		})
	}
}

// TestAlgorithmPolicy_SSHTransportConfig checks that the SSH configuration holds
// the lists of the policy, and that an empty policy, which x/crypto would read
// as its defaults, is an error.
func TestAlgorithmPolicy_SSHTransportConfig(t *testing.T) {
	policy := endpoint.FullAlgorithmPolicy()
	policy.SSHCipher = []endpoint.SSHCipher{endpoint.SSHCipherAes128Ctr}
	config, err := policy.SSHTransportConfig()
	if err != nil {
		t.Fatalf("SSHTransportConfig: %v", err)
	}
	if want := endpoint.WireNames(endpoint.SSHKeyExchangeOrder()); !slices.Equal(config.KeyExchanges, want) {
		t.Errorf("KeyExchanges = %q, want %q", config.KeyExchanges, want)
	}
	if want := []string{"aes128-ctr"}; !slices.Equal(config.Ciphers, want) {
		t.Errorf("Ciphers = %q, want %q", config.Ciphers, want)
	}
	if want := endpoint.WireNames(endpoint.SSHMACOrder()); !slices.Equal(config.MACs, want) {
		t.Errorf("MACs = %q, want %q", config.MACs, want)
	}
	if _, err := (endpoint.AlgorithmPolicy{}).SSHTransportConfig(); err == nil {
		t.Error("an empty policy gave an SSH configuration")
	}
}
