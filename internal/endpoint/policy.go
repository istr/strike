package endpoint

import "fmt"

// AlgorithmPolicy is what the SSH and TLS connections of a run admit: one list
// per field, each in the order of the contract (ADR-062 D1, D2). SSHHostKey
// bounds the signature a peer proves its host key with, SSHClientKey the
// signature strike authenticates itself with.
//
// The zero value admits nothing and does not pass Check, so a connection that
// was handed no policy fails instead of falling back to the defaults of a
// protocol library. FullAlgorithmPolicy returns the policy that admits every
// value of the contract.
type AlgorithmPolicy struct {
	SSHKeyExchange   []SSHKeyExchange
	SSHCipher        []SSHCipher
	SSHMAC           []SSHMAC
	SSHHostKey       []SSHSignatureAlgorithm
	SSHClientKey     []SSHSignatureAlgorithm
	TLS12CipherSuite []TLS12CipherSuite
	TLS13CipherSuite []TLS13CipherSuite
	TLSGroup         []TLSGroup
}

// FullAlgorithmPolicy returns the policy that admits every value of the
// contract. Each call returns lists of its own, so a caller may narrow them.
func FullAlgorithmPolicy() AlgorithmPolicy {
	return AlgorithmPolicy{
		SSHKeyExchange:   SSHKeyExchangeOrder(),
		SSHCipher:        SSHCipherOrder(),
		SSHMAC:           SSHMACOrder(),
		SSHHostKey:       SSHSignatureAlgorithmOrder(),
		SSHClientKey:     SSHSignatureAlgorithmOrder(),
		TLS12CipherSuite: TLS12CipherSuiteOrder(),
		TLS13CipherSuite: TLS13CipherSuiteOrder(),
		TLSGroup:         TLSGroupOrder(),
	}
}

// Check returns an error unless every list of p admits a value. x/crypto and
// crypto/tls read some empty lists as their own defaults, so an empty list
// would admit more than p says.
func (p AlgorithmPolicy) Check() error {
	for _, list := range []struct {
		name string
		size int
	}{
		{"SSH key exchange", len(p.SSHKeyExchange)},
		{"SSH cipher", len(p.SSHCipher)},
		{"SSH MAC", len(p.SSHMAC)},
		{"SSH host key algorithm", len(p.SSHHostKey)},
		{"SSH client key algorithm", len(p.SSHClientKey)},
		{"TLS 1.2 cipher suite", len(p.TLS12CipherSuite)},
		{"TLS 1.3 cipher suite", len(p.TLS13CipherSuite)},
		{"TLS group", len(p.TLSGroup)},
	} {
		if list.size == 0 {
			return fmt.Errorf("the algorithm policy admits no %s", list.name)
		}
	}
	return nil
}
