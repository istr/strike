package endpoint

import (
	"fmt"
	"slices"
)

// AlgorithmPolicy is what the SSH and TLS connections of a run admit: one list
// per field, each in the order of the contract (ADR-062 D1, D2). SSHHostKey
// bounds the signature a peer proves its host key with, SSHClientKey the
// signature strike authenticates itself with.
//
// The zero value admits nothing and does not pass Check, so a connection that
// was handed no policy fails instead of falling back to the defaults of a
// protocol library. FullAlgorithmPolicy returns the policy that admits every
// value of the contract, and Algorithm.Policy the one a lane declares.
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

// Policy returns the policy of a lane that declares a: the lists a names hold
// their declared values alone, in the order of the contract, and every other
// list is full (ADR-062 D5). A lane that declares nothing has a nil a, and its
// policy is the full one.
func (a *Algorithm) Policy() AlgorithmPolicy {
	p := FullAlgorithmPolicy()
	if a == nil {
		return p
	}
	if a.SSH != nil {
		p.SSHKeyExchange = narrow(p.SSHKeyExchange, a.SSH.KeyExchange)
		p.SSHCipher = narrow(p.SSHCipher, a.SSH.Cipher)
		p.SSHMAC = narrow(p.SSHMAC, a.SSH.MAC)
		p.SSHHostKey = narrow(p.SSHHostKey, a.SSH.HostKey)
		p.SSHClientKey = narrow(p.SSHClientKey, a.SSH.ClientKey)
	}
	if a.TLS != nil {
		p.TLS12CipherSuite = narrow(p.TLS12CipherSuite, a.TLS.TLS12CipherSuite)
		p.TLS13CipherSuite = narrow(p.TLS13CipherSuite, a.TLS.TLS13CipherSuite)
		p.TLSGroup = narrow(p.TLSGroup, a.TLS.Group)
	}
	return p
}

// narrow returns the values of full that declared holds, in the order of full,
// and full itself for a list that is not declared. It reuses full.
func narrow[T comparable](full, declared []T) []T {
	if declared == nil {
		return full
	}
	return slices.DeleteFunc(full, func(v T) bool { return !slices.Contains(declared, v) })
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
