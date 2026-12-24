package endpoint

import (
	"slices"

	"golang.org/x/crypto/ssh"
)

// KeyType returns the type of the keys that sign with a. An RSA key has the
// type ssh-rsa whichever SHA-2 algorithm it signs with; every other algorithm
// has the name of its key type (ADR-062 D4).
func (a SSHSignatureAlgorithm) KeyType() HostKeyType {
	switch a {
	case SSHSignatureAlgorithmRsaSha2512, SSHSignatureAlgorithmRsaSha2256:
		return HostKeyTypeSshRsa
	default:
		return HostKeyType(a)
	}
}

// SSHSignatureAlgorithmsOf returns the algorithms of admitted, a list of an
// AlgorithmPolicy, that keys of the given types sign with, by their names on the
// wire and in the order of admitted. A type that no admitted algorithm signs
// with adds none.
func SSHSignatureAlgorithmsOf(admitted []SSHSignatureAlgorithm, types ...HostKeyType) []string {
	var names []string
	for _, a := range admitted {
		if slices.Contains(types, a.KeyType()) {
			names = append(names, string(a))
		}
	}
	return names
}

// SSHTransportConfig returns the key exchanges, ciphers and MACs p admits, in
// the order of the contract (ADR-062 D1). A policy that does not pass its Check
// is an error: x/crypto reads a list that is left empty as its own defaults,
// SHA-1 among them.
func (p AlgorithmPolicy) SSHTransportConfig() (ssh.Config, error) {
	if err := p.Check(); err != nil {
		return ssh.Config{}, err
	}
	return ssh.Config{
		KeyExchanges: WireNames(p.SSHKeyExchange),
		Ciphers:      WireNames(p.SSHCipher),
		MACs:         WireNames(p.SSHMAC),
	}, nil
}

// WireNames returns the values of an ordered list of the contract as the plain
// names a protocol library takes.
func WireNames[T ~string](list []T) []string {
	names := make([]string, len(list))
	for i, v := range list {
		names[i] = string(v)
	}
	return names
}
