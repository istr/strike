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

// SSHSignatureAlgorithmsOf returns the admitted signature algorithms of keys of
// the given types, by their names on the wire and in the order of the contract.
// A type that no admitted algorithm signs with adds none.
func SSHSignatureAlgorithmsOf(types ...HostKeyType) []string {
	var names []string
	for _, a := range SSHSignatureAlgorithmOrder() {
		if slices.Contains(types, a.KeyType()) {
			names = append(names, string(a))
		}
	}
	return names
}

// SSHTransportConfig returns the key exchanges, ciphers and MACs strike admits
// in SSH, in the order of the contract (ADR-062 D1). It is a full
// configuration: x/crypto reads a list that is left empty as its own defaults,
// SHA-1 among them.
func SSHTransportConfig() ssh.Config {
	return ssh.Config{
		KeyExchanges: WireNames(SSHKeyExchangeOrder()),
		Ciphers:      WireNames(SSHCipherOrder()),
		MACs:         WireNames(SSHMACOrder()),
	}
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
