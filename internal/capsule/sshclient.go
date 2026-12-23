package capsule

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/endpoint"
)

// peerClientConfig returns the configuration the capsule dials an SSH peer
// with: the lists of the contract (ADR-062 D1), and the host key algorithms of
// the pinned keys alone (ADR-062 D4), so a peer that holds further host keys
// presents a pinned one. held returns the keys of the ssh-agent; matched
// receives the host key the peer proved.
func peerClientConfig(pins []ssh.PublicKey, held func() ([]ssh.Signer, error), matched *ssh.PublicKey) (*ssh.ClientConfig, error) {
	types := make([]endpoint.HostKeyType, len(pins))
	for i, pin := range pins {
		types[i] = endpoint.HostKeyType(pin.Type())
	}
	hostKeyAlgorithms := endpoint.SSHSignatureAlgorithmsOf(types...)
	if len(hostKeyAlgorithms) == 0 {
		// x/crypto reads an empty list as its own defaults, SHA-1 among them.
		return nil, errors.New("capsule: no pinned host key has an admitted signature algorithm")
	}
	offered := func() ([]ssh.Signer, error) {
		signers, err := held()
		if err != nil {
			return nil, err
		}
		return offeredKeys(signers)
	}
	return &ssh.ClientConfig{
		Config:            endpoint.SSHTransportConfig(),
		User:              "git",
		Auth:              []ssh.AuthMethod{ssh.PublicKeysCallback(offered)},
		HostKeyCallback:   pinnedHostKey(pins, matched),
		HostKeyAlgorithms: hostKeyAlgorithms,
	}, nil
}

// offeredKeys returns the keys of held that strike offers to a peer, in their
// order, each restricted to the algorithms clientKeyAlgorithms admits for it
// (ADR-062, amendment 2026-12-23). The restriction also keeps x/crypto from
// falling back to a SHA-1 signature of an RSA key at a server that names no
// SHA-2 algorithm.
func offeredKeys(held []ssh.Signer) ([]ssh.Signer, error) {
	var offered []ssh.Signer
	for _, key := range held {
		algorithms := clientKeyAlgorithms(key.PublicKey())
		signer, ok := key.(ssh.AlgorithmSigner)
		if !ok || len(algorithms) == 0 {
			continue
		}
		restricted, err := ssh.NewSignerWithAlgorithms(signer, algorithms)
		if err != nil {
			return nil, fmt.Errorf("capsule: agent key: %w", err)
		}
		offered = append(offered, restricted)
	}
	if len(offered) == 0 {
		return nil, fmt.Errorf("capsule: the ssh agent holds no key strike admits, out of %d", len(held))
	}
	return offered, nil
}

// clientKeyAlgorithms returns the algorithms strike signs with when it
// authenticates itself with pub, a key of the agent, in the order of the
// contract. It returns none for a key strike does not offer: a type the policy
// does not admit, a security key for one, and an RSA key that is too short. The
// certified key decides for a certificate.
func clientKeyAlgorithms(pub ssh.PublicKey) []string {
	// The agent hands out the bytes of a key without having parsed them.
	key, err := ssh.ParsePublicKey(pub.Marshal())
	if err != nil {
		return nil
	}
	if cert, ok := key.(*ssh.Certificate); ok {
		key = cert.Key
	}
	if endpoint.CheckRSASize(key) != nil {
		return nil
	}
	keyType := endpoint.HostKeyType(key.Type())
	return endpoint.SSHSignatureAlgorithmsOf(keyType)
}
