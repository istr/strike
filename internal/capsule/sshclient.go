package capsule

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/endpoint"
)

// peerClientConfig returns the configuration the capsule dials an SSH peer
// with: the lists of policy (ADR-062 D1), and of its host key algorithms those
// of the pinned keys alone (ADR-062 D4), so a peer that holds further host keys
// presents a pinned one. held returns the keys of the ssh-agent; matched
// receives the host key the peer proved.
func peerClientConfig(policy endpoint.AlgorithmPolicy, pins []ssh.PublicKey, held func() ([]ssh.Signer, error), matched *ssh.PublicKey) (*ssh.ClientConfig, error) {
	transportConfig, err := policy.SSHTransportConfig()
	if err != nil {
		return nil, fmt.Errorf("capsule: %w", err)
	}
	types := make([]endpoint.HostKeyType, len(pins))
	for i, pin := range pins {
		types[i] = endpoint.HostKeyType(pin.Type())
	}
	hostKeyAlgorithms := endpoint.SSHSignatureAlgorithmsOf(policy.SSHHostKey, types...)
	if len(hostKeyAlgorithms) == 0 {
		// x/crypto reads an empty list as its own defaults, SHA-1 among them.
		return nil, errors.New("capsule: no pinned host key has an admitted signature algorithm")
	}
	offered := func() ([]ssh.Signer, error) {
		signers, heldErr := held()
		if heldErr != nil {
			return nil, heldErr
		}
		return offeredKeys(policy.SSHClientKey, signers)
	}
	return &ssh.ClientConfig{
		Config:            transportConfig,
		User:              "git",
		Auth:              []ssh.AuthMethod{ssh.PublicKeysCallback(offered)},
		HostKeyCallback:   pinnedHostKey(pins, matched),
		HostKeyAlgorithms: hostKeyAlgorithms,
	}, nil
}

// offeredKeys returns the keys of held that strike offers to a peer, in their
// order, each restricted to the algorithms of admitted that clientKeyAlgorithms
// finds for it (ADR-062, amendment 2026-12-23). The restriction also keeps
// x/crypto from falling back to a SHA-1 signature of an RSA key at a server that
// names no SHA-2 algorithm.
func offeredKeys(admitted []endpoint.SSHSignatureAlgorithm, held []ssh.Signer) ([]ssh.Signer, error) {
	var offered []ssh.Signer
	for _, key := range held {
		algorithms := clientKeyAlgorithms(admitted, key.PublicKey())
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

// clientKeyAlgorithms returns the algorithms of admitted strike signs with when
// it authenticates itself with pub, a key of the agent, in their order. It
// returns none for a key strike does not offer: a type no admitted algorithm
// signs with, a security key for one, and an RSA key that is too short. The
// certified key decides for a certificate.
func clientKeyAlgorithms(admitted []endpoint.SSHSignatureAlgorithm, pub ssh.PublicKey) []string {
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
	return endpoint.SSHSignatureAlgorithmsOf(admitted, keyType)
}
