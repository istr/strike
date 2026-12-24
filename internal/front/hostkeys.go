package front

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/endpoint"
)

// rsaHostKeyBits is the size of the RSA host key of the front (ADR-062 D9).
const rsaHostKeyBits = 3072

// GenerateHostKeys generates the host keys of a front for one lane run: one
// key of every type an algorithm of admitted, the host key list of an algorithm
// policy, signs with, in its order (ADR-062 D9). The client in the step
// container picks among them. Each key signs with the admitted algorithms of its
// type alone, so the RSA key does not sign with SHA-1.
func GenerateHostKeys(admitted []endpoint.SSHSignatureAlgorithm) ([]ssh.Signer, error) {
	var types []endpoint.HostKeyType
	for _, algorithm := range admitted {
		if t := algorithm.KeyType(); !slices.Contains(types, t) {
			types = append(types, t)
		}
	}
	keys := make([]ssh.Signer, 0, len(types))
	for _, t := range types {
		signer, err := newHostKey(t, endpoint.SSHSignatureAlgorithmsOf(admitted, t))
		if err != nil {
			return nil, fmt.Errorf("front: %s host key: %w", t, err)
		}
		keys = append(keys, signer)
	}
	return keys, nil
}

// newHostKey generates a host key of type t that signs with algorithms alone.
func newHostKey(t endpoint.HostKeyType, algorithms []string) (ssh.Signer, error) {
	key, err := generateKey(t)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		return nil, err
	}
	// Every signer of a private key signs with an algorithm of choice, but the
	// type of NewSignerFromSigner does not say so.
	algorithmSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, fmt.Errorf("signer %T takes no algorithm", signer)
	}
	return ssh.NewSignerWithAlgorithms(algorithmSigner, algorithms)
}

// generateKey generates a private key of type t.
func generateKey(t endpoint.HostKeyType) (crypto.Signer, error) {
	switch t {
	case endpoint.HostKeyTypeSshEd25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	case endpoint.HostKeyTypeSshRsa:
		return rsa.GenerateKey(rand.Reader, rsaHostKeyBits)
	case endpoint.HostKeyTypeEcdsaSha2Nistp256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case endpoint.HostKeyTypeEcdsaSha2Nistp384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case endpoint.HostKeyTypeEcdsaSha2Nistp521:
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case endpoint.HostKeyTypeSshMldsa44:
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case endpoint.HostKeyTypeSshMldsa65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case endpoint.HostKeyTypeSshMldsa87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	case endpoint.HostKeyTypeSshMldsa44Ed25519:
		return ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	}
	return nil, fmt.Errorf("no generator for the type %q", t)
}
