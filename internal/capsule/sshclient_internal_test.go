package capsule

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"math/big"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// heldKey is a key of an ssh-agent, by its bytes alone, that signs nothing.
type heldKey struct {
	pub agent.Key
}

var errHeldKey = errors.New("a held key signs nothing")

func (k heldKey) PublicKey() ssh.PublicKey { return &k.pub }

func (heldKey) Sign(io.Reader, []byte) (*ssh.Signature, error) { return nil, errHeldKey }

func (heldKey) SignWithAlgorithm(io.Reader, []byte, string) (*ssh.Signature, error) {
	return nil, errHeldKey
}

// sshKey returns the SSH form of the public key pub.
func sshKey(t *testing.T, pub any) ssh.PublicKey {
	t.Helper()
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// rsaKeyOfSize returns an RSA public key whose modulus has the given size. No
// private key belongs to it.
func rsaKeyOfSize(t *testing.T, bits uint) ssh.PublicKey {
	t.Helper()
	return sshKey(t, &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), bits-1), E: 65537})
}

// certify returns a user certificate for key.
func certify(t *testing.T, key ssh.PublicKey) ssh.PublicKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidPrincipals: []string{"git"}}
	if err := cert.SignCert(rand.Reader, authority); err != nil {
		t.Fatal(err)
	}
	return cert
}

// TestOfferedKeys asserts which keys of the agent strike offers and with which
// algorithms each may sign.
func TestOfferedKeys(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	held := func(pub ssh.PublicKey) agent.Key {
		return agent.Key{Format: pub.Type(), Blob: pub.Marshal()}
	}
	securityKey := ssh.Marshal(struct {
		Name        string
		KeyBytes    string
		Application string
	}{ssh.KeyAlgoSKED25519, string(edPub), "ssh:"})
	sha2 := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	tests := []struct {
		name string
		key  agent.Key
		want []string
	}{
		{name: "Ed25519", key: held(sshKey(t, edPub)), want: []string{ssh.KeyAlgoED25519}},
		{name: "ECDSA", key: held(sshKey(t, &ecKey.PublicKey)), want: []string{ssh.KeyAlgoECDSA384}},
		{name: "RSA", key: held(rsaKeyOfSize(t, 3000)), want: sha2},
		{name: "RSA too short", key: held(rsaKeyOfSize(t, 2999))},
		{name: "certificate over Ed25519", key: held(certify(t, sshKey(t, edPub))), want: []string{ssh.KeyAlgoED25519}},
		{name: "certificate over RSA", key: held(certify(t, rsaKeyOfSize(t, 3072))), want: sha2},
		{name: "certificate over RSA too short", key: held(certify(t, rsaKeyOfSize(t, 2048)))},
		{name: "security key", key: agent.Key{Format: ssh.KeyAlgoSKED25519, Blob: securityKey}},
		{name: "unknown type", key: agent.Key{Format: "ssh-unknown", Blob: ssh.Marshal(struct{ Name string }{"ssh-unknown"})}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			offered, err := offeredKeys([]ssh.Signer{heldKey{pub: tt.key}})
			if tt.want == nil {
				if err == nil || !strings.Contains(err.Error(), "no key strike admits, out of 1") {
					t.Fatalf("offeredKeys = %d keys, error %v, want an error that no key is left", len(offered), err)
				}
				return
			}
			if err != nil {
				t.Fatalf("offeredKeys: %v", err)
			}
			if len(offered) != 1 {
				t.Fatalf("offered %d keys, want 1", len(offered))
			}
			signer, ok := offered[0].(ssh.MultiAlgorithmSigner)
			if !ok {
				t.Fatalf("the offered key is a %T, which names no algorithms", offered[0])
			}
			if got := signer.Algorithms(); !slices.Equal(got, tt.want) {
				t.Errorf("algorithms = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestPeerClientConfig_NoHostKeyAlgorithm asserts that a peer without an
// admitted host key algorithm is an error: x/crypto would read the empty list
// as its defaults.
func TestPeerClientConfig_NoHostKeyAlgorithm(t *testing.T) {
	held := func() ([]ssh.Signer, error) { return nil, nil }
	if _, err := peerClientConfig(nil, held, nil); err == nil || !strings.Contains(err.Error(), "no pinned host key") {
		t.Errorf("peerClientConfig error = %v, want one about the pinned host keys", err)
	}
}
