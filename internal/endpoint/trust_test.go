package endpoint_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/primitive"
)

// sshBody returns the base64 body of the SSH public key of pub.
func sshBody(t *testing.T, pub any) primitive.Base64 {
	t.Helper()
	sshPub, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return primitive.Base64(base64.StdEncoding.EncodeToString(sshPub.Marshal()))
}

// ecdsaBody returns the base64 body of a new ECDSA key over curve.
func ecdsaBody(t *testing.T, curve elliptic.Curve) primitive.Base64 {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return sshBody(t, &key.PublicKey)
}

// mldsaBody returns the base64 body of a new ML-DSA key.
func mldsaBody(t *testing.T, params mldsa.Parameters) primitive.Base64 {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	return sshBody(t, key.PublicKey())
}

// rsaBody returns the base64 body of a new RSA key of the given size.
func rsaBody(t *testing.T, bits int) primitive.Base64 {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return sshBody(t, &key.PublicKey)
}

func TestHostKeyParse(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	composite, err := gossh.GenerateCompositeKey(gossh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	ed := sshBody(t, edPub)
	tests := []struct {
		name    string
		wantErr string
		key     endpoint.HostKey
	}{
		{name: "ssh-ed25519", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeSshEd25519, Key: ed}},
		{name: "ecdsa-sha2-nistp256", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeEcdsaSha2Nistp256, Key: ecdsaBody(t, elliptic.P256())}},
		{name: "ecdsa-sha2-nistp384", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeEcdsaSha2Nistp384, Key: ecdsaBody(t, elliptic.P384())}},
		{name: "ecdsa-sha2-nistp521", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeEcdsaSha2Nistp521, Key: ecdsaBody(t, elliptic.P521())}},
		{name: "ssh-mldsa-44", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeSshMldsa44, Key: mldsaBody(t, mldsa.MLDSA44())}},
		{name: "ssh-mldsa-65", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeSshMldsa65, Key: mldsaBody(t, mldsa.MLDSA65())}},
		{name: "ssh-mldsa-87", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeSshMldsa87, Key: mldsaBody(t, mldsa.MLDSA87())}},
		{name: "ssh-mldsa44-ed25519", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeSshMldsa44Ed25519, Key: sshBody(t, composite.Public())}},
		{name: "ssh-rsa", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeSshRsa, Key: rsaBody(t, 3072)}},
		{name: "ssh-rsa too short", wantErr: "RSA host key has 2048 bits", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeSshRsa, Key: rsaBody(t, 2048)}},
		{name: "type differs", wantErr: "carries type", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeSshRsa, Key: ed}},
		{name: "not an SSH key", wantErr: "not an SSH public key", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeSshEd25519, Key: "AAAA"}},
		{name: "not base64", wantErr: "not standard base64", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeSshEd25519, Key: "AAA"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pub, parseErr := tc.key.Parse()
			if tc.wantErr != "" {
				if parseErr == nil || !strings.Contains(parseErr.Error(), tc.wantErr) {
					t.Fatalf("Parse() error = %v, want one containing %q", parseErr, tc.wantErr)
				}
				return
			}
			if parseErr != nil {
				t.Fatalf("Parse(): %v", parseErr)
			}
			if pub.Type() != string(tc.key.KeyType) {
				t.Errorf("Parse().Type() = %q, want %q", pub.Type(), tc.key.KeyType)
			}
		})
	}
}
