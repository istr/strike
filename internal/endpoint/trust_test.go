package endpoint_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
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

func TestHostKeyParse(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ed, ec, rs := sshBody(t, edPub), sshBody(t, &ecKey.PublicKey), sshBody(t, &rsaKey.PublicKey)
	tests := []struct {
		name    string
		wantErr string
		key     endpoint.HostKey
	}{
		{name: "ssh-ed25519", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeSshEd25519, Key: ed}},
		{name: "ecdsa-sha2-nistp256", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeEcdsaSha2Nistp256, Key: ec}},
		{name: "ssh-rsa", key: endpoint.HostKey{KeyType: endpoint.HostKeyTypeSshRsa, Key: rs}},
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
