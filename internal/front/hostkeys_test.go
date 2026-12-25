package front_test

import (
	"bytes"
	"context"
	"net"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/front"
	"github.com/istr/strike/internal/testutil"
)

// testHostKeys returns one Ed25519 host key, which is all a front needs whose
// host keys are not under test.
func testHostKeys(t *testing.T) []ssh.Signer {
	t.Helper()
	return []ssh.Signer{testSigner(t, testEd25519Key(t))}
}

// startTestFront starts a front with keys and policy and without a capsule.
func startTestFront(t *testing.T, keys []ssh.Signer, policy endpoint.AlgorithmPolicy) *front.Front {
	t.Helper()
	f, err := front.New(context.Background(), keys, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { testutil.CloseLog(t, f, "front") })
	f.Start(context.Background())
	return f
}

// TestGenerateHostKeys starts a front with the generated host keys, reads its
// offer on the wire, and completes a handshake with every admitted host key
// algorithm. A client that offers SHA-1 alone gets no handshake.
func TestGenerateHostKeys(t *testing.T) {
	keys, err := front.GenerateHostKeys(endpoint.SSHSignatureAlgorithmOrder())
	if err != nil {
		t.Fatalf("GenerateHostKeys: %v", err)
	}
	f := startTestFront(t, keys, endpoint.FullAlgorithmPolicy())
	public := f.HostKeyPublic()

	var types []string
	for _, key := range public {
		types = append(types, key.Type())
		if sizeErr := endpoint.CheckRSASize(key); sizeErr != nil {
			t.Error(sizeErr)
		}
	}
	wantTypes := []string{
		"ssh-mldsa-87", "ssh-mldsa-65", "ssh-mldsa44-ed25519", "ssh-mldsa-44",
		"ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256",
		"ssh-ed25519", "ssh-rsa",
	}
	if !slices.Equal(types, wantTypes) {
		t.Errorf("host key types = %q, want %q", types, wantTypes)
	}

	t.Run("offer", func(t *testing.T) {
		var d net.Dialer
		conn, dialErr := d.DialContext(context.Background(), "tcp", f.Addr().String())
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		defer testutil.CloseLog(t, conn, "offer conn")
		offer, readErr := testutil.ReadKexInit(conn)
		if readErr != nil {
			t.Fatalf("read the offer: %v", readErr)
		}
		// x/crypto orders the two algorithms of the RSA key on its own; the
		// order of the client decides.
		wantHostKey := slices.Concat(wantTypes[:8], []string{"rsa-sha2-256", "rsa-sha2-512"})
		if !slices.Equal(offer.HostKey, wantHostKey) {
			t.Errorf("host key = %q, want %q", offer.HostKey, wantHostKey)
		}
		checkTransportOffer(t, offer, "kex-strict-s-v00@openssh.com")
	})

	for _, algorithm := range endpoint.WireNames(endpoint.SSHSignatureAlgorithmOrder()) {
		t.Run(algorithm, func(t *testing.T) {
			var presented ssh.PublicKey
			conn, dialErr := ssh.Dial("tcp", f.Addr().String(), &ssh.ClientConfig{
				User:              "test",
				HostKeyAlgorithms: []string{algorithm},
				HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
					presented = key
					return nil
				},
			})
			if dialErr != nil {
				t.Fatalf("dial front SSH: %v", dialErr)
			}
			defer closeExpected(t, conn, "ssh conn")
			if !slices.ContainsFunc(public, func(key ssh.PublicKey) bool {
				return bytes.Equal(key.Marshal(), presented.Marshal())
			}) {
				t.Errorf("the front proved a %s key that HostKeyPublic does not return", presented.Type())
			}
		})
	}

	t.Run("SHA-1", func(t *testing.T) {
		conn, dialErr := ssh.Dial("tcp", f.Addr().String(), &ssh.ClientConfig{
			User:              "test",
			HostKeyAlgorithms: []string{ssh.KeyAlgoRSA},
			HostKeyCallback:   ssh.FixedHostKey(public[0]),
		})
		if dialErr == nil {
			closeExpected(t, conn, "ssh conn")
			t.Error("the front signed with SHA-1")
		}
	})
}

// TestNew_WithoutHostKeys asserts that a front without host keys, as a lane
// without an ssh peer has it, completes no handshake.
func TestNew_WithoutHostKeys(t *testing.T) {
	f := startTestFront(t, nil, endpoint.FullAlgorithmPolicy())
	if got := f.HostKeyPublic(); len(got) != 0 {
		t.Errorf("HostKeyPublic = %d keys, want none", len(got))
	}
	conn, err := ssh.Dial("tcp", f.Addr().String(), &ssh.ClientConfig{
		User: "test",
		HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error {
			return nil
		},
	})
	if err == nil {
		closeExpected(t, conn, "ssh conn")
		t.Error("a front without host keys completed a handshake")
	}
}

// TestNew_NarrowedPolicy starts a front under a narrowed policy, with the host
// keys generated for it. Its offer on the wire holds the values the policy
// leaves, and a client without one of them gets no handshake.
//
// claim: C-006
func TestNew_NarrowedPolicy(t *testing.T) {
	policy := endpoint.FullAlgorithmPolicy()
	policy.SSHCipher = []endpoint.SSHCipher{endpoint.SSHCipherAes256Ctr}
	policy.SSHMAC = []endpoint.SSHMAC{endpoint.SSHMACHmacSha2512}
	policy.SSHHostKey = []endpoint.SSHSignatureAlgorithm{endpoint.SSHSignatureAlgorithmRsaSha2512}
	keys, err := front.GenerateHostKeys(policy.SSHHostKey)
	if err != nil {
		t.Fatalf("GenerateHostKeys: %v", err)
	}
	f := startTestFront(t, keys, policy)

	var d net.Dialer
	raw, err := d.DialContext(context.Background(), "tcp", f.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer testutil.CloseLog(t, raw, "offer conn")
	offer, err := testutil.ReadKexInit(raw)
	if err != nil {
		t.Fatalf("read the offer: %v", err)
	}
	for _, list := range []struct {
		name string
		want string
		got  []string
	}{
		{name: "cipher", got: offer.CipherServerToClient, want: "aes256-ctr"},
		{name: "MAC", got: offer.MACServerToClient, want: "hmac-sha2-512"},
		{name: "host key", got: offer.HostKey, want: "rsa-sha2-512"},
	} {
		if !slices.Equal(list.got, []string{list.want}) {
			t.Errorf("%s = %q, want %q alone", list.name, list.got, list.want)
		}
	}

	public := f.HostKeyPublic()
	if len(public) != 1 {
		t.Fatalf("host keys = %d, want one", len(public))
	}
	for _, tt := range []struct {
		cipher string
		admit  bool
	}{{cipher: "aes256-ctr", admit: true}, {cipher: "aes128-ctr"}} {
		conn, dialErr := ssh.Dial("tcp", f.Addr().String(), &ssh.ClientConfig{
			Config:            ssh.Config{Ciphers: []string{tt.cipher}},
			User:              "test",
			HostKeyAlgorithms: []string{"rsa-sha2-512"},
			HostKeyCallback:   ssh.FixedHostKey(public[0]),
		})
		if dialErr == nil {
			closeExpected(t, conn, "ssh conn")
		}
		if admitted := dialErr == nil; admitted != tt.admit {
			t.Errorf("a client that offers %s alone: %v, want admitted = %t", tt.cipher, dialErr, tt.admit)
		}
	}
}

// TestNew_EmptyPolicy asserts that a front without a policy is an error.
func TestNew_EmptyPolicy(t *testing.T) {
	f, err := front.New(context.Background(), nil, endpoint.AlgorithmPolicy{})
	if err == nil {
		testutil.CloseLog(t, f, "front")
		t.Error("New accepted an empty policy")
	}
}
