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

// startTestFront starts a front with keys and without a capsule.
func startTestFront(t *testing.T, keys []ssh.Signer) *front.Front {
	t.Helper()
	f, err := front.New(context.Background(), keys)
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
	keys, err := front.GenerateHostKeys()
	if err != nil {
		t.Fatalf("GenerateHostKeys: %v", err)
	}
	f := startTestFront(t, keys)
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
	f := startTestFront(t, nil)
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
