package front_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"log"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/mediator"
	"github.com/istr/strike/internal/testutil"
)

// listenLoopback returns a listener on a free loopback port, and the port.
func listenLoopback(t *testing.T) (net.Listener, uint16) {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { testutil.CloseLog(t, l, "loopback listener") })
	return l, netip.MustParseAddrPort(l.Addr().String()).Port()
}

// startHandshakeServer completes the SSH handshake of every client with cfg
// and closes the connection after it. It returns its port.
func startHandshakeServer(t *testing.T, cfg *ssh.ServerConfig) uint16 {
	t.Helper()
	l, port := listenLoopback(t)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			sshConn, _, _, err := ssh.NewServerConn(conn, cfg)
			if err != nil {
				// NewServerConn has closed conn.
				continue
			}
			if err := sshConn.Close(); err != nil {
				log.Printf("handshake server: close: %v", err)
			}
		}
	}()
	return port
}

// testRSAKey generates an RSA key of the given size.
func testRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// testECDSAKey generates an ECDSA key over P-256.
func testECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// testEd25519Key generates an Ed25519 key.
func testEd25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// testSigner returns the SSH signer of key.
func testSigner(t *testing.T, key crypto.Signer) ssh.Signer {
	t.Helper()
	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// bridgeOnce asks for one git command at peer through a new bridge, waits for
// the end of the session, and returns the record of the connection. The peer
// ends each connection early, so the session ends with the status of a failed
// bridge.
func bridgeOnce(t *testing.T, peer testPeer) capsule.SSHConnectionRecord {
	t.Helper()
	bridge := startTestBridge(context.Background(), t, peer)
	session, _, _ := bridge.startCommand(t, "git-upload-pack 'repo'")
	if got := waitExitStatus(t, session); got != 255 {
		t.Errorf("exit status = %d, want 255", got)
	}
	recs := bridge.capsule.Records().SSH
	if len(recs) != 1 {
		t.Fatalf("SSH records = %+v, want one", recs)
	}
	return recs[0]
}

// checkTransportOffer asserts that offer names the key exchanges of the
// contract, followed by extra, and its ciphers and MACs in each direction.
func checkTransportOffer(t *testing.T, offer testutil.KexInit, extra ...string) {
	t.Helper()
	// x/crypto adds the second name of curve25519-sha256 right after it, and it
	// is last in the contract.
	kex := append(endpoint.WireNames(endpoint.SSHKeyExchangeOrder()), "curve25519-sha256@libssh.org")
	kex = append(kex, extra...)
	ciphers := endpoint.WireNames(endpoint.SSHCipherOrder())
	macs := endpoint.WireNames(endpoint.SSHMACOrder())
	for _, list := range []struct {
		name string
		got  []string
		want []string
	}{
		{"key exchange", offer.KeyExchange, kex},
		{"cipher, client to server", offer.CipherClientToServer, ciphers},
		{"cipher, server to client", offer.CipherServerToClient, ciphers},
		{"MAC, client to server", offer.MACClientToServer, macs},
		{"MAC, server to client", offer.MACServerToClient, macs},
	} {
		if !slices.Equal(list.got, list.want) {
			t.Errorf("%s = %q, want %q", list.name, list.got, list.want)
		}
	}
}

// kexOffer is what a listener read of the offer of its first client.
type kexOffer struct {
	err   error
	lists testutil.KexInit
}

// readOffer asks for one git command at peer, whose port it sets, and returns
// the offer the upstream client sends there. The listener closes the connection
// after the offer, so the bridge fails.
func readOffer(t *testing.T, peer testPeer) testutil.KexInit {
	t.Helper()
	l, port := listenLoopback(t)
	peer.port = port
	offers := make(chan kexOffer, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		lists, rErr := testutil.ReadKexInit(conn)
		offers <- kexOffer{lists: lists, err: rErr}
		if cErr := conn.Close(); cErr != nil {
			log.Printf("offer listener: close: %v", cErr)
		}
	}()
	rec := bridgeOnce(t, peer)
	if rec.Decision != mediator.DecisionError {
		t.Errorf("Decision = %q, want %q", rec.Decision, mediator.DecisionError)
	}
	// The listener closes the connection only after it has sent.
	select {
	case offer := <-offers:
		if offer.err != nil {
			t.Fatalf("read the offer: %v", offer.err)
		}
		return offer.lists
	default:
		t.Fatalf("the client sent no offer: %s", rec.Err)
	}
	return testutil.KexInit{}
}

// TestUpstream_Offer reads the offer of the upstream client on the wire: the
// lists of the contract in their order, and the host key algorithms of the
// pinned keys alone.
//
// claim: C-006
func TestUpstream_Offer(t *testing.T) {
	ed := testSigner(t, testEd25519Key(t)).PublicKey()
	ec := testSigner(t, testECDSAKey(t)).PublicKey()
	compositeKey, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	composite := testSigner(t, compositeKey).PublicKey()
	// A pin is compared and never used to verify here, so no private key has to
	// belong to it.
	rsaPin, err := ssh.NewPublicKey(&rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 3071), E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	agentSock := startTestAgent(t, testEd25519Key(t))
	tests := []struct {
		name string
		pins []ssh.PublicKey
		want []string
	}{
		{name: "Ed25519", pins: []ssh.PublicKey{ed}, want: []string{"ssh-ed25519"}},
		{name: "RSA before Ed25519", pins: []ssh.PublicKey{rsaPin, ed}, want: []string{"ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"}},
		{name: "ECDSA before ML-DSA", pins: []ssh.PublicKey{ec, composite}, want: []string{"ssh-mldsa44-ed25519", "ecdsa-sha2-nistp256"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			peer := testPeer{agentSock: agentSock}
			for _, pin := range tt.pins {
				peer.hostKeyLines = append(peer.hostKeyLines, keyLine(pin))
			}
			offer := readOffer(t, peer)
			if !slices.Equal(offer.HostKey, tt.want) {
				t.Errorf("host key = %q, want %q", offer.HostKey, tt.want)
			}
			checkTransportOffer(t, offer, "ext-info-c", "kex-strict-c-v00@openssh.com")
		})
	}
}

// TestUpstream_OffersDeclaredAlgorithms reads the offer of the upstream client
// of a lane that declares algorithm.ssh: the declared values alone, in the order
// of the contract, and of the host key algorithms those of the pinned key.
//
// claim: C-006
func TestUpstream_OffersDeclaredAlgorithms(t *testing.T) {
	offer := readOffer(t, testPeer{
		algorithm: &endpoint.Algorithm{SSH: &endpoint.SSHAlgorithm{
			KeyExchange: []endpoint.SSHKeyExchange{"ecdh-sha2-nistp256", "ecdh-sha2-nistp384"},
			Cipher:      []endpoint.SSHCipher{"aes128-ctr", "aes256-ctr"},
			MAC:         []endpoint.SSHMAC{"hmac-sha2-256"},
			HostKey:     []endpoint.SSHSignatureAlgorithm{"ssh-ed25519", "ecdsa-sha2-nistp256"},
		}},
		agentSock:    startTestAgent(t, testEd25519Key(t)),
		hostKeyLines: []string{keyLine(testSigner(t, testECDSAKey(t)).PublicKey())},
	})
	for _, list := range []struct {
		name string
		got  []string
		want []string
	}{
		{"key exchange", offer.KeyExchange, []string{"ecdh-sha2-nistp384", "ecdh-sha2-nistp256", "ext-info-c", "kex-strict-c-v00@openssh.com"}},
		{"host key", offer.HostKey, []string{"ecdsa-sha2-nistp256"}},
		{"cipher, client to server", offer.CipherClientToServer, []string{"aes256-ctr", "aes128-ctr"}},
		{"cipher, server to client", offer.CipherServerToClient, []string{"aes256-ctr", "aes128-ctr"}},
		{"MAC, client to server", offer.MACClientToServer, []string{"hmac-sha2-256"}},
		{"MAC, server to client", offer.MACServerToClient, []string{"hmac-sha2-256"}},
	} {
		if !slices.Equal(list.got, list.want) {
			t.Errorf("%s = %q, want %q", list.name, list.got, list.want)
		}
	}
}

// TestUpstream_PinnedAmongSeveral dials a server that holds three host keys of
// which the lane pins one, and asserts that the server proves the pinned one,
// whichever it is.
func TestUpstream_PinnedAmongSeveral(t *testing.T) {
	hostKeys := []struct {
		key       ssh.Signer
		algorithm string
	}{
		{testSigner(t, testECDSAKey(t)), "ecdsa-sha2-nistp256"},
		{testSigner(t, testRSAKey(t, 3072)), "rsa-sha2-512"},
		{testSigner(t, testEd25519Key(t)), "ssh-ed25519"},
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	for _, h := range hostKeys {
		cfg.AddHostKey(h.key)
	}
	port := startHandshakeServer(t, cfg)
	agentSock := startTestAgent(t, testEd25519Key(t))
	for _, h := range hostKeys {
		t.Run(h.algorithm, func(t *testing.T) {
			rec := bridgeOnce(t, testPeer{agentSock: agentSock, hostKeyLines: []string{keyLine(h.key.PublicKey())}, port: port})
			if rec.Decision != mediator.DecisionAllowed || rec.Algorithms == nil {
				t.Fatalf("record = %+v, want an allowed connection with its algorithms", rec)
			}
			if rec.Algorithms.HostKey != h.algorithm {
				t.Errorf("host key algorithm = %q, want %q", rec.Algorithms.HostKey, h.algorithm)
			}
			if got, want := rec.HostKeyType, h.key.PublicKey().Type(); string(got) != want {
				t.Errorf("host key type = %q, want %q", got, want)
			}
		})
	}
}

// TestUpstream_OffersAdmittedKeys dials a server that refuses every key, with
// an agent that holds an RSA key of 2048 bits among others, and asserts that
// the server sees every other key, in the order of the agent.
func TestUpstream_OffersAdmittedKeys(t *testing.T) {
	ed, ec, long := testEd25519Key(t), testECDSAKey(t), testRSAKey(t, 3072)
	seen := make(chan string, 8)
	cfg := &ssh.ServerConfig{
		// The refusal names the key, and the log of the attempts passes it on.
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, errors.New(keyLine(key))
		},
		AuthLogCallback: func(_ ssh.ConnMetadata, method string, err error) {
			if method == "publickey" {
				seen <- err.Error()
			}
		},
	}
	hostKey := testSigner(t, testEd25519Key(t))
	cfg.AddHostKey(hostKey)

	rec := bridgeOnce(t, testPeer{
		agentSock:    startTestAgent(t, testRSAKey(t, 2048), long, ed, ec),
		hostKeyLines: []string{keyLine(hostKey.PublicKey())},
		port:         startHandshakeServer(t, cfg),
	})
	if rec.Decision != mediator.DecisionError {
		t.Errorf("Decision = %q, want %q", rec.Decision, mediator.DecisionError)
	}
	var got []string
	for len(seen) > 0 {
		got = append(got, <-seen)
	}
	var want []string
	for _, key := range []crypto.Signer{long, ed, ec} {
		want = append(want, keyLine(testSigner(t, key).PublicKey()))
	}
	if !slices.Equal(got, want) {
		t.Errorf("the server saw\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestUpstream_RSAKeySignsWithSHA2 authenticates with an RSA key at servers
// that accept different signature algorithms. At a server that accepts SHA-1
// alone the key signs nothing: x/crypto falls back to SHA-1 there, as it does
// at a server that names no algorithm, unless the signer forbids it.
func TestUpstream_RSAKeySignsWithSHA2(t *testing.T) {
	tests := []struct {
		name     string
		want     string
		accepted []string
	}{
		{name: "both SHA-2 algorithms", accepted: []string{"rsa-sha2-256", "rsa-sha2-512"}, want: "rsa-sha2-512"},
		{name: "SHA-256 alone", accepted: []string{"rsa-sha2-256"}, want: "rsa-sha2-256"},
		{name: "SHA-1 alone", accepted: []string{"ssh-rsa"}},
	}
	agentSock := startTestAgent(t, testRSAKey(t, 3072))
	hostKey := testSigner(t, testEd25519Key(t))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signed := make(chan string, 1)
			cfg := &ssh.ServerConfig{
				PublicKeyAuthAlgorithms: tt.accepted,
				PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
					return &ssh.Permissions{}, nil
				},
				VerifiedPublicKeyCallback: func(_ ssh.ConnMetadata, _ ssh.PublicKey, perms *ssh.Permissions, algorithm string) (*ssh.Permissions, error) {
					signed <- algorithm
					return perms, nil
				},
			}
			cfg.AddHostKey(hostKey)

			rec := bridgeOnce(t, testPeer{
				agentSock:    agentSock,
				hostKeyLines: []string{keyLine(hostKey.PublicKey())},
				port:         startHandshakeServer(t, cfg),
			})
			got := ""
			if len(signed) > 0 {
				got = <-signed
			}
			if got != tt.want {
				t.Errorf("signed with %q, want %q", got, tt.want)
			}
			if tt.want == "" && !strings.Contains(rec.Err, "no common public key signature algorithm") {
				t.Errorf("record error = %q, want one about the signature algorithm", rec.Err)
			}
		})
	}
}
