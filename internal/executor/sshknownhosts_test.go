package executor_test

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/istr/strike/internal/capsule"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/executor"
	"github.com/istr/strike/internal/testutil"
	"github.com/istr/strike/internal/transport"
	"github.com/istr/strike/test/crossval"
)

// testFrontKey generates an ephemeral ed25519 SSH public key for use as
// the front's one synthetic host key in tests.
func testFrontKey(t *testing.T) []gossh.PublicKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := gossh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	return []gossh.PublicKey{pub}
}

func TestRenderKnownHosts_nil_peers(t *testing.T) {
	if got := executor.RenderKnownHosts(nil, testFrontKey(t)); got != nil {
		t.Fatalf("got %q, want nil", got)
	}
}

func TestRenderKnownHosts_empty_peers(t *testing.T) {
	if got := executor.RenderKnownHosts([]endpoint.Endpoint{}, testFrontKey(t)); got != nil {
		t.Fatalf("got %q, want nil", got)
	}
}

func TestRenderKnownHosts_non_ssh_only(t *testing.T) {
	peers := []endpoint.Endpoint{
		endpoint.TLS{Type: "https", Address: endpoint.MustParseAuthority("example.com"), Trust: testutil.AnchorTrust()},
	}
	if got := executor.RenderKnownHosts(peers, testFrontKey(t)); got != nil {
		t.Fatalf("got %q, want nil", got)
	}
}

func TestRenderKnownHosts_single_peer(t *testing.T) {
	fk := testFrontKey(t)
	peers := []endpoint.Endpoint{
		endpoint.SSH{
			Type:    "ssh",
			Address: endpoint.MustParseAuthority("git.example.com"),
			KnownHosts: []endpoint.HostKey{
				{KeyType: "ssh-ed25519", Key: "AAAAC3NzaC1lZDI1NTE5AAAAIGdnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dn"},
			},
		},
	}
	got := string(executor.RenderKnownHosts(peers, fk))
	keyLine := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(fk[0])))
	want := "git.example.com " + keyLine + "\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// The real peer key must not appear.
	if strings.Contains(got, "AAAAC3NzaC1lZDI1NTE5AAAAIGdnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dn") {
		t.Error("output should not contain the real peer key")
	}
}

func TestRenderKnownHosts_multiple_peers_sorted(t *testing.T) {
	fk := testFrontKey(t)
	peers := []endpoint.Endpoint{
		endpoint.SSH{
			Type: "ssh", Address: endpoint.MustParseAuthority("zeta.example"),
			KnownHosts: []endpoint.HostKey{{KeyType: "ssh-ed25519", Key: "AAAAC3NzaC1lZDI1NTE5AAAAIHp6enp6enp6enp6enp6enp6enp6enp6enp6enp6enp6"}},
		},
		endpoint.SSH{
			Type: "ssh", Address: endpoint.MustParseAuthority("alpha.example"),
			KnownHosts: []endpoint.HostKey{{KeyType: "ssh-ed25519", Key: "AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"}},
		},
		endpoint.SSH{
			Type: "ssh", Address: endpoint.MustParseAuthority("mu.example"),
			KnownHosts: []endpoint.HostKey{{KeyType: "ssh-ed25519", Key: "AAAAC3NzaC1lZDI1NTE5AAAAIG1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1t"}},
		},
	}
	got := string(executor.RenderKnownHosts(peers, fk))
	keyLine := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(fk[0])))
	want := "alpha.example " + keyLine + "\n" +
		"mu.example " + keyLine + "\n" +
		"zeta.example " + keyLine + "\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderKnownHosts_host_with_port(t *testing.T) {
	fk := testFrontKey(t)
	peers := []endpoint.Endpoint{
		endpoint.SSH{
			Type:    "ssh",
			Address: endpoint.MustParseAuthority("git.example.com:2222"),
			KnownHosts: []endpoint.HostKey{
				{KeyType: "ssh-ed25519", Key: "AAAAC3NzaC1lZDI1NTE5AAAAIHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw"},
			},
		},
	}
	got := string(executor.RenderKnownHosts(peers, fk))
	keyLine := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(fk[0])))
	want := "[git.example.com]:2222 " + keyLine + "\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRenderKnownHosts_mixed_peer_list(t *testing.T) {
	fk := testFrontKey(t)
	peers := []endpoint.Endpoint{
		endpoint.TLS{Type: "https", Address: endpoint.MustParseAuthority("api.example.com"), Trust: testutil.AnchorTrust()},
		endpoint.SSH{
			Type: "ssh", Address: endpoint.MustParseAuthority("git.example.com"),
			KnownHosts: []endpoint.HostKey{{KeyType: "ssh-ed25519", Key: "AAAAC3NzaC1lZDI1NTE5AAAAIGdnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dn"}},
		},
	}
	got := string(executor.RenderKnownHosts(peers, fk))
	keyLine := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(fk[0])))
	want := "git.example.com " + keyLine + "\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRenderKnownHosts_order_independence(t *testing.T) {
	fk := testFrontKey(t)
	a := endpoint.SSH{
		Type: "ssh", Address: endpoint.MustParseAuthority("alpha.example"),
		KnownHosts: []endpoint.HostKey{{KeyType: "ssh-ed25519", Key: "AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"}},
	}
	b := endpoint.SSH{
		Type: "ssh", Address: endpoint.MustParseAuthority("beta.example"),
		KnownHosts: []endpoint.HostKey{{KeyType: "ssh-ed25519", Key: "AAAAC3NzaC1lZDI1NTE5AAAAIGJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJi"}},
	}
	c := endpoint.SSH{
		Type: "ssh", Address: endpoint.MustParseAuthority("gamma.example"),
		KnownHosts: []endpoint.HostKey{{KeyType: "ssh-ed25519", Key: "AAAAC3NzaC1lZDI1NTE5AAAAIGdnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dn"}},
	}

	order1 := executor.RenderKnownHosts([]endpoint.Endpoint{c, a, b}, fk)
	order2 := executor.RenderKnownHosts([]endpoint.Endpoint{b, c, a}, fk)

	if string(order1) != string(order2) {
		t.Fatalf("different orders produced different output:\n  order1: %q\n  order2: %q", order1, order2)
	}
}

func TestSSHTrustContent_no_ssh_peers(t *testing.T) {
	kh, cfg := executor.SSHTrustContent([]endpoint.Endpoint{
		endpoint.TLS{Type: "https", Address: endpoint.MustParseAuthority("example.com"), Trust: testutil.AnchorTrust()},
	}, nil, testFrontKey(t))
	if kh != nil {
		t.Errorf("knownHosts = %q, want nil", kh)
	}
	if cfg != nil {
		t.Errorf("sshConfig = %q, want nil", cfg)
	}
}

func testSSHHostKey(t *testing.T) (keyType, keyB64, authLine string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := gossh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(pub)))
	parts := strings.SplitN(line, " ", 2)
	return parts[0], parts[1], line
}

func TestSSHTrustContent_with_ssh_peers(t *testing.T) {
	_, _, authLine := testSSHHostKey(t)
	fk := testFrontKey(t)
	peers := []endpoint.Endpoint{
		endpoint.SSH{
			Type: "ssh", Address: endpoint.MustParseAuthority("git.example.com"),
			KnownHosts: []endpoint.HostKey{
				{KeyType: "ssh-ed25519", Key: "AAAAC3NzaC1lZDI1NTE5AAAAIGdnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dn"},
			},
		},
	}

	ca, caErr := transport.New("test-lane")
	if caErr != nil {
		t.Fatalf("transport.New: %v", caErr)
	}
	t.Cleanup(func() {
		if err := ca.Close(); err != nil {
			t.Logf("ca close: %v", err)
		}
	})
	targets := []capsule.SSHTarget{{Host: "git.example.com", HostKeys: []string{authLine}}}
	caps, capsErr := capsule.New("trust-step", nil, targets, 40000, "/run/strike-test/agent.sock", ca,
		testutil.StartDoTResolver(t, netip.MustParseAddr("93.184.216.34")))
	if capsErr != nil {
		t.Fatalf("capsule.New: %v", capsErr)
	}

	kh, cfg := executor.SSHTrustContent(peers, caps, fk)

	wantKH := executor.RenderKnownHosts(peers, fk)
	if string(kh) != string(wantKH) {
		t.Errorf("knownHosts mismatch:\n  got:  %q\n  want: %q", kh, wantKH)
	}

	// The known_hosts must carry the front key, not the real peer key.
	frontKeyLine := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(fk[0])))
	if !strings.Contains(string(kh), frontKeyLine) {
		t.Errorf("known_hosts should contain front key:\n%s", kh)
	}
	if strings.Contains(string(kh), "AAAAC3NzaC1lZDI1NTE5AAAAIGdnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dn") {
		t.Error("known_hosts should not contain the real peer key")
	}

	// The config must contain Host and SetEnv lines, no Port line.
	if !strings.Contains(string(cfg), "Host git.example.com\n") {
		t.Errorf("sshConfig missing Host line:\n%s", cfg)
	}
	if !strings.Contains(string(cfg), "SetEnv STRIKE_PEER=") {
		t.Errorf("sshConfig missing SetEnv line:\n%s", cfg)
	}
	if strings.Contains(string(cfg), "Port ") {
		t.Errorf("sshConfig should not contain a Port line:\n%s", cfg)
	}
}

func TestSSHTrustEnv_empty(t *testing.T) {
	env := executor.SSHTrustEnv()
	if len(env) != 0 {
		t.Errorf("SSHTrustEnv() = %v, want empty map", env)
	}
}

func TestSSHTrustTar_structure(t *testing.T) {
	kh := []byte("git.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n")
	cfg := []byte("Host git.example.com\n    Port 2200\n")

	tarBytes, err := executor.SSHTrustTar(kh, cfg)
	if err != nil {
		t.Fatalf("SSHTrustTar: %v", err)
	}

	tr := tar.NewReader(bytes.NewReader(tarBytes))

	// First entry: ssh_known_hosts.
	hdr, err := tr.Next()
	if err != nil {
		t.Fatalf("tar entry 0: %v", err)
	}
	if hdr.Name != "ssh_known_hosts" {
		t.Errorf("entry 0 name = %q, want ssh_known_hosts", hdr.Name)
	}
	if hdr.Mode != 0o644 {
		t.Errorf("entry 0 mode = %o, want 644", hdr.Mode)
	}
	got := make([]byte, hdr.Size)
	_, err = io.ReadFull(tr, got)
	if err != nil {
		t.Fatalf("read entry 0: %v", err)
	}
	if string(got) != string(kh) {
		t.Errorf("entry 0 content = %q, want %q", got, kh)
	}

	// Second entry: ssh_config.
	hdr, err = tr.Next()
	if err != nil {
		t.Fatalf("tar entry 1: %v", err)
	}
	if hdr.Name != "ssh_config" {
		t.Errorf("entry 1 name = %q, want ssh_config", hdr.Name)
	}
	if hdr.Mode != 0o644 {
		t.Errorf("entry 1 mode = %o, want 644", hdr.Mode)
	}
	got = make([]byte, hdr.Size)
	_, err = io.ReadFull(tr, got)
	if err != nil {
		t.Fatalf("read entry 1: %v", err)
	}
	if string(got) != string(cfg) {
		t.Errorf("entry 1 content = %q, want %q", got, cfg)
	}

	// No more entries.
	_, err = tr.Next()
	if !errors.Is(err, io.EOF) {
		t.Errorf("expected EOF after 2 entries, got %v", err)
	}
}

// Golden test against the crossval vectors. The vector declares the front host
// keys it is rendered against, because every line carries one of them and never
// the peer's own declared key (ADR-038), so the rendered bytes are undefined
// without them. The comparison is byte-exact: it covers the line count, the key
// of each line, the order of the hosts and of the keys of a host, and the
// bracketed host:port form.

func TestRenderKnownHosts_Golden(t *testing.T) {
	files, err := fs.Glob(crossval.FS, "sshknownhosts/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no sshknownhosts vectors found")
	}

	for _, f := range files {
		name := filepath.Base(f)
		t.Run(name, func(t *testing.T) {
			vec := loadVector[renderKnownHostsVector](t, "sshknownhosts", name)

			frontKey := make([]gossh.PublicKey, len(vec.Inputs.FrontKey))
			for i, declared := range vec.Inputs.FrontKey {
				key, keyErr := declared.Parse()
				if keyErr != nil {
					t.Fatalf("parse front key[%d]: %v", i, keyErr)
				}
				frontKey[i] = key
			}

			peers := make([]endpoint.Endpoint, len(vec.Inputs.Peers))
			for i, raw := range vec.Inputs.Peers {
				p, pErr := endpoint.UnmarshalEndpoint(raw)
				if pErr != nil {
					t.Fatalf("unmarshal peer[%d]: %v", i, pErr)
				}
				peers[i] = p
			}

			got := renderKnownHostsExpected{
				ContentBase64: base64.StdEncoding.EncodeToString(
					executor.RenderKnownHosts(peers, frontKey)),
			}

			if *update {
				// A case that renders nothing has no expected block.
				var expected any = got
				if got.ContentBase64 == "" {
					expected = nil
				}
				updateVectorBlocks(t, "sshknownhosts", name, map[string]any{"expected": expected})
				return
			}

			if got.ContentBase64 != vec.Expected.ContentBase64 {
				t.Errorf("content_base64 mismatch:\n  got:  %q\n  want: %q",
					got.ContentBase64, vec.Expected.ContentBase64)
			}
		})
	}
}
