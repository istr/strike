package deploy

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/lane"
	"github.com/istr/strike/internal/primitive"
	"github.com/istr/strike/internal/registry"
	"github.com/istr/strike/internal/registry/regtest"
	"github.com/istr/strike/internal/testutil"
	"github.com/istr/strike/internal/transport"
)

// TestNewRegistryTransport_RejectsNilDialer pins that the push transport
// refuses a missing lane dialer at construction, the way the capsule and
// mediator constructors do. Without the check a Deployer built without one
// fails inside the dial callback, long after the point that can report it.
func TestNewRegistryTransport_RejectsNilDialer(t *testing.T) {
	_, _, err := newRegistryTransport(DeployRegistryForTest().Target, nil, lane.SecretString{})
	if err == nil {
		t.Fatal("expected an error for a nil dialer, got nil")
	}
	if !strings.Contains(err.Error(), "dialer required") {
		t.Errorf("error %q must report the missing dialer", err)
	}
}

// TestNewRegistryTransport_KeysThePushByTheDialedAuthority pins the key the
// push is observed under: the authority every push connection dials, its
// port explicit, also where the declared target names none.
func TestNewRegistryTransport_KeysThePushByTheDialedAuthority(t *testing.T) {
	target := DeployRegistryForTest().Target
	target.Address = endpoint.MustParseAuthority("registry.example.com")
	_, capture, err := newRegistryTransport(target, &transport.Dialer{}, lane.SecretString{})
	if err != nil {
		t.Fatalf("newRegistryTransport: %v", err)
	}
	defer capture.stop()
	if capture.peer != "registry.example.com:443" {
		t.Errorf("push key = %q, want registry.example.com:443", capture.peer)
	}
}

// TestPushCapture_CollectsEveryConnection hands the collector the records of
// concurrent push connections and asserts that it holds each of them, and
// that a record handed over after stop is dropped instead of blocking.
func TestPushCapture_CollectsEveryConnection(t *testing.T) {
	c := newPushCapture("registry.example.com:443")
	var wg sync.WaitGroup
	for i := range byte(8) {
		wg.Go(func() {
			c.record(pushConn{dialed: netip.AddrFrom4([4]byte{192, 0, 2, i})})
		})
	}
	wg.Wait()
	if got := len(c.conns()); got != 8 {
		t.Errorf("records = %d, want 8", got)
	}
	c.stop()
	c.record(pushConn{})
}

// TestPushSBOMDocumentRefusesTagFallback pins that an SBOM referrer push to a
// registry without the referrers API fails with an error naming the registry
// and the subject digest, instead of maintaining a referrers fallback tag.
func TestPushSBOMDocumentRefusesTagFallback(t *testing.T) {
	srv := httptest.NewTLSServer(regtest.Registry(t, false))
	t.Cleanup(srv.Close)
	host := srv.Listener.Addr().String()
	subjectHex := strings.Repeat("ab", 32)
	subject := v1.Descriptor{
		MediaType: types.OCIManifestSchema1,
		Digest:    v1.Hash{Algorithm: "sha256", Hex: subjectHex},
		Size:      2,
	}
	_, _, err := pushSBOMDocument(context.Background(), host+"/app", subject, registryClient{rt: srv.Client().Transport}, "image", fstest.MapFS{}, primitive.DigestFromHex(subjectHex), clock.Unix(0, 0).UTC())
	if err == nil {
		t.Fatal("expected an error for a registry without the referrers API, got nil")
	}
	for _, want := range []string{"registry " + host + " does not support the Referrers API", subject.Digest.String()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q must contain %q", err, want)
		}
	}
}

// TestPushSBOMDocumentFailsBeforeAnyWrite pins that the SBOM path returns the
// error of a catalog it cannot walk and of a target it cannot name, and
// writes nothing: the registry named here is never dialed.
func TestPushSBOMDocumentFailsBeforeAnyWrite(t *testing.T) {
	tests := []struct {
		fsys       fs.FS
		name       string
		repo       string
		wantPrefix string
	}{
		{name: "catalog error", fsys: unreadableFS{}, repo: "registry.invalid/app", wantPrefix: "sbom: catalog filesystem: "},
		{name: "target outside the grammar", fsys: fstest.MapFS{}, repo: "registry.invalid/App", wantPrefix: "attach sbom to "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := pushSBOMDocument(context.Background(), tt.repo, v1.Descriptor{}, registryClient{}, "image", tt.fsys, primitive.DigestFromHex(strings.Repeat("ab", 32)), clock.Unix(0, 0).UTC())
			if err == nil || !strings.HasPrefix(err.Error(), tt.wantPrefix) {
				t.Fatalf("err = %v, want an error starting %q", err, tt.wantPrefix)
			}
		})
	}
}

// unreadableFS is a filesystem whose every open fails.
type unreadableFS struct{}

func (unreadableFS) Open(string) (fs.File, error) { return nil, fs.ErrPermission }

// TestReadRegistryTokensChecksBeforeUse proves the fail-closed checks on the
// registry token at run start (ADR-058 D3, D4, amendment 2026-11-08): a token
// that is malformed, carries no lifetime, outlives the bound, carries an aud
// claim of neither form, or names the lane's oidc audience in either form of
// the claim is refused; a token minted for another audience is returned
// unchanged, keyed by the target authority. The run read the token before;
// a source that does not deliver it fails there (lane.ReadSecrets).
func TestReadRegistryTokensChecksBeforeUse(t *testing.T) {
	tests := []struct {
		name    string
		token   string
		wantErr string
	}{
		{name: "malformed token", token: "not-a-jwt", wantErr: "malformed identity token"},
		{name: "no lifetime", token: fakeIDToken(`{"aud":"https://registry.example.com"}`), wantErr: "no valid iat and exp"},
		{name: "lifetime over bound", token: fakeIDToken(`{"aud":"https://registry.example.com","iat":1000,"exp":1901}`), wantErr: "exceeds the 900s bound"},
		{name: "aud of neither form", token: fakeIDToken(`{"aud":7,"iat":1000,"exp":1600}`), wantErr: "aud claim"},
		{name: "oidc audience", token: fakeIDToken(`{"aud":"sigstore","iat":1000,"exp":1600}`), wantErr: "its audience contains the oidc audience \"sigstore\""},
		{name: "oidc audience among others", token: fakeIDToken(`{"aud":["https://registry.example.com","sigstore"],"iat":1000,"exp":1600}`), wantErr: "its audience contains the oidc audience \"sigstore\""},
		{name: "registry audience", token: fakeIDToken(`{"aud":["https://registry.example.com"],"iat":1000,"exp":1600}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method := DeployRegistryForTest()
			p := &lane.Lane{
				OIDC:  lane.OIDCConfig{Audience: "sigstore"},
				Steps: []lane.Step{{ID: "deploy", Deploy: &lane.DeploySpec{Method: method}}},
			}
			secrets := map[primitive.Identifier]lane.SecretString{"registry-token": lane.NewSecretString(tt.token)}
			tokens, err := ReadRegistryTokens(p, secrets)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ReadRegistryTokens: %v", err)
				}
				if got := tokens[string(method.Target.Address.Authority())]; got.Expose() != tt.token {
					t.Error("ReadRegistryTokens did not return the token it read under the target authority")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

// TestReadRegistryTokensKeysEachAuthorityOnce proves which steps a registry
// token is taken for: a container step and a deploy of another method take
// none, and the deploy targets of one authority, which lane validation gives
// one token, are keyed once, under that authority.
func TestReadRegistryTokensKeysEachAuthorityOnce(t *testing.T) {
	tests := []struct {
		name  string
		steps []lane.Step
		want  int
	}{
		{name: "no registry deploy", steps: []lane.Step{
			{ID: "build", Image: primitive.ImageRefPtr("images.example.com/library/alpine@sha256:" + strings.Repeat("ab", 32)), Args: []string{"build"}},
			{ID: "rollout", Deploy: &lane.DeploySpec{Method: lane.DeployKubernetes{Type: "kubernetes"}}},
		}},
		{name: "two targets of one authority", steps: []lane.Step{
			{ID: "deploy", Deploy: &lane.DeploySpec{Method: DeployRegistryForTest()}},
			{ID: "mirror", Deploy: &lane.DeploySpec{Method: DeployRegistryForTest()}},
		}, want: 1},
	}
	token := fakeIDToken(`{"aud":"https://registry.example.com","iat":1000,"exp":1600}`)
	secrets := map[primitive.Identifier]lane.SecretString{"registry-token": lane.NewSecretString(token)}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &lane.Lane{OIDC: lane.OIDCConfig{Audience: "sigstore"}, Steps: tt.steps}
			tokens, err := ReadRegistryTokens(p, secrets)
			if err != nil {
				t.Fatalf("ReadRegistryTokens: %v", err)
			}
			if len(tokens) != tt.want {
				t.Fatalf("tokens for %d authorities, want %d", len(tokens), tt.want)
			}
		})
	}
}

// TestCheckRegistryTokenWithoutAudience pins the check strike verify runs
// on a registry token in UC1, where no lane names an oidc audience: the
// lifetime bound still holds, and no audience is refused.
func TestCheckRegistryTokenWithoutAudience(t *testing.T) {
	sigstore := lane.NewSecretString(fakeIDToken(`{"aud":"sigstore","iat":1000,"exp":1600}`))
	if err := CheckRegistryToken(sigstore, ""); err != nil {
		t.Errorf("CheckRegistryToken without an oidc audience: %v", err)
	}
	long := lane.NewSecretString(fakeIDToken(`{"aud":"https://registry.example.com","iat":1000,"exp":1901}`))
	if err := CheckRegistryToken(long, ""); err == nil || !strings.Contains(err.Error(), "exceeds the 900s bound") {
		t.Errorf("err = %v, want the lifetime bound", err)
	}
}

// TestPushByDigestScrubsTheToken proves the log clause of ADR-058 D1: a
// registry that echoes the presented credential into its error body does not
// carry the token into the error the push returns; the redaction placeholder
// stands in its place.
func TestPushByDigestScrubsTheToken(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch {
		case auth == "":
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+r.Host+`/token",service="`+r.Host+`"`)
			w.WriteHeader(http.StatusUnauthorized)
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusForbidden)
			testutil.WriteBody(t, w, []byte(`{"errors":[{"code":"DENIED","message":"refused `+auth+`"}]}`))
		}
	}))
	t.Cleanup(srv.Close)
	const presented = "header.payload.signature"
	digest, err := empty.Image.Digest()
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	token := lane.NewSecretString(presented)
	client := registryClient{rt: registry.CredentialTransport(srv.Client().Transport, srv.Listener.Addr().String(), token), token: token}
	err = pushByDigest(context.Background(), srv.Listener.Addr().String()+"/app", digest.String(), empty.Image, client)
	if err == nil {
		t.Fatal("expected the registry's refusal, got nil")
	}
	if strings.Contains(err.Error(), presented) {
		t.Errorf("push error carries the token: %v", err)
	}
	if !strings.Contains(err.Error(), "refused Bearer [REDACTED]") {
		t.Errorf("push error %q must carry the registry's message with the token redacted", err)
	}
}
