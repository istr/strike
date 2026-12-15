package deploy

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/lane"
	"github.com/istr/strike/internal/primitive"
	"github.com/istr/strike/internal/record"
	"github.com/istr/strike/internal/registry"
)

// signingOIDC is the signing identity a lane declares, which the sealed
// statement carries.
var signingOIDC = lane.OIDCConfig{
	Issuer:   endpoint.MustParseURL("https://idp.example.com"),
	Identity: "strike@example.com",
}

// signableAttestation is an attestation whose statements hold the contract,
// for the tests whose subject is what a deploy does with its statements.
func signableAttestation() *Attestation {
	digest := primitive.DigestFromHex(strings.Repeat("b", 64))
	return &Attestation{
		Sealed: Sealed{
			LaneID:     "demo",
			LaneDigest: digest,
			Artifacts:  map[primitive.Identifier]record.Artifact{"image": {Digest: digest}},
			Resolver: ResolverRecord{
				ServerCertFingerprint: primitive.DigestFromHex(strings.Repeat("c", 64)),
				Host:                  "one.one.one.one:853",
				DialedIP:              "1.1.1.1",
				TLSVersion:            "TLS 1.3",
				CipherSuite:           "TLS_AES_128_GCM_SHA256",
			},
		},
		Informational: &Informational{PreStateDigest: digest, PostStateDigest: digest},
	}
}

// fakeIDToken builds an unsigned JWT whose payload is the given claims JSON.
// decodeIDTokenClaims does not verify tokens, so header and signature are
// placeholders.
func fakeIDToken(claims string) string {
	return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".x"
}

// TestReadBuilderTokenChecksBeforeUse proves the fail-closed checks on the
// builder token before the first step (ADR-058 D4): a token that is
// malformed, names an issuer other than the lane-declared one, carries no
// lifetime or lives longer than the bound is refused before any keyless
// endpoint is contacted, and a token of the lane's issuer within the bound is
// returned. The run read the token before; a source that does not deliver it
// fails there (lane.ReadSecrets).
func TestReadBuilderTokenChecksBeforeUse(t *testing.T) {
	tests := []struct {
		name    string
		token   string
		wantErr string
	}{
		{name: "malformed token", token: "not-a-jwt", wantErr: "malformed identity token"},
		{name: "foreign issuer", token: fakeIDToken(`{"iss":"https://evil.example","iat":1000,"exp":1600}`), wantErr: "does not match the lane-declared issuer"},
		{name: "no lifetime", token: fakeIDToken(`{"iss":"https://idp.example.com"}`), wantErr: "no valid iat and exp"},
		{name: "lifetime over bound", token: fakeIDToken(`{"iss":"https://idp.example.com","iat":1000,"exp":1901}`), wantErr: "exceeds the 900s bound"},
		{name: "the lane's issuer", token: fakeIDToken(`{"iss":"https://idp.example.com","iat":1000,"exp":1600}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &lane.Lane{OIDC: lane.OIDCConfig{
				Issuer:   endpoint.MustParseURL("https://idp.example.com"),
				Identity: "strike@example.com",
				Token:    "builder-token",
			}}
			secrets := map[primitive.Identifier]lane.SecretString{"builder-token": lane.NewSecretString(tt.token)}
			got, err := ReadBuilderToken(p, secrets)
			if tt.wantErr == "" {
				if err != nil || got.Expose() != tt.token {
					t.Fatalf("ReadBuilderToken = %v; want the token it was given", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

// TestSignStatementsPresentsTheBuilderToken proves that a real-path deploy
// (produceBundles == nil) hands the keyless chain the deployer's
// BuilderToken, the token the run read and checked before its first step:
// the chain takes the subject its proof of possession signs from that token
// before it contacts Fulcio, so a token that names no subject, or no token,
// fails there. Hermetic: the chain stops before its first dial.
func TestSignStatementsPresentsTheBuilderToken(t *testing.T) {
	tests := []struct {
		name    string
		token   string
		wantErr string
	}{
		{name: "a token without a subject", token: fakeIDToken(`{"iss":"https://idp.example.com","iat":1000,"exp":1600}`), wantErr: "token has neither email nor sub claim"},
		{name: "no token", wantErr: "malformed identity token"},
	}
	att := signableAttestation()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &Deployer{BuilderToken: lane.NewSecretString(tt.token), OIDC: signingOIDC}
			_, err := d.signStatements(context.Background(), att, "deploy-step", nil)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

// TestSignStatementsRefusesOversizedStatement proves the bound a deploy
// applies before it signs (ADR-059 D2): a statement of exactly
// registry.MaxStatementBytes is signed, and a statement one byte larger fails
// the deploy before a bundle is produced. The document decides the size of
// the SBOM statement, so the document is what grows here.
func TestSignStatementsRefusesOversizedStatement(t *testing.T) {
	att := signableAttestation()
	att.Sealed.Pushed = &PushedArtifact{Registry: "registry.example.com", Repository: "demo/app", Digest: primitive.DigestFromHex(strings.Repeat("c", 64))}
	document := func(n int) []byte {
		return []byte(`{"bomFormat":"CycloneDX","pad":"` + strings.Repeat("a", n) + `","serialNumber":"urn:uuid:00000000-0000-4000-8000-000000000000","specVersion":"1.7","version":1}`)
	}
	smallest, err := StatementPayloads(att, signingOIDC, nil, "image", document(0))
	if err != nil {
		t.Fatalf("StatementPayloads: %v", err)
	}
	if len(smallest) != 4 {
		t.Fatalf("statements = %d, want 4", len(smallest))
	}
	pad := registry.MaxStatementBytes - len(smallest[3])

	var produced [][]byte
	d := &Deployer{OIDC: signingOIDC}
	d.produceBundles = func(_ context.Context, _ lane.KeylessEndpoints, statements [][]byte) ([][]byte, error) {
		produced = statements
		return make([][]byte, len(statements)), nil
	}

	if _, signErr := d.signStatements(context.Background(), att, "deploy-step", &attachTarget{image: "image", document: document(pad)}); signErr != nil {
		t.Fatalf("a statement of exactly %d bytes was refused: %v", registry.MaxStatementBytes, signErr)
	}
	if len(produced) != 4 || len(produced[3]) != registry.MaxStatementBytes {
		t.Fatalf("produced %d statements, want 4 with an SBOM statement of %d bytes", len(produced), registry.MaxStatementBytes)
	}

	produced = nil
	_, err = d.signStatements(context.Background(), att, "deploy-step", &attachTarget{image: "image", document: document(pad + 1)})
	if err == nil || !strings.Contains(err.Error(), "the SBOM statement has") {
		t.Fatalf("err = %v, want an error naming the SBOM statement", err)
	}
	if produced != nil {
		t.Error("a bundle was produced for a deploy that signs an oversized statement")
	}
}
