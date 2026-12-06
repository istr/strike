package deploy

import (
	"context"

	"github.com/istr/strike/internal/clock"
	"github.com/istr/strike/internal/endpoint"
	"github.com/istr/strike/internal/lane"
	"github.com/istr/strike/internal/testutil"
)

// CaptureSnap exposes captureSnap for the external test package.
type CaptureSnap = captureSnap

// NewCaptureSnap creates a captureSnap for testing.
func NewCaptureSnap(name, image string, output []byte) CaptureSnap {
	return captureSnap{name: name, image: image, output: output}
}

// SignStatementKeyless exposes signStatementKeyless for the external test package.
var SignStatementKeyless = signStatementKeyless

// AssembleKeylessBundle exposes assembleKeylessBundle for the external test package.
var AssembleKeylessBundle = assembleKeylessBundle

// SetProduceBundles injects a bundle producer, replacing the real keyless
// chain in tests (the live test covers the real chain).
func SetProduceBundles(d *Deployer, f func(ctx context.Context, eps lane.KeylessEndpoints, statements [][]byte) ([][]byte, error)) {
	d.produceBundles = f
}

// SetWait injects the wait the read-after-write takes between reads,
// replacing clock.Wait, so no test waits.
func SetWait(d *Deployer, f func(context.Context, clock.Duration) error) {
	d.wait = f
}

// DeployRegistryForTest returns a registry deploy method with a syntactically
// valid push target, for tests whose subject is not the push itself. The
// anchor is the fixture one: no test using this value dials the target.
func DeployRegistryForTest() lane.DeployRegistry {
	return lane.DeployRegistry{
		Type: "registry",
		Target: lane.DeployRegistryTarget{
			Type:       "https",
			Address:    endpoint.MustParseAuthority("registry.example.com:443"),
			Trust:      testutil.AnchorTrust(),
			Name:       "test/app",
			Credential: lane.RegistryCredential{Type: "bearer", Token: "registry-token"},
		},
	}
}

// FakeIDToken exposes fakeIDToken for the external test package.
var FakeIDToken = fakeIDToken

// StrikeVersion exposes strikeVersion for the external test package.
const StrikeVersion = strikeVersion

// RegistryTestToken is the registry token RegistryTokensForTest delivers,
// for a test handler that compares against it. It is unsigned, because
// nothing in strike verifies it; it lives within the bound, and its audience
// is a registry's, not the oidc audience.
var RegistryTestToken = fakeIDToken(`{"aud":"https://registry.example.com","iat":1000,"exp":1600}`)

// RegistryTokensForTest delivers RegistryTestToken for the deploy target at
// authority the way the run start hands it to the Deployer.
func RegistryTokensForTest(authority string) map[string]lane.SecretString {
	return map[string]lane.SecretString{authority: lane.NewSecretString(RegistryTestToken)}
}
