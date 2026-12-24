package testutil

import (
	"crypto/tls"
	"slices"
	"testing"
)

// CheckTLSOffer fails t unless hello, the first message of a TLS client, offers
// exactly the suites and groups of ADR-062 D2, written out here apart from the
// contract: the suites of TLS 1.3, and those of TLS 1.2 when the client offers
// that version as well. crypto/tls fixes the order, so the order is not checked.
func CheckTLSOffer(t *testing.T, hello *tls.ClientHelloInfo) {
	t.Helper()
	suites := []uint16{
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_CHACHA20_POLY1305_SHA256,
	}
	if slices.Contains(hello.SupportedVersions, tls.VersionTLS12) {
		suites = append(suites,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		)
	}
	groups := []tls.CurveID{
		tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768, tls.X25519MLKEM768,
		tls.CurveP384, tls.CurveP521, tls.CurveP256,
		tls.X25519,
	}
	slices.Sort(suites)
	if got := slices.Sorted(slices.Values(hello.CipherSuites)); !slices.Equal(got, suites) {
		t.Errorf("offered suites = %x, want %x", got, suites)
	}
	slices.Sort(groups)
	if got := slices.Sorted(slices.Values(hello.SupportedCurves)); !slices.Equal(got, groups) {
		t.Errorf("offered groups = %v, want %v", got, groups)
	}
}
