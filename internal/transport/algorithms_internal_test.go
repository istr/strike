package transport

import (
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/istr/strike/internal/endpoint"
)

// TestCheckAlgorithms checks what a negotiated version, suite and group lead
// to. The ids of refused values are ones crypto/tls would not negotiate under
// the full policy, so no handshake reaches these cases.
//
// claim: C-007
func TestCheckAlgorithms(t *testing.T) {
	tests := []struct {
		name    string
		wantErr string
		version uint16
		suite   uint16
		group   tls.CurveID
	}{
		{name: "TLS 1.3", version: tls.VersionTLS13, suite: tls.TLS_AES_128_GCM_SHA256, group: tls.X25519MLKEM768},
		{name: "TLS 1.2", version: tls.VersionTLS12, suite: tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, group: tls.CurveP384},
		{name: "TLS 1.2, group not known yet", version: tls.VersionTLS12, suite: tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		{name: "TLS 1.3, other suite", version: tls.VersionTLS13, suite: 0x1304, group: tls.X25519, wantErr: "cipher suite 0x1304 is not admitted"},
		{name: "TLS 1.2, CBC", version: tls.VersionTLS12, suite: tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, group: tls.CurveP256, wantErr: "cipher suite TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA is not admitted"},
		{name: "TLS 1.3, suite of TLS 1.2", version: tls.VersionTLS13, suite: tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, group: tls.X25519, wantErr: "cipher suite TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 is not admitted"},
		{name: "TLS 1.3, other group", version: tls.VersionTLS13, suite: tls.TLS_AES_128_GCM_SHA256, group: tls.MLKEM1024, wantErr: "group MLKEM1024 is not admitted"},
		{name: "TLS 1.3, no group", version: tls.VersionTLS13, suite: tls.TLS_AES_128_GCM_SHA256, wantErr: "group CurveID(0) is not admitted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkAlgorithms(endpoint.FullAlgorithmPolicy())(tls.ConnectionState{Version: tt.version, CipherSuite: tt.suite, CurveID: tt.group})
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("checkAlgorithms = %v, want no error", err)
				}
				return
			}
			// The full policy narrows nothing, so the error names no field.
			if !errors.Is(err, ErrNotAdmitted) || !strings.HasSuffix(err.Error(), tt.wantErr) {
				t.Errorf("checkAlgorithms = %v, want ErrNotAdmitted that ends with %q", err, tt.wantErr)
			}
		})
	}
}

// TestMakeLeafVerifier_ChecksAlgorithms checks that a leaf anchor, which sets a
// callback of its own, keeps the check of the suite and the group.
func TestMakeLeafVerifier_ChecksAlgorithms(t *testing.T) {
	verify := makeLeafVerifier([]byte("leaf"), checkAlgorithms(endpoint.FullAlgorithmPolicy()))
	err := verify(tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA})
	if err == nil || !strings.Contains(err.Error(), "is not admitted") {
		t.Errorf("verify = %v, want an error about the cipher suite", err)
	}
}

// TestCheckAlgorithms_NarrowedPolicy checks values of the contract that a
// narrowed policy leaves out: each is refused by its name and the field of the
// lane that narrows its set.
//
// claim: C-007
func TestCheckAlgorithms_NarrowedPolicy(t *testing.T) {
	policy := endpoint.FullAlgorithmPolicy()
	policy.TLS12CipherSuite = []endpoint.TLS12CipherSuite{endpoint.TLS12CipherSuiteTLSECDHERSAWITHAES256GCMSHA384}
	policy.TLS13CipherSuite = []endpoint.TLS13CipherSuite{endpoint.TLS13CipherSuiteTLSAES256GCMSHA384}
	policy.TLSGroup = []endpoint.TLSGroup{endpoint.TLSGroupSecp384r1}
	check := checkAlgorithms(policy)
	tests := []struct {
		name    string
		wantErr string
		state   tls.ConnectionState
	}{
		{name: "TLS 1.3, admitted", state: tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_256_GCM_SHA384, CurveID: tls.CurveP384}},
		{name: "TLS 1.2, admitted", state: tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, CurveID: tls.CurveP384}},
		{name: "suite of TLS 1.3", state: tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256, CurveID: tls.CurveP384}, wantErr: "cipher suite TLS_AES_128_GCM_SHA256 is not admitted: the lane narrows the set with algorithm.tls.tls13CipherSuite"},
		{name: "suite of TLS 1.2", state: tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, CurveID: tls.CurveP384}, wantErr: "cipher suite TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 is not admitted: the lane narrows the set with algorithm.tls.tls12CipherSuite"},
		{name: "group", state: tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_256_GCM_SHA384, CurveID: tls.X25519}, wantErr: "group X25519 is not admitted: the lane narrows the set with algorithm.tls.group"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := check(tt.state)
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("check = %v, want no error", err)
				}
				return
			}
			if !errors.Is(err, ErrNotAdmitted) || !strings.HasSuffix(err.Error(), tt.wantErr) {
				t.Errorf("check = %v, want ErrNotAdmitted that ends with %q", err, tt.wantErr)
			}
		})
	}
}
