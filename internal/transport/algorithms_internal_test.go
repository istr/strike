package transport

import (
	"crypto/tls"
	"strings"
	"testing"
)

// TestCheckAlgorithms checks what a negotiated version, suite and group lead
// to. The ids of refused values are ones crypto/tls would not negotiate under
// TLSConfig, so no handshake reaches these cases.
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
			err := checkAlgorithms(tls.ConnectionState{Version: tt.version, CipherSuite: tt.suite, CurveID: tt.group})
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("checkAlgorithms = %v, want no error", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("checkAlgorithms = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

// TestMakeLeafVerifier_ChecksAlgorithms checks that a leaf anchor, which sets a
// callback of its own, keeps the check of the suite and the group.
func TestMakeLeafVerifier_ChecksAlgorithms(t *testing.T) {
	verify := makeLeafVerifier([]byte("leaf"))
	err := verify(tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA})
	if err == nil || !strings.Contains(err.Error(), "is not admitted") {
		t.Errorf("verify = %v, want an error about the cipher suite", err)
	}
}
